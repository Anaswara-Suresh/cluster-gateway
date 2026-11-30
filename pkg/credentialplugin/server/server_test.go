/*
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

const (
	testAudience = "cluster-gateway.cluster.core.oam.dev/credential-plugin/test"
	gatewayUser  = "system:serviceaccount:vela-system:cluster-gateway"
)

// fakeReviewer knows a fixed set of tokens.
type fakeReviewer struct {
	err    error
	tokens map[string]*ReviewResult
	seen   [][]string
}

func (f *fakeReviewer) Review(_ context.Context, token string, audiences []string) (*ReviewResult, error) {
	f.seen = append(f.seen, audiences)
	if f.err != nil {
		return nil, f.err
	}
	if r, ok := f.tokens[token]; ok {
		return r, nil
	}
	return &ReviewResult{}, nil
}

func newReviewer() *fakeReviewer {
	return &fakeReviewer{tokens: map[string]*ReviewResult{
		"gateway":        {Authenticated: true, Username: gatewayUser, Audiences: []string{testAudience}},
		"other-pod":      {Authenticated: true, Username: "system:serviceaccount:default:intruder", Audiences: []string{testAudience}},
		"wrong-audience": {Authenticated: true, Username: gatewayUser, Audiences: []string{"https://kubernetes.default.svc"}},
	}}
}

type fakeMinter struct {
	cred     *credentialplugin.Credential
	info     *credentialplugin.ClusterInfo
	err      error
	requests []*credentialplugin.CredentialRequest
}

func (f *fakeMinter) Mint(_ context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error) {
	f.requests = append(f.requests, req)
	return f.cred, f.err
}

func (f *fakeMinter) ClusterInfo(_ context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error) {
	f.requests = append(f.requests, req)
	return f.info, f.err
}

func validBody() string {
	return `{"apiVersion":"credentialplugin.cluster.core.oam.dev/v1alpha1","kind":"CredentialRequest",` +
		`"cluster":"spoke-b","endpoint":"https://spoke:6443","config":{"a":"b"},"requestID":"id-1","triggeredBy":"alice"}`
}

func do(t *testing.T, h http.Handler, method, path, token, body string) (*httptest.ResponseRecorder, string) {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		return rec, ""
	}
	er := &credentialplugin.ErrorResponse{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), er), "an error body must be {\"message\": ...}: %s", rec.Body.String())
	return rec, er.Message
}

func newTestServer(minter *fakeMinter, withInfo bool, reviewer TokenReviewer, callers ...string) *Server {
	opts := NewOptions()
	opts.Audience = testAudience
	opts.AllowedCallers = callers
	opts.Reviewer = reviewer
	var info ClusterInfoProvider
	if withInfo {
		info = minter
	}
	return New(opts, minter, info)
}

func TestAuthentication(t *testing.T) {
	cases := []struct {
		name        string
		token       string
		callers     []string
		reviewErr   error
		noReviewer  bool
		expected    int
		contains    string
		expectMints int
	}{
		{name: "the gateway is accepted", token: "gateway", callers: []string{gatewayUser}, expected: 200, expectMints: 1},
		{name: "the short form of a caller is accepted", token: "gateway", callers: []string{"vela-system/cluster-gateway"}, expected: 200, expectMints: 1},
		{name: "no token", callers: []string{gatewayUser}, expected: 401, contains: "bearer token"},
		{name: "bad token", token: "garbage", callers: []string{gatewayUser}, expected: 401, contains: "not valid"},
		{name: "token for another audience", token: "wrong-audience", callers: []string{gatewayUser}, expected: 401, contains: "audience"},
		{name: "wrong caller", token: "other-pod", callers: []string{gatewayUser}, expected: 403, contains: "may not call"},
		{name: "no allowed caller refuses everybody", token: "gateway", expected: 403, contains: "may not call"},
		{name: "TokenReview fails", token: "gateway", callers: []string{gatewayUser}, reviewErr: errors.New("apiserver down"), expected: 503, contains: "cannot be checked"},
		{name: "no reviewer", token: "gateway", callers: []string{gatewayUser}, noReviewer: true, expected: 503, contains: "cannot be checked"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			minter := &fakeMinter{cred: &credentialplugin.Credential{Token: "minted"}}
			reviewer := newReviewer()
			reviewer.err = c.reviewErr
			var r TokenReviewer = reviewer
			if c.noReviewer {
				r = nil
			}
			s := newTestServer(minter, true, r, c.callers...)
			rec, msg := do(t, s.Handler(), http.MethodPost, "/v1alpha1/credential", c.token, validBody())
			assert.Equal(t, c.expected, rec.Code)
			assert.Contains(t, msg, c.contains)
			assert.Len(t, minter.requests, c.expectMints)
			assert.NotContains(t, rec.Body.String(), "apiserver down")
			for _, audiences := range reviewer.seen {
				assert.Equal(t, []string{testAudience}, audiences)
			}
		})
	}
}

func TestCredentialCall(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		body     string
		cred     *credentialplugin.Credential
		err      error
		expected int
		contains string
	}{
		{name: "token", cred: &credentialplugin.Credential{Token: "minted"}, expected: 200},
		{name: "client certificate", cred: &credentialplugin.Credential{ClientCertificateData: "cert", ClientKeyData: "key"}, expected: 200},
		{name: "invalid config is a 400", err: credentialplugin.NewInvalidConfigError("region is required"), expected: 400, contains: "region is required"},
		{name: "denied is a 403", err: credentialplugin.NewDeniedError("role is not on the allowlist"), expected: 403, contains: "allowlist"},
		{name: "not supported is a 404", err: credentialplugin.NewNotSupportedError("no"), expected: 404},
		{name: "unavailable is a 503", err: credentialplugin.NewUnavailableError("sts is down"), expected: 503, contains: "sts is down"},
		{name: "an untyped error is a 500 with no detail", err: errors.New("secret detail"), expected: 500, contains: "internal error"},
		{name: "no credential is a 500", cred: &credentialplugin.Credential{}, expected: 500, contains: "internal error"},
		{name: "certificate without key is a 500", cred: &credentialplugin.Credential{ClientCertificateData: "cert"}, expected: 500},
		{name: "GET is refused", method: http.MethodGet, cred: &credentialplugin.Credential{Token: "minted"}, expected: 405},
		{name: "not JSON", body: "{", expected: 400, contains: "JSON"},
		{name: "wrong apiVersion", body: `{"apiVersion":"v2","kind":"CredentialRequest","cluster":"a"}`, expected: 400, contains: "apiVersion"},
		{name: "wrong kind", body: `{"apiVersion":"credentialplugin.cluster.core.oam.dev/v1alpha1","kind":"Other","cluster":"a"}`, expected: 400, contains: "kind"},
		{name: "no cluster", body: `{"apiVersion":"credentialplugin.cluster.core.oam.dev/v1alpha1","kind":"CredentialRequest"}`, expected: 400, contains: "cluster is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			minter := &fakeMinter{cred: c.cred, err: c.err}
			s := newTestServer(minter, true, newReviewer(), gatewayUser)
			method, body := c.method, c.body
			if method == "" {
				method = http.MethodPost
			}
			if body == "" {
				body = validBody()
			}
			rec, msg := do(t, s.Handler(), method, "/v1alpha1/credential", "gateway", body)
			assert.Equal(t, c.expected, rec.Code)
			assert.Contains(t, msg, c.contains)
			assert.NotContains(t, rec.Body.String(), "secret detail")
			if c.expected != 200 {
				return
			}
			out := &credentialplugin.ExecCredential{}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), out))
			assert.Equal(t, "client.authentication.k8s.io/v1", out.APIVersion)
			assert.Equal(t, "ExecCredential", out.Kind)
			assert.Equal(t, c.cred, out.Status)
			require.Len(t, minter.requests, 1)
			got := minter.requests[0]
			assert.Equal(t, "spoke-b", got.Cluster)
			assert.Equal(t, "https://spoke:6443", got.Endpoint)
			assert.JSONEq(t, `{"a":"b"}`, string(got.Config))
			assert.Equal(t, "id-1", got.RequestID)
			assert.Equal(t, "alice", got.TriggeredBy)
		})
	}
}

func TestClusterInfoCall(t *testing.T) {
	cases := []struct {
		name     string
		withInfo bool
		info     *credentialplugin.ClusterInfo
		err      error
		expected int
	}{
		{name: "served", withInfo: true, info: &credentialplugin.ClusterInfo{Endpoint: "https://spoke:6443", CAData: []byte("ca")}, expected: 200},
		{name: "no capability is a 404", expected: 404},
		{name: "incomplete is a 500", withInfo: true, info: &credentialplugin.ClusterInfo{Endpoint: "https://spoke:6443"}, expected: 500},
		{name: "denied is a 403", withInfo: true, err: credentialplugin.NewDeniedError("no"), expected: 403},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			minter := &fakeMinter{info: c.info, err: c.err}
			s := newTestServer(minter, c.withInfo, newReviewer(), gatewayUser)
			rec, _ := do(t, s.Handler(), http.MethodPost, "/v1alpha1/cluster-info", "gateway", validBody())
			assert.Equal(t, c.expected, rec.Code)
			if c.expected != 200 {
				return
			}
			// caData is base64 in JSON.
			assert.JSONEq(t, `{"endpoint":"https://spoke:6443","caData":"Y2E="}`, rec.Body.String())
			// The endpoint is not part of a cluster-info call.
			assert.Empty(t, minter.requests[0].Endpoint)
		})
	}
	// The call still needs a valid caller.
	s := newTestServer(&fakeMinter{}, true, newReviewer(), gatewayUser)
	rec, _ := do(t, s.Handler(), http.MethodPost, "/v1alpha1/cluster-info", "other-pod", validBody())
	assert.Equal(t, 403, rec.Code)
}

func TestHealthAndReady(t *testing.T) {
	s := newTestServer(&fakeMinter{}, false, newReviewer())
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	assert.Equal(t, 200, rec.Code)
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, 200, rec.Code)

	s.opts.ReadyCheck = func(context.Context) error { return errors.New("no cloud identity: secret detail") }
	rec = httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, 503, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret detail")
}

func TestOptions(t *testing.T) {
	opts := NewOptions()
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	opts.AddFlags(fs)
	require.Error(t, opts.Validate())
	require.NoError(t, fs.Parse([]string{
		"--audience=" + testAudience,
		"--allowed-caller=" + gatewayUser,
		"--allowed-caller=other/sa",
		"--bind-address=:9443",
		"--tls-cert-file=/c", "--tls-private-key-file=/k",
	}))
	require.NoError(t, opts.Validate())
	assert.Equal(t, []string{gatewayUser, "other/sa"}, opts.AllowedCallers)
	assert.Equal(t, ":9443", opts.BindAddress)
	s := New(opts, &fakeMinter{}, nil)
	assert.Contains(t, s.allowed, gatewayUser)
	assert.Contains(t, s.allowed, "system:serviceaccount:other:sa")

	// Run refuses to start on a missing audience, before it listens.
	require.Error(t, New(NewOptions(), &fakeMinter{}, nil).Run(context.Background()))
}

func TestKubeTokenReviewer(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "tokenreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		review := action.(k8stesting.CreateAction).GetObject().(*authenticationv1.TokenReview).DeepCopy()
		switch review.Spec.Token {
		case "good":
			review.Status = authenticationv1.TokenReviewStatus{
				Authenticated: true,
				User:          authenticationv1.UserInfo{Username: gatewayUser},
				Audiences:     review.Spec.Audiences,
			}
		case "errored":
			review.Status = authenticationv1.TokenReviewStatus{Authenticated: true, Error: "expired"}
		}
		return true, review, nil
	})
	reviewer := NewTokenReviewerForClient(client)

	result, err := reviewer.Review(context.Background(), "good", []string{testAudience})
	require.NoError(t, err)
	assert.Equal(t, &ReviewResult{Authenticated: true, Username: gatewayUser, Audiences: []string{testAudience}}, result)

	result, err = reviewer.Review(context.Background(), "bad", []string{testAudience})
	require.NoError(t, err)
	assert.False(t, result.Authenticated)

	result, err = reviewer.Review(context.Background(), "errored", []string{testAudience})
	require.NoError(t, err)
	assert.False(t, result.Authenticated)
}

// writeServingCert writes a self-signed certificate for 127.0.0.1 and
// returns the paths and the certificate pool that trusts it.
func writeServingCert(t *testing.T) (string, string, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "provider"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(certPEM))
	return certFile, keyFile, pool
}

func TestRunServesTLSFromMountedFiles(t *testing.T) {
	certFile, keyFile, pool := writeServingCert(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	opts := NewOptions()
	opts.BindAddress = addr
	opts.CertFile, opts.KeyFile = certFile, keyFile
	opts.Audience = testAudience
	opts.AllowedCallers = []string{gatewayUser}
	opts.Reviewer = newReviewer()
	s := New(opts, &fakeMinter{cred: &credentialplugin.Credential{Token: "minted"}}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	require.Eventually(t, func() bool {
		resp, err := client.Get("https://" + addr + "/readyz")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 20*time.Millisecond)

	req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/v1alpha1/credential", bytes.NewBufferString(validBody()))
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer gateway")
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	cancel()
	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}

	// A missing certificate is an error at start.
	opts.CertFile = filepath.Join(t.TempDir(), "missing.crt")
	require.Error(t, New(opts, &fakeMinter{}, nil).Run(context.Background()))
}
