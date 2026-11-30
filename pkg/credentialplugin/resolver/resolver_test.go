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

package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

const (
	gatewayToken = "gateway-sa-token"
	spokeToken   = "spoke-token"
	testConfig   = `{"clusterName":"spoke-b"}`
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeRegistrations struct {
	reg *credentialplugin.Registration
	err error
}

func (f *fakeRegistrations) Get(context.Context, string) (*credentialplugin.Registration, error) {
	return f.reg, f.err
}

type fakeTokens struct {
	err       error
	providers []string
}

func (f *fakeTokens) Token(_ context.Context, provider string) (string, error) {
	f.providers = append(f.providers, provider)
	return gatewayToken, f.err
}

// fakeProvider is a provider served over TLS.
type fakeProvider struct {
	t      *testing.T
	server *httptest.Server
	clock  *fakeClock
	ttl    time.Duration

	infoCalls int32
	credCalls int32
	// failCode, when set, is answered to every call.
	failCode int32
	// block, when set, holds every credential call until it is closed.
	block chan struct{}

	mu       sync.Mutex
	requests []credentialplugin.CredentialRequest
	auth     []string
}

func newFakeProvider(t *testing.T, clock *fakeClock) *fakeProvider {
	p := &fakeProvider{t: t, clock: clock, ttl: 10 * time.Minute}
	p.server = httptest.NewTLSServer(http.HandlerFunc(p.handle))
	t.Cleanup(p.server.Close)
	return p
}

func (p *fakeProvider) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req := credentialplugin.CredentialRequest{}
	_ = json.Unmarshal(body, &req)
	p.mu.Lock()
	p.requests = append(p.requests, req)
	p.auth = append(p.auth, r.Header.Get("Authorization"))
	p.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if code := atomic.LoadInt32(&p.failCode); code != 0 {
		w.WriteHeader(int(code))
		_ = json.NewEncoder(w).Encode(&credentialplugin.ErrorResponse{Message: "provider says no"})
		return
	}
	switch r.URL.Path {
	case credentialplugin.ClusterInfoPath(credentialplugin.VersionV1alpha1):
		atomic.AddInt32(&p.infoCalls, 1)
		_ = json.NewEncoder(w).Encode(&credentialplugin.ClusterInfo{Endpoint: "https://spoke:6443", CAData: []byte("spoke-ca")})
	case credentialplugin.CredentialPath(credentialplugin.VersionV1alpha1):
		atomic.AddInt32(&p.credCalls, 1)
		if p.block != nil {
			<-p.block
		}
		status := &credentialplugin.Credential{Token: spokeToken}
		if p.ttl > 0 {
			exp := metav1.NewTime(p.clock.Now().Add(p.ttl))
			status.ExpirationTimestamp = &exp
		}
		_ = json.NewEncoder(w).Encode(credentialplugin.NewExecCredential(status))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (p *fakeProvider) registration() *credentialplugin.Registration {
	return &credentialplugin.Registration{
		Name:             "test",
		Endpoint:         p.server.URL,
		CAData:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw}),
		ProtocolVersions: []string{credentialplugin.VersionV1alpha1},
		Capabilities:     []string{credentialplugin.CapabilityCredential, credentialplugin.CapabilityClusterInfo},
	}
}

func (p *fakeProvider) calls() (int, int) {
	return int(atomic.LoadInt32(&p.infoCalls)), int(atomic.LoadInt32(&p.credCalls))
}

type fixture struct {
	clock    *fakeClock
	provider *fakeProvider
	regs     *fakeRegistrations
	tokens   *fakeTokens
	resolver *Resolver
}

func newFixture(t *testing.T) *fixture {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	provider := newFakeProvider(t, clock)
	f := &fixture{
		clock:    clock,
		provider: provider,
		regs:     &fakeRegistrations{reg: provider.registration()},
		tokens:   &fakeTokens{},
	}
	f.resolver = New(Options{Registrations: f.regs, Tokens: f.tokens, HTTPClient: NewHTTPClient, Now: clock.Now})
	return f
}

func testRequest() Request {
	return Request{Cluster: "spoke-b", Provider: "test", Config: []byte(testConfig), TriggeredBy: "alice"}
}

func requireReason(t *testing.T, err error, reason credentialplugin.Reason, code int) *Error {
	require.Error(t, err)
	var e *Error
	require.True(t, errors.As(err, &e), "expected a *resolver.Error, got %T", err)
	assert.Equal(t, reason, e.Reason)
	assert.Equal(t, code, e.Code)
	assert.NotContains(t, e.Message, gatewayToken)
	assert.NotContains(t, e.Message, spokeToken)
	return e
}

func TestResolveColdAndWarm(t *testing.T) {
	f := newFixture(t)

	_, _, ok := f.resolver.Peek(testRequest())
	assert.False(t, ok)

	access, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Equal(t, "https://spoke:6443", access.Endpoint)
	assert.Equal(t, "spoke-ca", string(access.CAData))
	assert.Equal(t, spokeToken, access.Token)
	assert.Equal(t, f.clock.Now().Add(10*time.Minute), access.Expiration.UTC())
	info, cred := f.provider.calls()
	assert.Equal(t, 1, info)
	assert.Equal(t, 1, cred)

	// What the provider was sent.
	require.Len(t, f.provider.requests, 2)
	infoReq, credReq := f.provider.requests[0], f.provider.requests[1]
	assert.Equal(t, "credentialplugin.cluster.core.oam.dev/v1alpha1", credReq.APIVersion)
	assert.Equal(t, "CredentialRequest", credReq.Kind)
	assert.Equal(t, "spoke-b", credReq.Cluster)
	assert.JSONEq(t, testConfig, string(credReq.Config))
	assert.Equal(t, "alice", credReq.TriggeredBy)
	assert.NotEmpty(t, credReq.RequestID)
	assert.Equal(t, infoReq.RequestID, credReq.RequestID)
	assert.Empty(t, infoReq.Endpoint)
	assert.Equal(t, "https://spoke:6443", credReq.Endpoint)
	assert.Equal(t, []string{"Bearer " + gatewayToken, "Bearer " + gatewayToken}, f.provider.auth)
	assert.Equal(t, []string{"test"}, f.tokens.providers)

	// A warm cache does not call the provider.
	again, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Same(t, access, again)
	info, cred = f.provider.calls()
	assert.Equal(t, 1, info)
	assert.Equal(t, 1, cred)

	endpoint, ca, ok := f.resolver.Peek(testRequest())
	assert.True(t, ok)
	assert.Equal(t, "https://spoke:6443", endpoint)
	assert.Equal(t, "spoke-ca", string(ca))
}

func TestResolveSkipsClusterInfo(t *testing.T) {
	cases := []struct {
		name         string
		mutate       func(r *Request)
		expectedInfo int
		endpoint     string
		ca           string
	}{
		{
			name:     "the Secret holds the endpoint and the CA",
			mutate:   func(r *Request) { r.Endpoint, r.CAData = "https://from-secret:6443", []byte("secret-ca") },
			endpoint: "https://from-secret:6443",
			ca:       "secret-ca",
		},
		{
			name:         "the Secret holds only the endpoint",
			mutate:       func(r *Request) { r.Endpoint = "https://from-secret:6443" },
			expectedInfo: 1,
			endpoint:     "https://from-secret:6443",
			ca:           "spoke-ca",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			req := testRequest()
			c.mutate(&req)
			access, err := f.resolver.Resolve(context.Background(), req)
			require.NoError(t, err)
			info, cred := f.provider.calls()
			assert.Equal(t, c.expectedInfo, info)
			assert.Equal(t, 1, cred)
			assert.Equal(t, c.endpoint, access.Endpoint)
			assert.Equal(t, c.ca, string(access.CAData))
			assert.Equal(t, spokeToken, access.Token)
		})
	}
}

func TestResolveRefreshesAtEightyPercent(t *testing.T) {
	f := newFixture(t)
	_, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)

	// 10 minute life: no call before 8 minutes.
	f.clock.Advance(7*time.Minute + 59*time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred := f.provider.calls()
	assert.Equal(t, 1, cred)

	f.clock.Advance(time.Second)
	access, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred = f.provider.calls()
	assert.Equal(t, 2, cred)
	assert.Equal(t, f.clock.Now().Add(10*time.Minute), access.Expiration.UTC())
}

func TestResolveShortLivedCredential(t *testing.T) {
	f := newFixture(t)
	// 2 minute life: 80% is 96s, but the last 30s are never used.
	f.provider.ttl = 2 * time.Minute
	_, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)

	f.clock.Advance(89 * time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred := f.provider.calls()
	assert.Equal(t, 1, cred)

	f.clock.Advance(time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred = f.provider.calls()
	assert.Equal(t, 2, cred)
}

func TestResolveServesStaleWhileRefreshFails(t *testing.T) {
	cases := []struct {
		name     string
		failCode int32
		reason   credentialplugin.Reason
		code     int
	}{
		{name: "provider answers 500", failCode: 500, reason: credentialplugin.ReasonProviderUnavailable, code: 503},
		{name: "provider answers 400", failCode: 400, reason: credentialplugin.ReasonConfigInvalid, code: 503},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			first, err := f.resolver.Resolve(context.Background(), testRequest())
			require.NoError(t, err)

			atomic.StoreInt32(&f.provider.failCode, c.failCode)

			// Past 80%, the refresh fails and the cached credential is used.
			f.clock.Advance(9 * time.Minute)
			stale, err := f.resolver.Resolve(context.Background(), testRequest())
			require.NoError(t, err)
			assert.Same(t, first, stale)

			// Still used just before expiry minus 30 seconds.
			f.clock.Advance(29 * time.Second)
			_, err = f.resolver.Resolve(context.Background(), testRequest())
			require.NoError(t, err)

			// At expiry minus 30 seconds it is refused.
			f.clock.Advance(time.Second)
			_, err = f.resolver.Resolve(context.Background(), testRequest())
			requireReason(t, err, c.reason, c.code)

			// The provider comes back.
			atomic.StoreInt32(&f.provider.failCode, 0)
			fresh, err := f.resolver.Resolve(context.Background(), testRequest())
			require.NoError(t, err)
			assert.NotSame(t, first, fresh)
		})
	}
}

func TestResolveSharesOneCall(t *testing.T) {
	f := newFixture(t)
	f.provider.block = make(chan struct{})

	const n = 20
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = f.resolver.Resolve(context.Background(), testRequest())
		}(i)
	}
	// Let every request reach the shared call, then let the provider answer.
	require.Eventually(t, func() bool {
		_, cred := f.provider.calls()
		return cred == 1
	}, 5*time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	close(f.provider.block)
	wg.Wait()

	for _, err := range errs {
		assert.NoError(t, err)
	}
	info, cred := f.provider.calls()
	assert.Equal(t, 1, info)
	assert.Equal(t, 1, cred)
}

func TestResolveConfigChangeMakesNewEntry(t *testing.T) {
	f := newFixture(t)
	_, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)

	changed := testRequest()
	changed.Config = []byte(`{"clusterName":"other"}`)
	_, err = f.resolver.Resolve(context.Background(), changed)
	require.NoError(t, err)
	_, cred := f.provider.calls()
	assert.Equal(t, 2, cred)

	// The entry of the old config is gone.
	_, _, ok := f.resolver.Peek(testRequest())
	assert.False(t, ok)
	_, _, ok = f.resolver.Peek(changed)
	assert.True(t, ok)

	// Another cluster with the same config has its own entry.
	other := testRequest()
	other.Cluster = "spoke-c"
	_, err = f.resolver.Resolve(context.Background(), other)
	require.NoError(t, err)
	_, cred = f.provider.calls()
	assert.Equal(t, 3, cred)
}

func TestResolveNoExpiry(t *testing.T) {
	f := newFixture(t)
	f.provider.ttl = 0
	access, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.True(t, access.Expiration.IsZero())

	f.clock.Advance(noExpiryRefresh - time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred := f.provider.calls()
	assert.Equal(t, 1, cred)

	f.clock.Advance(time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	_, cred = f.provider.calls()
	assert.Equal(t, 2, cred)
}

func TestResolveErrors(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(f *fixture, req *Request)
		reason     credentialplugin.Reason
		code       int
		retryAfter bool
		contains   string
	}{
		{
			name:     "registration missing or duplicated",
			setup:    func(f *fixture, _ *Request) { f.regs.err = errors.New(`provider "test" is not registered`) },
			reason:   credentialplugin.ReasonProviderNotRegistered,
			code:     503,
			contains: "is not registered",
		},
		{
			name:     "registration CA holds no certificate",
			setup:    func(f *fixture, _ *Request) { f.regs.reg.CAData = []byte("not a pem") },
			reason:   credentialplugin.ReasonProviderNotRegistered,
			code:     503,
			contains: "ca.crt",
		},
		{
			name:     "no shared protocol version",
			setup:    func(f *fixture, _ *Request) { f.regs.reg.ProtocolVersions = []string{"v2"} },
			reason:   credentialplugin.ReasonProviderIncompatible,
			code:     503,
			contains: "no shared protocol version",
		},
		{
			name: "cluster-info needed but the capability is absent",
			setup: func(f *fixture, _ *Request) {
				f.regs.reg.Capabilities = []string{credentialplugin.CapabilityCredential}
			},
			reason:   credentialplugin.ReasonConfigInvalid,
			code:     503,
			contains: "clusterInfo",
		},
		{
			name:     "cluster-info answers 404",
			setup:    func(f *fixture, _ *Request) { atomic.StoreInt32(&f.provider.failCode, 404) },
			reason:   credentialplugin.ReasonConfigInvalid,
			code:     503,
			contains: "provider says no",
		},
		{
			name: "credential answers 404",
			setup: func(f *fixture, req *Request) {
				atomic.StoreInt32(&f.provider.failCode, 404)
				req.Endpoint, req.CAData = "https://from-secret:6443", []byte("secret-ca")
			},
			reason: credentialplugin.ReasonProviderIncompatible,
			code:   503,
		},
		{
			name:     "provider answers 400",
			setup:    func(f *fixture, _ *Request) { atomic.StoreInt32(&f.provider.failCode, 400) },
			reason:   credentialplugin.ReasonConfigInvalid,
			code:     503,
			contains: "provider says no",
		},
		{
			name:     "provider answers 403",
			setup:    func(f *fixture, _ *Request) { atomic.StoreInt32(&f.provider.failCode, 403) },
			reason:   credentialplugin.ReasonAccessDenied,
			code:     403,
			contains: "provider says no",
		},
		{
			name:     "provider answers 401",
			setup:    func(f *fixture, _ *Request) { atomic.StoreInt32(&f.provider.failCode, 401) },
			reason:   credentialplugin.ReasonProviderUnavailable,
			code:     503,
			contains: "did not accept",
		},
		{
			name:     "provider answers 503",
			setup:    func(f *fixture, _ *Request) { atomic.StoreInt32(&f.provider.failCode, 503) },
			reason:   credentialplugin.ReasonProviderUnavailable,
			code:     503,
			contains: "provider says no",
		},
		{
			name:       "provider unreachable",
			setup:      func(f *fixture, _ *Request) { f.provider.server.Close() },
			reason:     credentialplugin.ReasonProviderUnavailable,
			code:       503,
			retryAfter: true,
			contains:   "cannot be reached",
		},
		{
			name:       "provider certificate is not signed by the registration CA",
			setup:      func(f *fixture, _ *Request) { f.regs.reg.CAData = newUnrelatedCA(f.provider.t) },
			reason:     credentialplugin.ReasonProviderUnavailable,
			code:       503,
			retryAfter: true,
			contains:   "cannot be reached",
		},
		{
			name:     "the gateway cannot get its own token",
			setup:    func(f *fixture, _ *Request) { f.tokens.err = errors.New("TokenRequest forbidden") },
			reason:   credentialplugin.ReasonProviderUnavailable,
			code:     503,
			contains: "TokenRequest forbidden",
		},
		{
			name:     "provider-config is not JSON",
			setup:    func(_ *fixture, req *Request) { req.Config = []byte("{not json") },
			reason:   credentialplugin.ReasonConfigInvalid,
			code:     503,
			contains: "not valid JSON",
		},
		{
			name:     "credential already expired",
			setup:    func(f *fixture, _ *Request) { f.provider.ttl = 10 * time.Second },
			reason:   credentialplugin.ReasonProviderUnavailable,
			code:     503,
			contains: "already expired",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			req := testRequest()
			c.setup(f, &req)
			_, err := f.resolver.Resolve(context.Background(), req)
			e := requireReason(t, err, c.reason, c.code)
			assert.Equal(t, c.retryAfter, e.RetryAfterSeconds > 0)
			assert.Contains(t, e.Message, `"test"`)
			if c.contains != "" {
				assert.Contains(t, e.Message, c.contains)
			}
			// A failure is not cached.
			_, _, ok := f.resolver.Peek(req)
			assert.False(t, ok)
		})
	}
}

func TestValidateEndpoint(t *testing.T) {
	assert.NoError(t, validateEndpoint("https://spoke:6443"))
	assert.Error(t, validateEndpoint("http://spoke:6443"))
	assert.Error(t, validateEndpoint("spoke:6443"))
	assert.Error(t, validateEndpoint("https://user:pw@spoke:6443"))
	assert.Error(t, validateEndpoint(""))
}

// newUnrelatedCA returns a self-signed CA that signed nothing in these tests.
func newUnrelatedCA(t *testing.T) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestRefreshCallsClusterInfoAgain(t *testing.T) {
	f := newFixture(t)
	_, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	info, cred := f.provider.calls()
	assert.Equal(t, 1, info)
	assert.Equal(t, 1, cred)

	// Past 80% of the life both calls are made again, so that a rotated CA
	// or a changed endpoint is picked up.
	f.clock.Advance(8 * time.Minute)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	info, cred = f.provider.calls()
	assert.Equal(t, 2, info)
	assert.Equal(t, 2, cred)
}

func TestSecretEndpointOrCAEditMakesNewEntry(t *testing.T) {
	f := newFixture(t)
	withBoth := testRequest()
	withBoth.Endpoint, withBoth.CAData = "https://old:6443", []byte("old-ca")
	access, err := f.resolver.Resolve(context.Background(), withBoth)
	require.NoError(t, err)
	assert.Equal(t, "https://old:6443", access.Endpoint)
	_, cred := f.provider.calls()
	assert.Equal(t, 1, cred)

	// The endpoint in the Secret is edited: the old entry is not used.
	edited := withBoth
	edited.Endpoint = "https://new:6443"
	access, err = f.resolver.Resolve(context.Background(), edited)
	require.NoError(t, err)
	assert.Equal(t, "https://new:6443", access.Endpoint)
	assert.Equal(t, "old-ca", string(access.CAData))
	_, cred = f.provider.calls()
	assert.Equal(t, 2, cred)
	// The provider was told the new endpoint.
	assert.Equal(t, "https://new:6443", f.provider.requests[len(f.provider.requests)-1].Endpoint)

	// The CA in the Secret is edited.
	edited.CAData = []byte("new-ca")
	access, err = f.resolver.Resolve(context.Background(), edited)
	require.NoError(t, err)
	assert.Equal(t, "new-ca", string(access.CAData))
	_, cred = f.provider.calls()
	assert.Equal(t, 3, cred)

	// The old entries are gone, and the new one is warm.
	_, _, ok := f.resolver.Peek(withBoth)
	assert.False(t, ok)
	_, err = f.resolver.Resolve(context.Background(), edited)
	require.NoError(t, err)
	_, cred = f.provider.calls()
	assert.Equal(t, 3, cred)

	// The endpoint and the CA are removed from the Secret: cluster-info
	// gives them again.
	access, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Equal(t, "https://spoke:6443", access.Endpoint)
	assert.Equal(t, "spoke-ca", string(access.CAData))
	info, _ := f.provider.calls()
	assert.Equal(t, 1, info)
}

func TestCacheKeyKeepsPartsApart(t *testing.T) {
	a := Request{Provider: "p", Cluster: "c", Config: []byte("ab"), Endpoint: "c"}
	b := Request{Provider: "p", Cluster: "c", Config: []byte("a"), Endpoint: "bc"}
	c := Request{Provider: "p", Cluster: "c", Config: []byte("a"), Endpoint: "b", CAData: []byte("c")}
	assert.NotEqual(t, cacheKey(a), cacheKey(b))
	assert.NotEqual(t, cacheKey(b), cacheKey(c))
	assert.Equal(t, cacheKey(a), cacheKey(Request{Provider: "p", Cluster: "c", Config: []byte("ab"), Endpoint: "c", TriggeredBy: "x"}))
}

func TestFailedRefreshBacksOff(t *testing.T) {
	f := newFixture(t)
	first, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	atomic.StoreInt32(&f.provider.failCode, 500)
	attempts := func() int {
		f.provider.mu.Lock()
		defer f.provider.mu.Unlock()
		return len(f.provider.requests)
	}
	base := attempts()

	// Past 80%: one failed attempt, then the cached credential.
	f.clock.Advance(8 * time.Minute)
	for i := 0; i < 5; i++ {
		access, err := f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
		assert.Same(t, first, access)
	}
	assert.Equal(t, base+1, attempts(), "requests inside the back-off must not reach the provider")

	// The back-off is 5s, then 10s, then 20s.
	for i, step := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second} {
		f.clock.Advance(step - time.Second)
		_, err = f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
		assert.Equal(t, base+1+i, attempts())
		f.clock.Advance(time.Second)
		_, err = f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
		assert.Equal(t, base+2+i, attempts())
	}

	// The provider is back: the next attempt after the back-off succeeds and
	// the back-off is forgotten.
	atomic.StoreInt32(&f.provider.failCode, 0)
	f.clock.Advance(40 * time.Second)
	fresh, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.NotSame(t, first, fresh)
	e := f.resolver.cache[cacheKey(testRequest())]
	assert.Zero(t, e.failures)
	assert.True(t, e.retryAt.IsZero())
}

func TestBackoffIsCapped(t *testing.T) {
	f := newFixture(t)
	f.provider.ttl = 2 * time.Hour
	_, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	// Keep the entry in use up to its refresh at 96 minutes.
	for i := 0; i < 4; i++ {
		f.clock.Advance(20 * time.Minute)
		_, err = f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
	}
	atomic.StoreInt32(&f.provider.failCode, 500)
	f.clock.Advance(20 * time.Minute)
	key := cacheKey(testRequest())
	for i := 0; i < 10; i++ {
		_, err = f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
		e := f.resolver.cache[key]
		assert.LessOrEqual(t, e.retryAt.Sub(f.clock.Now()), refreshBackoffMax)
		f.clock.Advance(e.retryAt.Sub(f.clock.Now()))
	}
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Equal(t, refreshBackoffMax, f.resolver.cache[key].retryAt.Sub(f.clock.Now()))
}

func TestAccessDeniedDropsTheCachedCredential(t *testing.T) {
	for name, ttl := range map[string]time.Duration{"with an expiry": 10 * time.Minute, "without an expiry": 0} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.provider.ttl = ttl
			_, err := f.resolver.Resolve(context.Background(), testRequest())
			require.NoError(t, err)

			// The provider now refuses the cluster. At the refresh the old
			// credential is dropped, long before it expires.
			atomic.StoreInt32(&f.provider.failCode, 403)
			f.clock.Advance(noExpiryRefresh)
			if ttl != 0 {
				f.clock.Advance(-2 * time.Minute)
			}
			_, err = f.resolver.Resolve(context.Background(), testRequest())
			requireReason(t, err, credentialplugin.ReasonAccessDenied, 403)
			_, _, ok := f.resolver.Peek(testRequest())
			assert.False(t, ok)

			// And it stays refused.
			_, err = f.resolver.Resolve(context.Background(), testRequest())
			requireReason(t, err, credentialplugin.ReasonAccessDenied, 403)
		})
	}
}

func TestNoExpiryStaleServingIsBounded(t *testing.T) {
	f := newFixture(t)
	f.provider.ttl = 0
	first, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	atomic.StoreInt32(&f.provider.failCode, 500)

	f.clock.Advance(noExpiryRefresh)
	stale, err := f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Same(t, first, stale)

	f.clock.Advance(noExpiryStale - time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)

	f.clock.Advance(time.Second)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	requireReason(t, err, credentialplugin.ReasonProviderUnavailable, 503)
	_, _, ok := f.resolver.Peek(testRequest())
	assert.False(t, ok)
}

func TestUnusedEntriesAreEvicted(t *testing.T) {
	f := newFixture(t)
	f.provider.ttl = 24 * time.Hour
	deleted := testRequest()
	deleted.Cluster = "deleted-cluster"
	for _, req := range []Request{testRequest(), deleted} {
		_, err := f.resolver.Resolve(context.Background(), req)
		require.NoError(t, err)
	}
	assert.Len(t, f.resolver.cache, 2)

	// One cluster keeps getting requests, the other gets none. A peek, which
	// is what a get or a list does, is not a use.
	for i := 0; i < 4; i++ {
		f.clock.Advance(idleTTL / 2)
		_, err := f.resolver.Resolve(context.Background(), testRequest())
		require.NoError(t, err)
		f.resolver.Peek(deleted)
	}
	assert.Len(t, f.resolver.cache, 1)
	_, _, ok := f.resolver.Peek(deleted)
	assert.False(t, ok)
	_, _, ok = f.resolver.Peek(testRequest())
	assert.True(t, ok)
	_, cred := f.provider.calls()
	assert.Equal(t, 2, cred)
}

func TestExpiredEntriesAreEvicted(t *testing.T) {
	f := newFixture(t)
	other := testRequest()
	other.Cluster = "other"
	_, err := f.resolver.Resolve(context.Background(), other)
	require.NoError(t, err)

	// Long past its expiry, a request for another cluster sweeps it out.
	f.clock.Advance(time.Hour)
	_, err = f.resolver.Resolve(context.Background(), testRequest())
	require.NoError(t, err)
	assert.Len(t, f.resolver.cache, 1)
}

func TestRedirectIsNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			f := newFixture(t)
			var leaked int32
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&leaked, 1)
			}))
			defer target.Close()
			redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+r.URL.Path, code)
			}))
			defer redirecting.Close()
			f.regs.reg.Endpoint = redirecting.URL

			_, err := f.resolver.Resolve(context.Background(), testRequest())
			e := requireReason(t, err, credentialplugin.ReasonProviderUnavailable, 503)
			assert.Contains(t, e.Message, "redirect")
			// Nothing was sent to where the redirect points: not the
			// provider-config and not the token.
			assert.Zero(t, atomic.LoadInt32(&leaked))
			info, cred := f.provider.calls()
			assert.Zero(t, info+cred)
		})
	}
}
