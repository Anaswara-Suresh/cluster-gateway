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

package v1alpha1

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/util/feature"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/component-base/featuregate/testing"

	"github.com/oam-dev/cluster-gateway/pkg/common"
	"github.com/oam-dev/cluster-gateway/pkg/config"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/resolver"
	"github.com/oam-dev/cluster-gateway/pkg/featuregates"
	"github.com/oam-dev/cluster-gateway/pkg/options"
	"github.com/oam-dev/cluster-gateway/pkg/util/cert"
	"github.com/oam-dev/cluster-gateway/pkg/util/singleton"
)

const testProviderConfig = `{"clusterName":"spoke-b","token":"config-secret"}`

type fakeProviderResolver struct {
	mu       sync.Mutex
	access   *resolver.Access
	err      error
	requests []resolver.Request

	peekEndpoint string
	peekCA       []byte
	peeks        []resolver.Request
}

func (f *fakeProviderResolver) Resolve(_ context.Context, req resolver.Request) (*resolver.Access, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	return f.access, f.err
}

func (f *fakeProviderResolver) Peek(req resolver.Request) (string, []byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peeks = append(f.peeks, req)
	return f.peekEndpoint, f.peekCA, f.peekEndpoint != ""
}

func setProviderResolver(t *testing.T, r ProviderAccessResolver) {
	old := providerAccessResolver
	providerAccessResolver = r
	t.Cleanup(func() { providerAccessResolver = old })
}

func providerSecret(data map[string]string) *corev1.Secret {
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNamespace,
			Name:      testName,
			Labels: map[string]string{
				common.LabelKeyClusterCredentialType: string(CredentialTypeProvider),
			},
		},
		Data: map[string][]byte{},
	}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

func withEndpointTypeLabel(s *corev1.Secret, endpointType ClusterEndpointType) *corev1.Secret {
	s.Labels[common.LabelKeyClusterEndpointType] = string(endpointType)
	return s
}

func TestConvertProviderSecret(t *testing.T) {
	cases := []struct {
		name             string
		gate             bool
		secret           *corev1.Secret
		peekEndpoint     string
		peekCA           string
		expectedFailure  bool
		expectedEndpoint string
		expectedCA       string
	}{
		{
			name:   "no endpoint and no CA is not an error and is not insecure",
			secret: providerSecret(map[string]string{"provider": "aws", "provider-config": testProviderConfig}),
		},
		{
			name: "endpoint-type Const label with no endpoint is not an error and is not insecure",
			secret: withEndpointTypeLabel(
				providerSecret(map[string]string{"provider": "aws", "provider-config": testProviderConfig}),
				ClusterEndpointTypeConst),
		},
		{
			name: "endpoint-type Const label with the endpoint and CA from the cache",
			gate: true,
			secret: withEndpointTypeLabel(
				providerSecret(map[string]string{"provider": "aws", "provider-config": testProviderConfig}),
				ClusterEndpointTypeConst),
			peekEndpoint:     "https://cached:6443",
			peekCA:           "cached-ca",
			expectedEndpoint: "https://cached:6443",
			expectedCA:       "cached-ca",
		},
		{
			name: "endpoint and CA from the Secret",
			secret: providerSecret(map[string]string{
				"provider": "aws", "provider-config": testProviderConfig,
				"endpoint": testEndpoint, "ca.crt": testCAData,
			}),
			expectedEndpoint: testEndpoint,
			expectedCA:       testCAData,
		},
		{
			name: "endpoint without CA is not insecure",
			secret: providerSecret(map[string]string{
				"provider": "aws", "provider-config": testProviderConfig, "endpoint": testEndpoint,
			}),
			expectedEndpoint: testEndpoint,
		},
		{
			name:             "endpoint and CA from the cache when the gate is on",
			gate:             true,
			secret:           providerSecret(map[string]string{"provider": "aws", "provider-config": testProviderConfig}),
			peekEndpoint:     "https://cached:6443",
			peekCA:           "cached-ca",
			expectedEndpoint: "https://cached:6443",
			expectedCA:       "cached-ca",
		},
		{
			name:         "the cache is not read when the gate is off",
			secret:       providerSecret(map[string]string{"provider": "aws", "provider-config": testProviderConfig}),
			peekEndpoint: "https://cached:6443",
			peekCA:       "cached-ca",
		},
		{
			name:            "missing provider name fails",
			secret:          providerSecret(map[string]string{"provider-config": testProviderConfig}),
			expectedFailure: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, c.gate)
			fake := &fakeProviderResolver{peekEndpoint: c.peekEndpoint, peekCA: []byte(c.peekCA)}
			setProviderResolver(t, fake)

			gw, err := convertFromSecret(c.secret)
			if c.expectedFailure {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			// convert never calls a provider and never reads the cache: the
			// proxy must see only what the Secret holds.
			assert.Empty(t, fake.requests)
			assert.Empty(t, fake.peeks)
			assert.Equal(t, string(c.secret.Data["endpoint"]), gw.Spec.Access.Endpoint.Const.Address)
			assert.Equal(t, string(c.secret.Data["ca.crt"]), string(gw.Spec.Access.Endpoint.Const.CABundle))
			assert.Nil(t, gw.Spec.Access.Endpoint.Const.Insecure)
			assert.Equal(t, testProviderConfig, string(gw.Spec.ProviderConfig))
			raw := gw

			// What Get and List return adds the cached endpoint and CA.
			gw = toAPIObject(raw)
			assert.Empty(t, fake.requests)
			assert.Nil(t, gw.Spec.ProviderConfig)
			// The object for the proxy is not changed by that.
			assert.Equal(t, string(c.secret.Data["endpoint"]), raw.Spec.Access.Endpoint.Const.Address)

			assert.Equal(t, "aws", gw.Spec.Provider)
			require.NotNil(t, gw.Spec.Access.Credential)
			assert.Equal(t, CredentialTypeProvider, gw.Spec.Access.Credential.Type)
			assert.Empty(t, gw.Spec.Access.Credential.ServiceAccountToken)
			assert.Nil(t, gw.Spec.Access.Credential.X509)

			require.NotNil(t, gw.Spec.Access.Endpoint)
			require.NotNil(t, gw.Spec.Access.Endpoint.Const)
			assert.Equal(t, ClusterEndpointTypeConst, gw.Spec.Access.Endpoint.Type)
			assert.Nil(t, gw.Spec.Access.Endpoint.Const.Insecure)
			assert.Equal(t, c.expectedEndpoint, gw.Spec.Access.Endpoint.Const.Address)
			assert.Equal(t, c.expectedCA, string(gw.Spec.Access.Endpoint.Const.CABundle))

			// The config is internal: it is never serialized.
			for _, obj := range []*ClusterGateway{raw, gw} {
				data, err := json.Marshal(obj)
				require.NoError(t, err)
				assert.NotContains(t, string(data), "config-secret")
			}
		})
	}
}

func TestRedactCredential(t *testing.T) {
	cases := []struct {
		name string
		in   *ClusterAccessCredential
	}{
		{
			name: "token",
			in:   &ClusterAccessCredential{Type: CredentialTypeServiceAccountToken, ServiceAccountToken: "secret-token"},
		},
		{
			name: "x509",
			in: &ClusterAccessCredential{Type: CredentialTypeX509Certificate,
				X509: &X509{Certificate: []byte("secret-cert"), PrivateKey: []byte("secret-key")}},
		},
		{
			name: "dynamic",
			in:   &ClusterAccessCredential{Type: CredentialTypeDynamic, ServiceAccountToken: "secret-token"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gw := &ClusterGateway{Spec: ClusterGatewaySpec{
				Access: ClusterAccess{
					Endpoint:   &ClusterEndpoint{Type: ClusterEndpointTypeConst},
					Credential: c.in,
				},
				ProviderConfig: []byte("secret-config"),
			}}
			out := redactCredential(gw)
			assert.Equal(t, c.in.Type, out.Spec.Access.Credential.Type)
			raw, err := json.Marshal(out)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "secret-")
			assert.Nil(t, out.Spec.ProviderConfig)
			// The input keeps its credential for the proxy.
			assert.Same(t, c.in, gw.Spec.Access.Credential)

			table := printClusterGateway(out)
			raw, err = json.Marshal(table)
			require.NoError(t, err)
			assert.NotContains(t, string(raw), "secret-")
		})
	}
	assert.Nil(t, redactCredential(nil))
}

func providerCluster() *ClusterGateway {
	return &ClusterGateway{
		ObjectMeta: metav1.ObjectMeta{Name: "myName"},
		Spec: ClusterGatewaySpec{
			Provider:       "test",
			ProviderConfig: []byte(testProviderConfig),
			Access: ClusterAccess{
				Endpoint: &ClusterEndpoint{
					Type:  ClusterEndpointTypeConst,
					Const: &ClusterEndpointConst{},
				},
				Credential: &ClusterAccessCredential{Type: CredentialTypeProvider},
			},
		},
	}
}

func TestProxyProviderCluster(t *testing.T) {
	var receivingReq *http.Request
	endpointSvr := httptest.NewTLSServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		receivingReq = req
		resp.WriteHeader(200)
		_, _ = resp.Write([]byte("ok"))
	}))
	defer endpointSvr.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: endpointSvr.Certificate().Raw})

	cases := []struct {
		name               string
		gate               bool
		access             *resolver.Access
		err                error
		expectedCode       int
		expectedReason     credentialplugin.Reason
		expectedRetryAfter string
		expectedCalls      int
	}{
		{
			name:           "gate off is refused and names the gate",
			gate:           false,
			expectedCode:   http.StatusServiceUnavailable,
			expectedReason: credentialplugin.ReasonFeatureDisabled,
		},
		{
			name:          "resolved token, endpoint and CA are used",
			gate:          true,
			access:        &resolver.Access{Endpoint: endpointSvr.URL, CAData: caPEM, Token: "minted-token"},
			expectedCode:  http.StatusOK,
			expectedCalls: 1,
		},
		{
			name: "access denied is a 403",
			gate: true,
			err: &resolver.Error{Reason: credentialplugin.ReasonAccessDenied, Code: http.StatusForbidden,
				Message: `provider "test": role is not on the allowlist`},
			expectedCode:   http.StatusForbidden,
			expectedReason: credentialplugin.ReasonAccessDenied,
			expectedCalls:  1,
		},
		{
			name: "unreachable provider is a 503 with Retry-After",
			gate: true,
			err: &resolver.Error{Reason: credentialplugin.ReasonProviderUnavailable, Code: http.StatusServiceUnavailable,
				Message: `provider "test": the provider cannot be reached`, RetryAfterSeconds: 5},
			expectedCode:       http.StatusServiceUnavailable,
			expectedReason:     credentialplugin.ReasonProviderUnavailable,
			expectedRetryAfter: "5",
			expectedCalls:      1,
		},
		{
			name:           "an untyped error is a 503",
			gate:           true,
			err:            errors.New("boom"),
			expectedCode:   http.StatusServiceUnavailable,
			expectedReason: credentialplugin.ReasonProviderUnavailable,
			expectedCalls:  1,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, c.gate)
			fake := &fakeProviderResolver{access: c.access, err: c.err}
			setProviderResolver(t, fake)
			receivingReq = nil

			shared := providerCluster()
			before := shared.DeepCopy()
			ctx := request.WithRequestInfo(context.TODO(), &request.RequestInfo{Verb: "get"})
			gwProxy := &ClusterGatewayProxy{Parent: &fakeParentStorage{obj: shared}}
			handler, err := gwProxy.Connect(ctx, "myName", &ClusterGatewayProxyOptions{Path: "/abc"}, nil)
			require.NoError(t, err)
			svr := httptest.NewServer(handler)
			defer svr.Close()

			proxyReq, err := http.NewRequest(http.MethodGet, svr.URL+apiPrefix+"myName"+apiSuffix+"/foo", nil)
			require.NoError(t, err)
			proxyReq.Header.Set("Authorization", "Bearer caller-token")
			resp, err := svr.Client().Do(proxyReq)
			require.NoError(t, err)
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			require.NoError(t, err)

			assert.Equal(t, c.expectedCode, resp.StatusCode)
			assert.Len(t, fake.requests, c.expectedCalls)
			// The shared object is never changed.
			assert.Equal(t, before, shared)

			if c.expectedCode == http.StatusOK {
				assert.Equal(t, "ok", string(data))
				require.NotNil(t, receivingReq)
				assert.Equal(t, []string{"Bearer minted-token"}, receivingReq.Header.Values("Authorization"))
				assert.Equal(t, "myName", fake.requests[0].Cluster)
				assert.Equal(t, "test", fake.requests[0].Provider)
				assert.Equal(t, testProviderConfig, string(fake.requests[0].Config))
				// The Secret has no endpoint and no CA: none is passed on.
				assert.Empty(t, fake.requests[0].Endpoint)
				assert.Empty(t, fake.requests[0].CAData)
				return
			}

			assert.Nil(t, receivingReq)
			assert.Equal(t, c.expectedRetryAfter, resp.Header.Get("Retry-After"))
			status := &metav1.Status{}
			require.NoError(t, json.Unmarshal(data, status))
			assert.Equal(t, "Status", status.Kind)
			assert.Equal(t, int32(c.expectedCode), status.Code)
			require.NotNil(t, status.Details)
			require.Len(t, status.Details.Causes, 1)
			assert.Equal(t, metav1.CauseType(c.expectedReason), status.Details.Causes[0].Type)
			assert.NotEmpty(t, status.Details.Causes[0].Message)
			if c.expectedReason == credentialplugin.ReasonFeatureDisabled {
				assert.Contains(t, status.Message, string(featuregates.ClusterCredentialPlugins))
			}
			// A client reads the cause from the error it gets.
			statusErr := apierrors.FromObject(status)
			assert.Equal(t, c.expectedCode == http.StatusForbidden, apierrors.IsForbidden(statusErr))
			assert.Equal(t, c.expectedCode == http.StatusServiceUnavailable, apierrors.IsServiceUnavailable(statusErr))
		})
	}
}

func TestProxyProviderClusterX509(t *testing.T) {
	k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, true)
	setProviderResolver(t, &fakeProviderResolver{access: &resolver.Access{
		Endpoint: "https://spoke:6443", CAData: []byte("ca"),
		ClientCertificateData: []byte("cert"), ClientKeyData: []byte("key"),
	}})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	out, status := resolveProviderCluster(req, providerCluster())
	require.Nil(t, status)
	assert.Equal(t, CredentialTypeX509Certificate, out.Spec.Access.Credential.Type)
	assert.Equal(t, "cert", string(out.Spec.Access.Credential.X509.Certificate))
	assert.Equal(t, "key", string(out.Spec.Access.Credential.X509.PrivateKey))
	assert.Equal(t, "https://spoke:6443", out.Spec.Access.Endpoint.Const.Address)
	assert.Equal(t, "ca", string(out.Spec.Access.Endpoint.Const.CABundle))
	assert.Nil(t, out.Spec.Access.Endpoint.Const.Insecure)
}

func TestProxyConnectKeepsLookupErrors(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		assert func(t *testing.T, err error)
	}{
		{
			name: "not found stays not found",
			err:  apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "myName"),
			assert: func(t *testing.T, err error) {
				assert.True(t, apierrors.IsNotFound(err))
				assert.Equal(t, "no such cluster myName", err.Error())
			},
		},
		{
			name: "a conversion error keeps its cause",
			err:  errors.New("missing secret data key: provider"),
			assert: func(t *testing.T, err error) {
				assert.False(t, apierrors.IsNotFound(err))
				assert.True(t, apierrors.IsInternalError(err))
				assert.Contains(t, err.Error(), "missing secret data key: provider")
			},
		},
		{
			name: "a status error is passed on",
			err:  apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "myName", errors.New("no")),
			assert: func(t *testing.T, err error) {
				assert.True(t, apierrors.IsForbidden(err))
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := request.WithRequestInfo(context.TODO(), &request.RequestInfo{Verb: "get"})
			gwProxy := &ClusterGatewayProxy{Parent: &fakeParentStorage{err: c.err}}
			_, err := gwProxy.Connect(ctx, "myName", &ClusterGatewayProxyOptions{Path: "/abc"}, nil)
			require.Error(t, err)
			c.assert(t, err)
		})
	}
}

// TestProviderClusterProxyEndpointIsRefused: the cluster-proxy tunnel does
// not verify the server certificate, so a provider's credential is never
// sent through it.
func TestProviderClusterProxyEndpointIsRefused(t *testing.T) {
	k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, true)
	for name, endpoint := range map[string]*ClusterEndpoint{
		"ClusterProxy": {Type: ClusterEndpointTypeClusterProxy},
		"unknown type": {Type: "Other"},
		"no endpoint":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeProviderResolver{access: &resolver.Access{Token: "minted-token"}}
			setProviderResolver(t, fake)
			cluster := providerCluster()
			cluster.Spec.Access.Endpoint = endpoint

			out, status := resolveProviderCluster(httptest.NewRequest(http.MethodGet, "/", nil), cluster)
			assert.Nil(t, out)
			require.NotNil(t, status)
			assert.Equal(t, int32(http.StatusServiceUnavailable), status.Code)
			require.Len(t, status.Details.Causes, 1)
			assert.Equal(t, metav1.CauseType(credentialplugin.ReasonConfigInvalid), status.Details.Causes[0].Type)
			assert.Contains(t, status.Message, "endpoint type")
			// The provider is never asked for a credential.
			assert.Empty(t, fake.requests)
		})
	}

	// The same through a Secret, as the proxy reads it.
	secret := withEndpointTypeLabel(
		providerSecret(map[string]string{"provider": "test", "provider-config": testProviderConfig}),
		ClusterEndpointTypeClusterProxy)
	gw, err := convertFromSecret(secret)
	require.NoError(t, err)
	fake := &fakeProviderResolver{access: &resolver.Access{Token: "minted-token"}}
	setProviderResolver(t, fake)
	_, status := resolveProviderCluster(httptest.NewRequest(http.MethodGet, "/", nil), gw)
	require.NotNil(t, status)
	assert.Empty(t, fake.requests)
}

// TestResolvedClusterIsAlwaysVerified: whatever the provider answers, the
// cluster the proxy uses has a CA and is not insecure, and what the Secret
// holds wins.
func TestResolvedClusterIsAlwaysVerified(t *testing.T) {
	k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, true)
	cases := []struct {
		name             string
		secretEndpoint   string
		secretCA         string
		access           *resolver.Access
		refused          bool
		expectedEndpoint string
		expectedCA       string
	}{
		{name: "both from the provider", access: &resolver.Access{Endpoint: "https://provider:6443", CAData: []byte("provider-ca"), Token: "t"},
			expectedEndpoint: "https://provider:6443", expectedCA: "provider-ca"},
		{name: "the Secret's endpoint and CA win over other values", secretEndpoint: "https://secret:6443", secretCA: "secret-ca",
			access:           &resolver.Access{Endpoint: "https://stale:6443", CAData: []byte("stale-ca"), Token: "t"},
			expectedEndpoint: "https://secret:6443", expectedCA: "secret-ca"},
		{name: "the Secret's endpoint wins, the CA is the provider's", secretEndpoint: "https://secret:6443",
			access:           &resolver.Access{Endpoint: "https://provider:6443", CAData: []byte("provider-ca"), Token: "t"},
			expectedEndpoint: "https://secret:6443", expectedCA: "provider-ca"},
		{name: "no CA from anywhere is refused", secretEndpoint: "https://secret:6443",
			access: &resolver.Access{Endpoint: "https://secret:6443", Token: "t"}, refused: true},
		{name: "no endpoint from anywhere is refused", secretCA: "secret-ca",
			access: &resolver.Access{CAData: []byte("secret-ca"), Token: "t"}, refused: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake := &fakeProviderResolver{access: c.access}
			setProviderResolver(t, fake)
			cluster := providerCluster()
			cluster.Spec.Access.Endpoint.Const.Address = c.secretEndpoint
			if c.secretCA != "" {
				cluster.Spec.Access.Endpoint.Const.CABundle = []byte(c.secretCA)
			}
			out, status := resolveProviderCluster(httptest.NewRequest(http.MethodGet, "/", nil), cluster)
			require.Len(t, fake.requests, 1)
			// The resolver is told exactly what the Secret holds.
			assert.Equal(t, c.secretEndpoint, fake.requests[0].Endpoint)
			assert.Equal(t, c.secretCA, string(fake.requests[0].CAData))
			if c.refused {
				require.NotNil(t, status)
				assert.Nil(t, out)
				return
			}
			require.Nil(t, status)
			assert.Equal(t, c.expectedEndpoint, out.Spec.Access.Endpoint.Const.Address)
			assert.Equal(t, c.expectedCA, string(out.Spec.Access.Endpoint.Const.CABundle))
			assert.Nil(t, out.Spec.Access.Endpoint.Const.Insecure)
			cfg, err := NewConfigFromCluster(context.Background(), out)
			require.NoError(t, err)
			assert.False(t, cfg.Insecure)
			assert.Equal(t, c.expectedCA, string(cfg.CAData))
		})
	}
}

// rotatingProvider is a provider whose cluster-info answer changes.
type rotatingProvider struct {
	mu        sync.Mutex
	clock     *time.Time
	ca        string
	infoCalls int
	credCalls int
}

func (p *rotatingProvider) handle(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1alpha1/cluster-info":
		p.infoCalls++
		_ = json.NewEncoder(w).Encode(&credentialplugin.ClusterInfo{Endpoint: "https://spoke:6443", CAData: []byte(p.ca)})
	case "/v1alpha1/credential":
		p.credCalls++
		expiry := metav1.NewTime(p.clock.Add(10 * time.Minute))
		_ = json.NewEncoder(w).Encode(credentialplugin.NewExecCredential(&credentialplugin.Credential{Token: "minted-token", ExpirationTimestamp: &expiry}))
	}
}

type staticRegistrations struct {
	reg *credentialplugin.Registration
}

func (s staticRegistrations) Get(context.Context, string) (*credentialplugin.Registration, error) {
	return s.reg, nil
}

type staticTokens struct{}

func (staticTokens) Token(context.Context, string) (string, error) { return "gateway-token", nil }

// TestProxyPathCallsClusterInfoAgainOnRefresh goes the way a proxied
// request goes, with the real resolver: GetWithCredential, convert, Resolve.
// The Secret has no endpoint and no CA. What the cache holds must not be
// taken for Secret values, or cluster-info would never be called again and
// a rotated CA would not be seen until a restart.
func TestProxyPathCallsClusterInfoAgainOnRefresh(t *testing.T) {
	k8stesting.SetFeatureGateDuringTest(t, feature.DefaultMutableFeatureGate, featuregates.ClusterCredentialPlugins, true)
	options.OCMIntegration = false
	config.SecretNamespace = testNamespace

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	provider := &rotatingProvider{clock: &now, ca: "ca-1"}
	svr := httptest.NewTLSServer(http.HandlerFunc(provider.handle))
	defer svr.Close()
	setProviderResolver(t, resolver.New(resolver.Options{
		Registrations: staticRegistrations{&credentialplugin.Registration{
			Name:             "test",
			Endpoint:         svr.URL,
			CAData:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: svr.Certificate().Raw}),
			ProtocolVersions: []string{"v1alpha1"},
			Capabilities:     []string{"credential", "clusterInfo"},
		}},
		Tokens:     staticTokens{},
		HTTPClient: resolver.NewHTTPClient,
		Now:        func() time.Time { return now },
	}))

	secret := withEndpointTypeLabel(
		providerSecret(map[string]string{"provider": "test", "provider-config": testProviderConfig}),
		ClusterEndpointTypeConst)
	singleton.SetSecretControl(cert.NewDirectApiSecretControl(testNamespace, fake.NewSimpleClientset(secret)))
	storage := &ClusterGateway{}
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	proxied := func() *ClusterGateway {
		gw, err := storage.GetWithCredential(context.Background(), testName)
		require.NoError(t, err)
		// The proxy sees only what the Secret holds: nothing.
		assert.Empty(t, gw.Spec.Access.Endpoint.Const.Address)
		assert.Empty(t, gw.Spec.Access.Endpoint.Const.CABundle)
		out, status := resolveProviderCluster(req, gw)
		require.Nil(t, status)
		return out
	}

	out := proxied()
	assert.Equal(t, "ca-1", string(out.Spec.Access.Endpoint.Const.CABundle))
	assert.Equal(t, 1, provider.infoCalls)
	assert.Equal(t, 1, provider.credCalls)

	// Warm: no provider call. A get shows the cached endpoint and CA, and
	// that does not call the provider either.
	proxied()
	shown, err := storage.Get(context.Background(), testName, &metav1.GetOptions{})
	require.NoError(t, err)
	assert.Equal(t, "https://spoke:6443", shown.(*ClusterGateway).Spec.Access.Endpoint.Const.Address)
	assert.Equal(t, "ca-1", string(shown.(*ClusterGateway).Spec.Access.Endpoint.Const.CABundle))
	assert.Equal(t, 1, provider.infoCalls)
	assert.Equal(t, 1, provider.credCalls)

	// The CA rotates. Past 80% of the life the refresh asks cluster-info
	// again and the new CA is used.
	provider.mu.Lock()
	provider.ca = "ca-2"
	provider.mu.Unlock()
	now = now.Add(8*time.Minute + time.Second)
	out = proxied()
	assert.Equal(t, 2, provider.infoCalls)
	assert.Equal(t, 2, provider.credCalls)
	assert.Equal(t, "ca-2", string(out.Spec.Access.Endpoint.Const.CABundle))
}
