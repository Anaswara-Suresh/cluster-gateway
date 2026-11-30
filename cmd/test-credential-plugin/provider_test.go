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

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/resolver"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/server"
)

// caData is base64 of "spoke-ca".
const validConfig = `{"endpoint":"https://spoke:6443","caData":"c3Bva2UtY2E=","token":"spoke-token"}`

func TestTestProvider(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		allowed  string
		cluster  string
		config   string
		endpoint string
		kind     credentialplugin.ErrorKind
	}{
		{name: "allowed cluster", allowed: "spoke-a, spoke-b", cluster: "spoke-b", config: validConfig},
		{name: "matching endpoint", allowed: "spoke-b", cluster: "spoke-b", config: validConfig, endpoint: "https://spoke:6443"},
		{name: "cluster not on the allowlist", allowed: "spoke-a", cluster: "spoke-b", config: validConfig, kind: credentialplugin.ErrorKindDenied},
		{name: "empty allowlist allows none", allowed: "", cluster: "spoke-b", config: validConfig, kind: credentialplugin.ErrorKindDenied},
		{name: "not JSON", allowed: "spoke-b", cluster: "spoke-b", config: `{`, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "no config", allowed: "spoke-b", cluster: "spoke-b", config: ``, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "unknown field", allowed: "spoke-b", cluster: "spoke-b", config: `{"endpoint":"https://spoke:6443","caData":"c3Bva2UtY2E=","token":"spoke-token","x":1}`, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "http endpoint", allowed: "spoke-b", cluster: "spoke-b", config: `{"endpoint":"http://spoke:6443","caData":"c3Bva2UtY2E=","token":"spoke-token"}`, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "no CA", allowed: "spoke-b", cluster: "spoke-b", config: `{"endpoint":"https://spoke:6443","token":"spoke-token"}`, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "no token", allowed: "spoke-b", cluster: "spoke-b", config: `{"endpoint":"https://spoke:6443","caData":"c3Bva2UtY2E="}`, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "an invalid config is reported before the allowlist", allowed: "", cluster: "spoke-b", config: `{}`, kind: credentialplugin.ErrorKindInvalidConfig},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := newTestProvider(2*time.Minute, c.allowed)
			p.now = func() time.Time { return now }
			req := &credentialplugin.CredentialRequest{Cluster: c.cluster, Config: json.RawMessage(c.config), Endpoint: c.endpoint}

			cred, credErr := p.Mint(context.Background(), req)
			info, infoErr := p.ClusterInfo(context.Background(), req)
			if c.kind != "" {
				for _, err := range []error{credErr, infoErr} {
					e, ok := credentialplugin.AsError(err)
					require.True(t, ok)
					assert.Equal(t, c.kind, e.Kind)
					assert.NotContains(t, e.Message, "spoke-token")
				}
				return
			}
			require.NoError(t, credErr)
			require.NoError(t, infoErr)
			assert.Equal(t, "spoke-token", cred.Token)
			assert.Equal(t, now.Add(2*time.Minute), cred.ExpirationTimestamp.Time)
			assert.Equal(t, "https://spoke:6443", info.Endpoint)
			assert.Equal(t, "spoke-ca", string(info.CAData))
		})
	}
}

func TestTestProviderEndpointMismatch(t *testing.T) {
	p := newTestProvider(time.Minute, "spoke-b")
	_, err := p.Mint(context.Background(), &credentialplugin.CredentialRequest{
		Cluster: "spoke-b", Config: json.RawMessage(validConfig), Endpoint: "https://other:6443",
	})
	e, ok := credentialplugin.AsError(err)
	require.True(t, ok)
	assert.Equal(t, credentialplugin.ErrorKindInvalidConfig, e.Kind)
}

const (
	testAudience = "cluster-gateway.cluster.core.oam.dev/credential-plugin/test"
	gatewayUser  = "system:serviceaccount:vela-system:cluster-gateway"
)

type staticReviewer map[string]string

func (s staticReviewer) Review(_ context.Context, token string, audiences []string) (*server.ReviewResult, error) {
	user, ok := s[token]
	return &server.ReviewResult{Authenticated: ok, Username: user, Audiences: audiences}, nil
}

type staticRegistration struct {
	reg *credentialplugin.Registration
}

func (s staticRegistration) Get(context.Context, string) (*credentialplugin.Registration, error) {
	return s.reg, nil
}

type staticToken string

func (s staticToken) Token(context.Context, string) (string, error) { return string(s), nil }

// TestGatewayToTestProvider runs the gateway's resolver against the test
// provider behind the server helper, over TLS: the whole provider flow
// without a cluster.
func TestGatewayToTestProvider(t *testing.T) {
	opts := server.NewOptions()
	opts.Audience = testAudience
	opts.AllowedCallers = []string{gatewayUser}
	opts.Reviewer = staticReviewer{"gateway-token": gatewayUser, "intruder-token": "system:serviceaccount:default:intruder"}
	provider := newTestProvider(2*time.Minute, "spoke-b")
	svr := httptest.NewTLSServer(server.New(opts, provider, provider).Handler())
	defer svr.Close()

	reg := &credentialplugin.Registration{
		Name:             "test",
		Endpoint:         svr.URL,
		CAData:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: svr.Certificate().Raw}),
		ProtocolVersions: []string{"v1alpha1"},
		Capabilities:     []string{"credential", "clusterInfo"},
	}
	newResolver := func(token string) *resolver.Resolver {
		return resolver.New(resolver.Options{
			Registrations: staticRegistration{reg},
			Tokens:        staticToken(token),
			HTTPClient:    resolver.NewHTTPClient,
		})
	}
	request := func(cluster, config string) resolver.Request {
		return resolver.Request{Cluster: cluster, Provider: "test", Config: []byte(config)}
	}
	reasonOf := func(err error) (credentialplugin.Reason, int) {
		var e *resolver.Error
		require.True(t, errors.As(err, &e), "%v", err)
		assert.NotContains(t, e.Message, "spoke-token")
		return e.Reason, e.Code
	}

	// The endpoint and the CA come from cluster-info, the token from credential.
	access, err := newResolver("gateway-token").Resolve(context.Background(), request("spoke-b", validConfig))
	require.NoError(t, err)
	assert.Equal(t, "https://spoke:6443", access.Endpoint)
	assert.Equal(t, "spoke-ca", string(access.CAData))
	assert.Equal(t, "spoke-token", access.Token)
	assert.WithinDuration(t, time.Now().Add(2*time.Minute), access.Expiration, 10*time.Second)

	// A cluster that is not on the allowlist gets a 403.
	_, err = newResolver("gateway-token").Resolve(context.Background(), request("spoke-c", validConfig))
	reason, code := reasonOf(err)
	assert.Equal(t, credentialplugin.ReasonAccessDenied, reason)
	assert.Equal(t, 403, code)

	// A config the provider rejects.
	_, err = newResolver("gateway-token").Resolve(context.Background(), request("spoke-b", `{"endpoint":"https://spoke:6443"}`))
	reason, code = reasonOf(err)
	assert.Equal(t, credentialplugin.ReasonConfigInvalid, reason)
	assert.Equal(t, 503, code)

	// A caller that is not cluster-gateway is refused.
	_, err = newResolver("intruder-token").Resolve(context.Background(), request("spoke-b", validConfig))
	reason, code = reasonOf(err)
	assert.Equal(t, credentialplugin.ReasonAccessDenied, reason)
	assert.Equal(t, 403, code)

	// A token the cluster does not know.
	_, err = newResolver("garbage").Resolve(context.Background(), request("spoke-b", validConfig))
	reason, code = reasonOf(err)
	assert.Equal(t, credentialplugin.ReasonProviderUnavailable, reason)
	assert.Equal(t, 503, code)
}

// TestNotInAReleaseImageOrChart fails when the test provider, or its
// manifests under e2e/testprovider, are named by anything that makes a
// release: the Dockerfiles of the released binaries, the charts, or the
// image workflows. The released Dockerfiles copy cmd/ into their build
// stage, but build one main.go and copy only that binary into the image.
func TestNotInAReleaseImageOrChart(t *testing.T) {
	root := filepath.Join("..", "..")
	var files []string
	for _, pattern := range []string{
		"cmd/apiserver/Dockerfile",
		"cmd/addon-manager/Dockerfile",
		"Makefile",
		".github/workflows/*",
	} {
		matches, err := filepath.Glob(filepath.Join(root, pattern))
		require.NoError(t, err)
		files = append(files, matches...)
	}
	require.NoError(t, filepath.Walk(filepath.Join(root, "charts"), func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	require.Greater(t, len(files), 5, "the release files were not found")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, name := range []string{"test-credential-plugin", "testprovider"} {
			assert.NotContains(t, string(raw), name, "%s must not name the test provider", file)
		}
	}

	// The released images build exactly one binary each, by name.
	for file, binary := range map[string]string{
		"cmd/apiserver/Dockerfile":     "cmd/apiserver/main.go",
		"cmd/addon-manager/Dockerfile": "cmd/addon-manager/main.go",
	} {
		raw, err := os.ReadFile(filepath.Join(root, file))
		require.NoError(t, err)
		assert.Contains(t, string(raw), binary)
		assert.False(t, strings.Contains(string(raw), "./cmd/..."), "%s must not build every command", file)
	}
}
