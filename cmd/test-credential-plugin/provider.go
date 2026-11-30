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
	"net/url"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

// testConfig is the provider-config of the test provider. It holds what a
// real provider would get from its cloud.
type testConfig struct {
	// Endpoint is the URL of the spoke's API server.
	Endpoint string `json:"endpoint"`
	// CAData is the spoke's PEM CA bundle, base64 encoded.
	CAData []byte `json:"caData"`
	// Token is a ServiceAccount token of the spoke.
	Token string `json:"token"`
}

// testProvider returns what its config holds, with a short expiry. It needs
// no cloud. It is for tests only.
type testProvider struct {
	ttl             time.Duration
	allowedClusters map[string]struct{}
	now             func() time.Time
}

func newTestProvider(ttl time.Duration, allowedClusters string) *testProvider {
	p := &testProvider{ttl: ttl, allowedClusters: map[string]struct{}{}, now: time.Now}
	for _, c := range strings.Split(allowedClusters, ",") {
		if c = strings.TrimSpace(c); c != "" {
			p.allowedClusters[c] = struct{}{}
		}
	}
	return p
}

// check is what every call does first: the config, then the allowlist.
func (p *testProvider) check(req *credentialplugin.CredentialRequest) (*testConfig, error) {
	cfg := &testConfig{}
	if err := credentialplugin.DecodeConfig(req.Config, cfg); err != nil {
		// The decode error may quote the config, which holds a token.
		return nil, credentialplugin.NewInvalidConfigError("config must be a JSON object with endpoint, caData (base64) and token")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, credentialplugin.NewInvalidConfigError("config.endpoint must be an https URL")
	}
	if len(cfg.CAData) == 0 {
		return nil, credentialplugin.NewInvalidConfigError("config.caData is required")
	}
	if cfg.Token == "" {
		return nil, credentialplugin.NewInvalidConfigError("config.token is required")
	}
	// An empty allowlist refuses every cluster.
	if _, ok := p.allowedClusters[req.Cluster]; !ok {
		return nil, credentialplugin.NewDeniedError("cluster %q is not on the allowlist of the test provider", req.Cluster)
	}
	return cfg, nil
}

func (p *testProvider) Mint(_ context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	if req.Endpoint != "" && req.Endpoint != cfg.Endpoint {
		return nil, credentialplugin.NewInvalidConfigError("the endpoint of the request does not match config.endpoint")
	}
	expiry := metav1.NewTime(p.now().Add(p.ttl))
	return &credentialplugin.Credential{Token: cfg.Token, ExpirationTimestamp: &expiry}, nil
}

func (p *testProvider) ClusterInfo(_ context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	return &credentialplugin.ClusterInfo{Endpoint: cfg.Endpoint, CAData: cfg.CAData}, nil
}
