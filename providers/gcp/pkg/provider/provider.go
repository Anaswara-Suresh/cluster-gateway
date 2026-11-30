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

package provider

import (
	"context"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

// Provider serves the two calls of the contract. Nothing in it is specific
// to a cloud call: those are behind Cloud.
type Provider struct {
	cloud     Cloud
	allowlist AllowlistSource
}

// New builds the provider.
func New(cloud Cloud, allowlist AllowlistSource) *Provider {
	return &Provider{cloud: cloud, allowlist: allowlist}
}

// check is what every call does before it touches the cloud: the config
// against the schema, then the allowlist.
func (p *Provider) check(req *credentialplugin.CredentialRequest) (*Config, error) {
	cfg, err := ParseConfig(req.Config)
	if err != nil {
		return nil, credentialplugin.NewInvalidConfigError("%v", err)
	}
	list, err := p.allowlist()
	if err != nil {
		klog.Errorf("cannot read the allowlist: %v", err)
		return nil, credentialplugin.NewUnavailableError("the provider's allowlist cannot be read")
	}
	if err := list.Check(req.Cluster, cfg); err != nil {
		return nil, credentialplugin.NewDeniedError("%v", err)
	}
	return cfg, nil
}

// Mint returns a bearer token for the cluster, with the expiry the cloud
// gave for it.
func (p *Provider) Mint(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	token, expiry, err := p.cloud.Token(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if token == "" || expiry.IsZero() {
		// cluster-gateway keeps a credential until its expiry. A token with
		// no known expiry would be used after it stopped working.
		return nil, credentialplugin.NewUnavailableError("provider %q: the cloud returned a token without an expiry", Name)
	}
	return &credentialplugin.Credential{Token: token, ExpirationTimestamp: &metav1.Time{Time: expiry}}, nil
}

// ClusterInfo returns the endpoint and the CA of the cluster.
func (p *Provider) ClusterInfo(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	return p.cloud.DescribeCluster(ctx, cfg)
}

// PlaceholderCloud is the Cloud until the real one exists. Its identity is
// always ready, so the pod becomes ready and the flow can be exercised up
// to the cloud call, which answers with a 503.
type PlaceholderCloud struct{}

// NewPlaceholderCloud returns the placeholder.
func NewPlaceholderCloud() *PlaceholderCloud {
	return &PlaceholderCloud{}
}

// Ready always succeeds. The real implementation reports ready only when
// the pod's cloud identity can be used.
func (*PlaceholderCloud) Ready(context.Context) error {
	return nil
}

// DescribeCluster is not implemented yet.
func (*PlaceholderCloud) DescribeCluster(context.Context, *Config) (*credentialplugin.ClusterInfo, error) {
	return nil, credentialplugin.NewUnavailableError("provider %q is a placeholder: cluster-info is not implemented yet", Name)
}

// Token is not implemented yet.
func (*PlaceholderCloud) Token(context.Context, *Config) (string, time.Time, error) {
	return "", time.Time{}, credentialplugin.NewUnavailableError("provider %q is a placeholder: minting is not implemented yet", Name)
}
