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

// ReportedTokenLife is the expiry the provider reports for an EKS token.
// EKS accepts the token for 15 minutes.
const ReportedTokenLife = 14 * time.Minute

// Cloud is what the provider needs from AWS. Both calls assume the role in
// the config with its external ID first. An error that is not a
// *credentialplugin.Error is answered as a 500.
type Cloud interface {
	// DescribeCluster returns the endpoint and the CA of the EKS cluster.
	DescribeCluster(ctx context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error)
	// PresignToken returns an EKS bearer token for the cluster.
	PresignToken(ctx context.Context, cfg *Config) (string, error)
}

// Provider serves the two calls of the contract for AWS.
type Provider struct {
	cloud     Cloud
	allowlist AllowlistSource
	now       func() time.Time
}

// New builds the provider.
func New(cloud Cloud, allowlist AllowlistSource) *Provider {
	return &Provider{cloud: cloud, allowlist: allowlist, now: time.Now}
}

// check is what every call does before it touches AWS: the config against
// the schema, then the role against the allowlist.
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
	if !list.Allows(req.Cluster, cfg.RoleARN) {
		return nil, credentialplugin.NewDeniedError("role %q is not on the allowlist of provider aws for cluster %q", cfg.RoleARN, req.Cluster)
	}
	return cfg, nil
}

// Mint assumes the role and presigns an STS request as the EKS token.
func (p *Provider) Mint(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	issued := p.now()
	token, err := p.cloud.PresignToken(ctx, cfg)
	if err != nil {
		return nil, err
	}
	expiry := metav1.NewTime(issued.Add(ReportedTokenLife))
	return &credentialplugin.Credential{Token: token, ExpirationTimestamp: &expiry}, nil
}

// ClusterInfo assumes the role and describes the cluster.
func (p *Provider) ClusterInfo(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error) {
	cfg, err := p.check(req)
	if err != nil {
		return nil, err
	}
	return p.cloud.DescribeCluster(ctx, cfg)
}
