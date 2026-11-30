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

// Package provider is the GCP cluster credential plugin: access to a GKE
// cluster through the provider's workload identity. It is a placeholder:
// config, allowlist, order of checks and error mapping are real, the cloud
// calls are not implemented yet.
package provider

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/allowlist"
)

// Name is the provider name: the value of the registration label and the
// last part of the audience.
const Name = "gcp"

// Config is the provider-config of a GKE cluster.
type Config struct {
	// ProjectID is the project of the cluster.
	ProjectID string `json:"projectId"`
	// Location is the region or the zone of the cluster.
	Location string `json:"location"`
	// ClusterName is the name of the GKE cluster.
	ClusterName string `json:"clusterName"`
	// ServiceAccountEmail is the Google service account to impersonate.
	// Empty means the provider's own identity.
	ServiceAccountEmail string `json:"serviceAccountEmail,omitempty"`
}

var (
	projectIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// locationPattern takes a region (us-central1) or a zone (us-central1-a).
	locationPattern = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+(-[a-z])?$`)
	// clusterNamePattern is the GKE rule for a cluster name.
	clusterNamePattern    = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$`)
	serviceAccountPattern = regexp.MustCompile(`^[a-z0-9-]+@[a-z0-9.-]+\.gserviceaccount\.com$`)
)

// ParseConfig decodes and validates a provider-config. It mirrors the
// #ProviderConfig definition in template.cue.
func ParseConfig(raw []byte) (*Config, error) {
	cfg := &Config{}
	if err := credentialplugin.DecodeConfig(raw, cfg); err != nil {
		return nil, fmt.Errorf("config is not valid: %v", err)
	}
	var problems []string
	if !projectIDPattern.MatchString(cfg.ProjectID) {
		problems = append(problems, "projectId must be a Google Cloud project ID")
	}
	if !locationPattern.MatchString(cfg.Location) {
		problems = append(problems, "location must be a region or a zone, for example us-central1 or us-central1-a")
	}
	if !clusterNamePattern.MatchString(cfg.ClusterName) {
		problems = append(problems, "clusterName must be a GKE cluster name")
	}
	if cfg.ServiceAccountEmail != "" && !serviceAccountPattern.MatchString(cfg.ServiceAccountEmail) {
		problems = append(problems, "serviceAccountEmail must be the email of a Google service account")
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("config is not valid: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

// ClusterID is how an allowlist entry names a GKE cluster.
func (c *Config) ClusterID() string {
	return c.ProjectID + "/" + c.Location + "/" + c.ClusterName
}

// Allowlist is the provider's own config. It is mounted from a ConfigMap and
// is never part of a cluster Secret. In both lists an entry may hold the
// placeholder {cluster}, which stands for the name of the requesting
// cluster, and the match is exact.
type Allowlist struct {
	// AllowedClusters are the GKE clusters this provider may give access to,
	// as <projectId>/<location>/<clusterName>. Empty refuses every cluster.
	AllowedClusters []string `json:"allowedClusters"`
	// AllowedServiceAccounts are the Google service accounts this provider
	// may impersonate. It applies only to a config that names one. Empty
	// refuses every impersonation.
	AllowedServiceAccounts []string `json:"allowedServiceAccounts"`
}

// Empty reports whether the allowlist refuses everything.
func (a *Allowlist) Empty() bool {
	return a == nil || len(a.AllowedClusters) == 0
}

// Check returns why the requesting cluster may not use the config, or nil.
// The cluster must be on allowedClusters. When the config names a service
// account to impersonate, that must also be on allowedServiceAccounts.
func (a *Allowlist) Check(cluster string, cfg *Config) error {
	if a == nil || !allowlist.Match(a.AllowedClusters, cluster, cfg.ClusterID()) {
		return fmt.Errorf("GKE cluster %q is not on the allowlist of provider %s for cluster %q", cfg.ClusterID(), Name, cluster)
	}
	if cfg.ServiceAccountEmail != "" && !allowlist.Match(a.AllowedServiceAccounts, cluster, cfg.ServiceAccountEmail) {
		return fmt.Errorf("service account %q is not on the allowlist of provider %s for cluster %q", cfg.ServiceAccountEmail, Name, cluster)
	}
	return nil
}

// AllowlistSource returns the current allowlist.
type AllowlistSource func() (*Allowlist, error)

// FileAllowlist reads the allowlist from a mounted YAML file on every call,
// so that a change to the ConfigMap needs no restart.
func FileAllowlist(path string) AllowlistSource {
	return func() (*Allowlist, error) {
		list := &Allowlist{}
		if err := allowlist.LoadFile(path, list); err != nil {
			return nil, err
		}
		return list, nil
	}
}

// Cloud is what the provider needs from Google Cloud. It is the only part
// that is not implemented yet: an implementation with the Google SDK
// replaces PlaceholderCloud and nothing else changes.
//
// What the real implementation has to do:
//
//  1. Identity. Use the pod's workload identity (GKE Workload Identity, or
//     Workload Identity Federation outside GKE). Ready must fail until that
//     identity can get a token.
//  2. Impersonation, only when the config has serviceAccountEmail. Exchange
//     the pod's identity for a token of that service account with the IAM
//     Credentials API (generateAccessToken). The pod's identity needs the
//     Service Account Token Creator role on it.
//  3. DescribeCluster. Call the GKE "get cluster" API for projectId /
//     location / clusterName. Return the endpoint (https:// plus the
//     address) and the decoded masterAuth.clusterCaCertificate.
//  4. Token. Return the OAuth access token of the identity from step 1 or 2,
//     with the cloud-platform scope, and the expiry Google gave for it. The
//     identity needs a role that lets it use the cluster, such as
//     Kubernetes Engine Viewer, or a Kubernetes RBAC binding.
//
// The rule learned from AWS: never report an expiry later than the moment
// the credential really stops working. cluster-gateway keeps a credential
// until 30 seconds before the expiry it was told. Report the expiry of the
// token itself. A token taken from a cache has less than its full life
// left: report what is left, not the full life.
//
// Return a *credentialplugin.Error to choose the answer: Denied when Google
// refuses the identity or the impersonation (403), InvalidConfig when the
// cluster does not exist (400), Unavailable when Google cannot be reached
// (503). Any other error is answered with a 500 and no detail.
type Cloud interface {
	// DescribeCluster returns the endpoint and the CA of the GKE cluster.
	DescribeCluster(ctx context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error)
	// Token returns a bearer token for the cluster and the moment it stops
	// working.
	Token(ctx context.Context, cfg *Config) (token string, expiry time.Time, err error)
}
