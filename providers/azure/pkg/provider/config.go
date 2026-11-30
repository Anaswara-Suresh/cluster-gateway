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

// Package provider is the Azure cluster credential plugin: access to an AKS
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
const Name = "azure"

// Config is the provider-config of an AKS cluster.
type Config struct {
	// SubscriptionID is the subscription of the cluster, a GUID.
	SubscriptionID string `json:"subscriptionId"`
	// ResourceGroup is the resource group of the cluster.
	ResourceGroup string `json:"resourceGroup"`
	// ClusterName is the name of the AKS cluster.
	ClusterName string `json:"clusterName"`
	// TenantID is the Entra ID tenant, a GUID. Empty means the tenant of the
	// provider's own identity.
	TenantID string `json:"tenantId,omitempty"`
	// ClientID is the client ID of the user-assigned managed identity, or
	// workload identity, to act as. Empty means the provider's own identity.
	ClientID string `json:"clientId,omitempty"`
}

const guid = `[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`

var (
	guidPattern = regexp.MustCompile(`^` + guid + `$`)
	// resourceGroupPattern is the Azure rule: up to 90 characters, and the
	// last one is not a period.
	resourceGroupPattern = regexp.MustCompile(`^[A-Za-z0-9_().-]{0,89}[A-Za-z0-9_()-]$`)
	// clusterNamePattern is the AKS rule for a cluster name.
	clusterNamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$`)
)

// ParseConfig decodes and validates a provider-config. It mirrors the
// #ProviderConfig definition in template.cue.
func ParseConfig(raw []byte) (*Config, error) {
	cfg := &Config{}
	if err := credentialplugin.DecodeConfig(raw, cfg); err != nil {
		return nil, fmt.Errorf("config is not valid: %v", err)
	}
	var problems []string
	if !guidPattern.MatchString(cfg.SubscriptionID) {
		problems = append(problems, "subscriptionId must be a GUID")
	}
	if !resourceGroupPattern.MatchString(cfg.ResourceGroup) {
		problems = append(problems, "resourceGroup must be an Azure resource group name")
	}
	if !clusterNamePattern.MatchString(cfg.ClusterName) {
		problems = append(problems, "clusterName must be an AKS cluster name")
	}
	if cfg.TenantID != "" && !guidPattern.MatchString(cfg.TenantID) {
		problems = append(problems, "tenantId must be a GUID")
	}
	if cfg.ClientID != "" && !guidPattern.MatchString(cfg.ClientID) {
		problems = append(problems, "clientId must be a GUID")
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("config is not valid: %s", strings.Join(problems, "; "))
	}
	return cfg, nil
}

// ClusterID is how an allowlist entry names an AKS cluster.
func (c *Config) ClusterID() string {
	return c.SubscriptionID + "/" + c.ResourceGroup + "/" + c.ClusterName
}

// Allowlist is the provider's own config. It is mounted from a ConfigMap and
// is never part of a cluster Secret.
//
// In every list an entry may hold the placeholder {cluster}, which stands
// for the name of the requesting cluster. An entry must match in full: there
// are no wildcards and no prefixes. The match ignores case in all three
// lists, because Azure ignores case in GUIDs, resource group names and
// resource names.
type Allowlist struct {
	// AllowedClusters are the AKS clusters this provider may give access to,
	// as <subscriptionId>/<resourceGroup>/<clusterName>. It applies to every
	// request. Empty refuses every cluster.
	AllowedClusters []string `json:"allowedClusters"`
	// AllowedClientIDs are the client IDs of the managed identities this
	// provider may act as. It applies only to a config that sets clientId.
	// Empty refuses every config that sets one.
	AllowedClientIDs []string `json:"allowedClientIds"`
	// AllowedTenantIDs are the Entra ID tenants this provider may get tokens
	// in. It applies only to a config that sets tenantId. Empty refuses
	// every config that sets one.
	AllowedTenantIDs []string `json:"allowedTenantIds"`
}

// Empty reports whether the allowlist refuses everything.
func (a *Allowlist) Empty() bool {
	return a == nil || len(a.AllowedClusters) == 0
}

// matchFold is allowlist.Match without regard to case.
func matchFold(entries []string, cluster, value string) bool {
	lowered := make([]string, len(entries))
	for i, entry := range entries {
		lowered[i] = strings.ToLower(entry)
	}
	return allowlist.Match(lowered, strings.ToLower(cluster), strings.ToLower(value))
}

// Check returns why the requesting cluster may not use the config, or nil.
// The cluster must be on allowedClusters in every case. A config that
// chooses the identity (clientId) or the tenant (tenantId) must also have
// that choice on its own list: otherwise whoever can write a cluster Secret
// could pick another team's managed identity.
func (a *Allowlist) Check(cluster string, cfg *Config) error {
	if a == nil || !matchFold(a.AllowedClusters, cluster, cfg.ClusterID()) {
		return fmt.Errorf("AKS cluster %q is not on the allowlist of provider %s for cluster %q", cfg.ClusterID(), Name, cluster)
	}
	if cfg.ClientID != "" && !matchFold(a.AllowedClientIDs, cluster, cfg.ClientID) {
		return fmt.Errorf("clientId %q is not on the allowlist of provider %s for cluster %q", cfg.ClientID, Name, cluster)
	}
	if cfg.TenantID != "" && !matchFold(a.AllowedTenantIDs, cluster, cfg.TenantID) {
		return fmt.Errorf("tenantId %q is not on the allowlist of provider %s for cluster %q", cfg.TenantID, Name, cluster)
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

// Cloud is what the provider needs from Azure. It is the only part that is
// not implemented yet: an implementation with the Azure SDK replaces
// PlaceholderCloud and nothing else changes.
//
// What the real implementation has to do:
//
//  1. Identity. Use the pod's workload identity (the federated token that
//     Azure Workload Identity mounts), as the identity in clientId when the
//     config has one, in the tenant in tenantId when the config has one.
//     The provider has already checked both against its allowlist: use
//     them only as they arrive in the Config, and add no fallback that
//     picks another identity or tenant.
//     Ready must fail until that identity can get a token.
//  2. DescribeCluster. Call the AKS "get managed cluster" API for
//     subscriptionId / resourceGroup / clusterName. Return the API server
//     endpoint and the cluster CA. The CA is in the cluster's kubeconfig
//     (the list cluster user credentials call), not in the managed cluster
//     object itself.
//  3. Token. Get an Entra ID access token for the AKS server application
//     (the AKS AAD server application ID as the scope), and return it with
//     the expiry Entra ID gave for it. The cluster must use Entra ID
//     authentication, and the identity needs an Azure RBAC role, or a
//     Kubernetes RBAC binding, on the cluster.
//
// The rule learned from AWS: never report an expiry later than the moment
// the credential really stops working. cluster-gateway keeps a credential
// until 30 seconds before the expiry it was told. Report the expiry of the
// token itself, and when anything the token depends on ends sooner, report
// that.
//
// Return a *credentialplugin.Error to choose the answer: Denied when Azure
// refuses the identity (403), InvalidConfig when the cluster does not exist
// (400), Unavailable when Azure cannot be reached (503). Any other error is
// answered with a 500 and no detail.
type Cloud interface {
	// DescribeCluster returns the endpoint and the CA of the AKS cluster.
	DescribeCluster(ctx context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error)
	// Token returns a bearer token for the cluster and the moment it stops
	// working.
	Token(ctx context.Context, cfg *Config) (token string, expiry time.Time, err error)
}
