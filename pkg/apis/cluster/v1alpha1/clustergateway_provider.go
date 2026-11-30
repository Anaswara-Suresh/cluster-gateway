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
	"errors"
	"fmt"
	"net/http"
	"strconv"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apiserver/pkg/endpoints/request"
	utilfeature "k8s.io/apiserver/pkg/util/feature"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/config"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/resolver"
	"github.com/oam-dev/cluster-gateway/pkg/featuregates"
)

// ProviderAccessResolver gets access to a Provider cluster. Resolve may call
// the provider. Peek never does.
//
// +k8s:deepcopy-gen=false
type ProviderAccessResolver interface {
	Resolve(ctx context.Context, req resolver.Request) (*resolver.Access, error)
	Peek(req resolver.Request) (endpoint string, caData []byte, ok bool)
}

// providerAccessResolver is replaced in tests. When it is nil the resolver
// of the running gateway is used.
var providerAccessResolver ProviderAccessResolver

func getProviderAccessResolver() ProviderAccessResolver {
	if providerAccessResolver != nil {
		return providerAccessResolver
	}
	return resolver.Default()
}

func providerPluginsEnabled() bool {
	return utilfeature.DefaultMutableFeatureGate.Enabled(featuregates.ClusterCredentialPlugins)
}

func isProviderCluster(c *ClusterGateway) bool {
	return c.Spec.Access.Credential != nil && c.Spec.Access.Credential.Type == CredentialTypeProvider
}

// secretAccess returns the resolver request of a Provider cluster, with the
// endpoint and the CA exactly as its Secret holds them, and whether the
// cluster is reached by a fixed endpoint.
func secretAccess(cluster *ClusterGateway) (resolver.Request, bool) {
	in := resolver.Request{
		Cluster:  cluster.Name,
		Provider: cluster.Spec.Provider,
		Config:   cluster.Spec.ProviderConfig,
	}
	endpoint := cluster.Spec.Access.Endpoint
	if endpoint == nil || endpoint.Type != ClusterEndpointTypeConst {
		return in, false
	}
	if endpoint.Const != nil {
		in.Endpoint = endpoint.Const.Address
		in.CAData = endpoint.Const.CABundle
	}
	return in, true
}

// withCachedProviderAccess returns the cluster with the endpoint and the CA
// its provider gave, where the Secret has none and the cache holds them. It
// never calls a provider. The result is for API responses only: the proxy
// must resolve from what the Secret holds, or cluster-info would never be
// called again.
func withCachedProviderAccess(cluster *ClusterGateway) *ClusterGateway {
	if cluster == nil || !isProviderCluster(cluster) || !providerPluginsEnabled() {
		return cluster
	}
	in, fixedEndpoint := secretAccess(cluster)
	if !fixedEndpoint || (len(in.Endpoint) > 0 && len(in.CAData) > 0) {
		return cluster
	}
	endpoint, caData, ok := getProviderAccessResolver().Peek(in)
	if !ok {
		return cluster
	}
	out := cluster.DeepCopy()
	if out.Spec.Access.Endpoint.Const == nil {
		out.Spec.Access.Endpoint.Const = &ClusterEndpointConst{}
	}
	if len(in.Endpoint) == 0 {
		out.Spec.Access.Endpoint.Const.Address = endpoint
	}
	if len(in.CAData) == 0 {
		out.Spec.Access.Endpoint.Const.CABundle = caData
	}
	return out
}

// resolveProviderCluster returns a copy of the cluster that holds what the
// provider gave: the credential, and the endpoint and CA when the Secret has
// none. The cluster it is given is not changed. On failure it returns the
// Status the proxied request gets.
func resolveProviderCluster(req *http.Request, cluster *ClusterGateway) (*ClusterGateway, *metav1.Status) {
	providerName := cluster.Spec.Provider
	if !providerPluginsEnabled() {
		return nil, newProviderStatus(cluster.Name, &resolver.Error{
			Reason: credentialplugin.ReasonFeatureDisabled,
			Code:   http.StatusServiceUnavailable,
			Message: fmt.Sprintf("cluster %q uses credential provider %q, which needs the %s feature gate of cluster-gateway, and the gate is off",
				cluster.Name, providerName, featuregates.ClusterCredentialPlugins),
		})
	}

	in, fixedEndpoint := secretAccess(cluster)
	if !fixedEndpoint {
		// Any other endpoint type, such as the cluster-proxy tunnel, connects
		// without verifying the server certificate. A credential from a
		// provider is presented only to an endpoint verified against a CA.
		endpointType := ClusterEndpointType("")
		if cluster.Spec.Access.Endpoint != nil {
			endpointType = cluster.Spec.Access.Endpoint.Type
		}
		return nil, newProviderStatus(cluster.Name, &resolver.Error{
			Reason: credentialplugin.ReasonConfigInvalid,
			Code:   http.StatusServiceUnavailable,
			Message: fmt.Sprintf("cluster %q uses credential provider %q with the endpoint type %q: a provider cluster needs the endpoint type %q, because its credential is presented only to an endpoint verified against a CA",
				cluster.Name, providerName, endpointType, ClusterEndpointTypeConst),
		})
	}
	if user, ok := request.UserFrom(req.Context()); ok && user != nil {
		in.TriggeredBy = user.GetName()
	}

	access, err := getProviderAccessResolver().Resolve(req.Context(), in)
	if err != nil {
		var resolveErr *resolver.Error
		if !errors.As(err, &resolveErr) {
			resolveErr = &resolver.Error{
				Reason:  credentialplugin.ReasonProviderUnavailable,
				Code:    http.StatusServiceUnavailable,
				Message: fmt.Sprintf("provider %q: %v", providerName, err),
			}
		}
		klog.Warningf("cannot get access to cluster %q: %s: %s", cluster.Name, resolveErr.Reason, resolveErr.Message)
		return nil, newProviderStatus(cluster.Name, resolveErr)
	}

	// What the Secret holds always wins over what the provider gave.
	address, caBundle := in.Endpoint, in.CAData
	if len(address) == 0 {
		address = access.Endpoint
	}
	if len(caBundle) == 0 {
		caBundle = access.CAData
	}
	if len(address) == 0 || len(caBundle) == 0 {
		return nil, newProviderStatus(cluster.Name, &resolver.Error{
			Reason:  credentialplugin.ReasonProviderUnavailable,
			Code:    http.StatusServiceUnavailable,
			Message: fmt.Sprintf("provider %q gave no endpoint or no CA for cluster %q", providerName, cluster.Name),
		})
	}

	out := cluster.DeepCopy()
	var proxyURL *string
	if out.Spec.Access.Endpoint.Const != nil {
		proxyURL = out.Spec.Access.Endpoint.Const.ProxyURL
	}
	// Insecure is never set and the CA is never empty: the credential is
	// presented only to an endpoint verified against the CA.
	out.Spec.Access.Endpoint.Const = &ClusterEndpointConst{
		Address:  address,
		CABundle: caBundle,
		ProxyURL: proxyURL,
	}
	if len(access.Token) > 0 {
		out.Spec.Access.Credential = &ClusterAccessCredential{
			Type:                CredentialTypeServiceAccountToken,
			ServiceAccountToken: access.Token,
		}
	} else {
		out.Spec.Access.Credential = &ClusterAccessCredential{
			Type: CredentialTypeX509Certificate,
			X509: &X509{
				Certificate: access.ClientCertificateData,
				PrivateKey:  access.ClientKeyData,
			},
		}
	}
	return out, nil
}

// newProviderStatus builds the Status of a request that could not get
// access. The first cause holds the reason a client reports.
func newProviderStatus(cluster string, e *resolver.Error) *metav1.Status {
	reason := metav1.StatusReasonServiceUnavailable
	if e.Code == http.StatusForbidden {
		reason = metav1.StatusReasonForbidden
	}
	return &metav1.Status{
		TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"},
		Status:   metav1.StatusFailure,
		Code:     int32(e.Code),
		Reason:   reason,
		Message:  e.Message,
		Details: &metav1.StatusDetails{
			Name:  cluster,
			Group: config.MetaApiGroupName,
			Kind:  config.MetaApiResourceName,
			Causes: []metav1.StatusCause{{
				Type:    metav1.CauseType(e.Reason),
				Message: e.Message,
			}},
			RetryAfterSeconds: int32(e.RetryAfterSeconds),
		},
	}
}

func writeProviderStatus(w http.ResponseWriter, status *metav1.Status) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if status.Details != nil && status.Details.RetryAfterSeconds > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(status.Details.RetryAfterSeconds)))
	}
	w.WriteHeader(int(status.Code))
	if err := json.NewEncoder(w).Encode(status); err != nil {
		klog.Errorf("failed writing the status of a provider failure: %v", err)
	}
}
