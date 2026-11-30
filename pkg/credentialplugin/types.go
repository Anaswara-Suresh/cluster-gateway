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

// Package credentialplugin is the contract between cluster-gateway and a
// cluster credential plugin (a "provider"). A provider is a separate pod that
// answers two HTTPS calls: credential and cluster-info. The package holds
// plain data only, so that a provider can import it without pulling in the
// gateway.
package credentialplugin

import (
	"bytes"
	"encoding/json"
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clientauthv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"

	"github.com/oam-dev/cluster-gateway/pkg/config"
)

const (
	// VersionV1alpha1 is the only protocol version so far.
	VersionV1alpha1 = "v1alpha1"

	// KindCredentialRequest is the kind of the body of both calls.
	KindCredentialRequest = "CredentialRequest"

	// PathCredential is the path of the credential call under a version.
	PathCredential = "/credential"
	// PathClusterInfo is the path of the cluster-info call under a version.
	PathClusterInfo = "/cluster-info"

	// CapabilityCredential is served by every provider.
	CapabilityCredential = "credential"
	// CapabilityClusterInfo marks a provider that serves cluster-info.
	CapabilityClusterInfo = "clusterInfo"

	// HeaderRequestID carries the request ID, which both sides log.
	HeaderRequestID = "X-Request-ID"

	// ExecCredentialAPIVersion and ExecCredentialKind identify the answer of
	// the credential call.
	ExecCredentialAPIVersion = "client.authentication.k8s.io/v1"
	ExecCredentialKind       = "ExecCredential"
)

// SupportedVersions lists the protocol versions this build speaks.
var SupportedVersions = []string{VersionV1alpha1}

// APIGroup is the group of the request objects.
func APIGroup() string {
	return "credentialplugin." + config.MetaApiGroupName
}

// APIVersion is the apiVersion of a request for the given protocol version.
func APIVersion(version string) string {
	return APIGroup() + "/" + version
}

// CredentialPath is the URL path of the credential call.
func CredentialPath(version string) string {
	return "/" + version + PathCredential
}

// ClusterInfoPath is the URL path of the cluster-info call.
func ClusterInfoPath(version string) string {
	return "/" + version + PathClusterInfo
}

// Audience is the audience of the ServiceAccount token that cluster-gateway
// sends to the named provider. A token for one provider is no use at another.
func Audience(provider string) string {
	return "cluster-gateway." + config.MetaApiGroupName + "/credential-plugin/" + provider
}

// CredentialRequest is the body of the credential and the cluster-info call.
// Endpoint is empty on a cluster-info call.
type CredentialRequest struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	// Cluster is the name of the cluster, which is the name of its Secret.
	Cluster string `json:"cluster"`
	// Endpoint is the endpoint cluster-gateway will present the credential to.
	Endpoint string `json:"endpoint,omitempty"`
	// Config is the provider-config value of the Secret, unchanged.
	Config json.RawMessage `json:"config,omitempty"`
	// RequestID is logged by both sides.
	RequestID string `json:"requestID,omitempty"`
	// TriggeredBy is for audit only. The credential is shared by every caller
	// of the cluster, so a provider must not authorize on it.
	TriggeredBy string `json:"triggeredBy,omitempty"`
}

// Credential is what a provider mints: a bearer token, or a client
// certificate and key, with an optional expiry.
type Credential = clientauthv1.ExecCredentialStatus

// ExecCredential is the answer of the credential call.
type ExecCredential = clientauthv1.ExecCredential

// NewExecCredential wraps a credential in the answer of the credential call.
func NewExecCredential(status *Credential) *ExecCredential {
	return &ExecCredential{
		TypeMeta: metav1.TypeMeta{
			APIVersion: ExecCredentialAPIVersion,
			Kind:       ExecCredentialKind,
		},
		Status: status,
	}
}

// ClusterInfo is the answer of the cluster-info call.
type ClusterInfo struct {
	// Endpoint is the URL of the cluster's API server.
	Endpoint string `json:"endpoint"`
	// CAData is the PEM CA bundle. It is base64 in JSON.
	CAData []byte `json:"caData"`
}

// ErrorResponse is the body of every error a provider returns.
type ErrorResponse struct {
	Message string `json:"message"`
}

// DecodeConfig decodes the config of a request into a provider's config
// struct. It is strict, like the closed #ProviderConfig definition in the
// provider's template.cue: an unknown key is an error.
func DecodeConfig(raw json.RawMessage, out interface{}) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("config is required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}
