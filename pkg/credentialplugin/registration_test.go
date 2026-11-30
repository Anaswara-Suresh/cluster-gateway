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

package credentialplugin

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func testRegistration(name, provider string, mutate func(cm *corev1.ConfigMap)) corev1.ConfigMap {
	cm := corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vela-system",
			Name:      name,
			Labels:    map[string]string{RegistrationLabelKey(): provider},
		},
		Data: map[string]string{
			RegistrationKeyEndpoint:         "https://provider-aws.vela-system.svc:8443\n",
			RegistrationKeyCA:               "ca-pem",
			RegistrationKeyProtocolVersions: "v1alpha1, v1beta1",
			RegistrationKeyCapabilities:     "credential,clusterInfo",
			RegistrationKeyTemplate:         "#ProviderConfig: {}",
		},
	}
	if mutate != nil {
		mutate(&cm)
	}
	return cm
}

func TestNames(t *testing.T) {
	assert.Equal(t, "cluster.core.oam.dev/cluster-credential-plugin", RegistrationLabelKey())
	assert.Equal(t, "credentialplugin.cluster.core.oam.dev/v1alpha1", APIVersion(VersionV1alpha1))
	assert.Equal(t, "/v1alpha1/credential", CredentialPath(VersionV1alpha1))
	assert.Equal(t, "/v1alpha1/cluster-info", ClusterInfoPath(VersionV1alpha1))
	assert.Equal(t, "cluster-gateway.cluster.core.oam.dev/credential-plugin/aws", Audience("aws"))
}

func TestParseRegistration(t *testing.T) {
	cases := []struct {
		name     string
		mutate   func(cm *corev1.ConfigMap)
		contains string
	}{
		{name: "valid"},
		{
			name: "CA in binaryData",
			mutate: func(cm *corev1.ConfigMap) {
				delete(cm.Data, RegistrationKeyCA)
				cm.BinaryData = map[string][]byte{RegistrationKeyCA: []byte("ca-pem")}
			},
		},
		{
			name:     "no label",
			mutate:   func(cm *corev1.ConfigMap) { cm.Labels = nil },
			contains: "label",
		},
		{
			name:     "plain http endpoint",
			mutate:   func(cm *corev1.ConfigMap) { cm.Data[RegistrationKeyEndpoint] = "http://provider:8080" },
			contains: "https",
		},
		{
			name:     "no endpoint",
			mutate:   func(cm *corev1.ConfigMap) { delete(cm.Data, RegistrationKeyEndpoint) },
			contains: "https",
		},
		{
			name:     "no CA",
			mutate:   func(cm *corev1.ConfigMap) { delete(cm.Data, RegistrationKeyCA) },
			contains: "ca.crt",
		},
		{
			name:     "no protocol versions",
			mutate:   func(cm *corev1.ConfigMap) { cm.Data[RegistrationKeyProtocolVersions] = " , " },
			contains: "protocolVersions",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cm := testRegistration("cluster-credential-plugin-aws", "aws", c.mutate)
			reg, err := ParseRegistration(&cm)
			if c.contains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.contains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "aws", reg.Name)
			assert.Equal(t, "https://provider-aws.vela-system.svc:8443", reg.Endpoint)
			assert.Equal(t, "ca-pem", string(reg.CAData))
			assert.Equal(t, []string{"v1alpha1", "v1beta1"}, reg.ProtocolVersions)
			assert.True(t, reg.HasCapability(CapabilityCredential))
			assert.True(t, reg.HasCapability(CapabilityClusterInfo))
			assert.False(t, reg.HasCapability("other"))
			assert.Equal(t, "#ProviderConfig: {}", reg.Template)
		})
	}
}

func TestSelectRegistration(t *testing.T) {
	cases := []struct {
		name     string
		cms      []corev1.ConfigMap
		contains string
	}{
		{
			name: "one match",
			cms: []corev1.ConfigMap{
				testRegistration("cluster-credential-plugin-aws", "aws", nil),
				testRegistration("cluster-credential-plugin-gcp", "gcp", nil),
			},
		},
		{
			name:     "no match",
			cms:      []corev1.ConfigMap{testRegistration("cluster-credential-plugin-gcp", "gcp", nil)},
			contains: `provider "aws" is not registered`,
		},
		{
			name: "two matches",
			cms: []corev1.ConfigMap{
				testRegistration("second", "aws", nil),
				testRegistration("first", "aws", nil),
			},
			contains: `provider "aws" has 2 registrations (first, second), using none of them`,
		},
		{
			name: "one invalid match",
			cms: []corev1.ConfigMap{testRegistration("cluster-credential-plugin-aws", "aws", func(cm *corev1.ConfigMap) {
				delete(cm.Data, RegistrationKeyCA)
			})},
			contains: "ca.crt",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reg, err := SelectRegistration("aws", c.cms)
			if c.contains != "" {
				require.Error(t, err)
				assert.Nil(t, reg)
				assert.Contains(t, err.Error(), c.contains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "aws", reg.Name)
		})
	}
}

func TestNegotiateVersion(t *testing.T) {
	cases := []struct {
		name     string
		ours     []string
		theirs   []string
		expected string
		failure  bool
	}{
		{name: "same", ours: []string{"v1alpha1"}, theirs: []string{"v1alpha1"}, expected: "v1alpha1"},
		{name: "highest shared", ours: []string{"v1alpha1", "v1beta1", "v1"}, theirs: []string{"v1beta1", "v1alpha1"}, expected: "v1beta1"},
		{name: "ga beats beta", ours: []string{"v1beta1", "v1", "v1alpha1"}, theirs: []string{"v1alpha1", "v1", "v1beta1"}, expected: "v1"},
		{name: "ga beats a newer alpha", ours: []string{"v1", "v2alpha1"}, theirs: []string{"v2alpha1", "v1"}, expected: "v1"},
		{name: "none shared", ours: []string{"v1alpha1"}, theirs: []string{"v2"}, failure: true},
		{name: "empty", ours: []string{"v1alpha1"}, failure: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := NegotiateVersion(c.ours, c.theirs)
			if c.failure {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "no shared protocol version")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.expected, v)
		})
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		err  *Error
		kind ErrorKind
		code int
	}{
		{err: NewInvalidConfigError("bad %s", "config"), kind: ErrorKindInvalidConfig, code: http.StatusBadRequest},
		{err: NewDeniedError("no"), kind: ErrorKindDenied, code: http.StatusForbidden},
		{err: NewNotSupportedError("no"), kind: ErrorKindNotSupported, code: http.StatusNotFound},
		{err: NewUnavailableError("no"), kind: ErrorKindUnavailable, code: http.StatusServiceUnavailable},
		{err: &Error{Kind: "other", Message: "no"}, kind: "other", code: http.StatusInternalServerError},
	}
	for _, c := range cases {
		t.Run(string(c.kind), func(t *testing.T) {
			assert.Equal(t, c.kind, c.err.Kind)
			assert.Equal(t, c.code, c.err.HTTPStatus())
			wrapped := fmt.Errorf("wrapped: %w", c.err)
			e, ok := AsError(wrapped)
			require.True(t, ok)
			assert.Same(t, c.err, e)
		})
	}
	assert.Equal(t, "bad config", NewInvalidConfigError("bad %s", "config").Error())
	_, ok := AsError(errors.New("plain"))
	assert.False(t, ok)
}

func TestDecodeConfig(t *testing.T) {
	type cfg struct {
		Name string `json:"name"`
	}
	out := &cfg{}
	require.NoError(t, DecodeConfig([]byte(`{"name":"a"}`), out))
	assert.Equal(t, "a", out.Name)
	require.Error(t, DecodeConfig(nil, &cfg{}))
	require.Error(t, DecodeConfig([]byte("  "), &cfg{}))
	require.Error(t, DecodeConfig([]byte(`{`), &cfg{}))
	err := DecodeConfig([]byte(`{"name":"a","other":1}`), &cfg{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown field")
}
