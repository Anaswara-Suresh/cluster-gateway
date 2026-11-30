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

package resolver

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/oam-dev/cluster-gateway/pkg/config"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

func registrationConfigMap(name, provider string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: config.SecretNamespace,
			Name:      name,
			Labels:    map[string]string{credentialplugin.RegistrationLabelKey(): provider},
		},
		Data: map[string]string{
			"endpoint":         "https://provider-" + provider + ".vela-system.svc:8443",
			"ca.crt":           "ca",
			"protocolVersions": "v1alpha1",
			"capabilities":     "credential,clusterInfo",
		},
	}
}

func TestConfigMapRegistrationSource(t *testing.T) {
	cases := []struct {
		name     string
		objects  []runtime.Object
		provider string
		contains string
	}{
		{
			name:     "one registration",
			objects:  []runtime.Object{registrationConfigMap("cluster-credential-plugin-aws", "aws"), registrationConfigMap("cluster-credential-plugin-gcp", "gcp")},
			provider: "aws",
		},
		{
			name:     "no registration",
			objects:  []runtime.Object{registrationConfigMap("cluster-credential-plugin-gcp", "gcp")},
			provider: "aws",
			contains: `provider "aws" is not registered`,
		},
		{
			name:     "two registrations",
			objects:  []runtime.Object{registrationConfigMap("a", "aws"), registrationConfigMap("b", "aws")},
			provider: "aws",
			contains: `provider "aws" has 2 registrations (a, b), using none of them`,
		},
		{
			name: "a registration in another namespace is not seen",
			objects: []runtime.Object{func() *corev1.ConfigMap {
				cm := registrationConfigMap("cluster-credential-plugin-aws", "aws")
				cm.Namespace = "elsewhere"
				return cm
			}()},
			provider: "aws",
			contains: "is not registered",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			client := fake.NewSimpleClientset(c.objects...)
			source := NewConfigMapRegistrationSource(func() kubernetes.Interface { return client }, time.Now)
			reg, err := source.Get(context.Background(), c.provider)
			if c.contains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.contains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.provider, reg.Name)
			assert.Equal(t, "https://provider-aws.vela-system.svc:8443", reg.Endpoint)
		})
	}
}

func TestConfigMapRegistrationSourceCache(t *testing.T) {
	clock := &fakeClock{now: time.Now()}
	client := fake.NewSimpleClientset(registrationConfigMap("cluster-credential-plugin-aws", "aws"))
	source := NewConfigMapRegistrationSource(func() kubernetes.Interface { return client }, clock.Now)

	_, err := source.Get(context.Background(), "aws")
	require.NoError(t, err)
	lists := func() int {
		n := 0
		for _, a := range client.Actions() {
			if a.GetVerb() == "list" {
				n++
			}
		}
		return n
	}
	_, err = source.Get(context.Background(), "aws")
	require.NoError(t, err)
	assert.Equal(t, 1, lists())

	clock.Advance(registrationTTL)
	_, err = source.Get(context.Background(), "aws")
	require.NoError(t, err)
	assert.Equal(t, 2, lists())

	// A failed lookup is not kept.
	_, err = source.Get(context.Background(), "gcp")
	require.Error(t, err)
	_, err = source.Get(context.Background(), "gcp")
	require.Error(t, err)
	assert.Equal(t, 4, lists())

	notReady := NewConfigMapRegistrationSource(func() kubernetes.Interface { return nil }, clock.Now)
	_, err = notReady.Get(context.Background(), "aws")
	require.Error(t, err)
}

func TestServiceAccountTokenSource(t *testing.T) {
	clock := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	client := fake.NewSimpleClientset()
	var requests []*authenticationv1.TokenRequest
	var names []string
	client.PrependReactor("create", "serviceaccounts", func(action k8stesting.Action) (bool, runtime.Object, error) {
		create := action.(k8stesting.CreateAction)
		if action.GetSubresource() != "token" {
			return false, nil, nil
		}
		tr := create.GetObject().(*authenticationv1.TokenRequest).DeepCopy()
		requests = append(requests, tr)
		names = append(names, action.GetNamespace()+"/"+action.(k8stesting.CreateActionImpl).Name)
		tr.Status = authenticationv1.TokenRequestStatus{
			Token:               "token-" + tr.Spec.Audiences[0],
			ExpirationTimestamp: metav1.NewTime(clock.Now().Add(10 * time.Minute)),
		}
		return true, tr, nil
	})

	source := NewServiceAccountTokenSource(func() kubernetes.Interface { return client }, clock.Now).(*serviceAccountTokenSource)
	source.identity = func() (string, string, error) { return "vela-system", "cluster-gateway", nil }

	token, err := source.Token(context.Background(), "aws")
	require.NoError(t, err)
	assert.Equal(t, "token-cluster-gateway.cluster.core.oam.dev/credential-plugin/aws", token)
	require.Len(t, requests, 1)
	assert.Equal(t, []string{"cluster-gateway.cluster.core.oam.dev/credential-plugin/aws"}, requests[0].Spec.Audiences)
	assert.Equal(t, int64(600), *requests[0].Spec.ExpirationSeconds)
	assert.Equal(t, []string{"vela-system/cluster-gateway"}, names)

	// Kept until one minute before it expires.
	clock.Advance(9*time.Minute - time.Second)
	_, err = source.Token(context.Background(), "aws")
	require.NoError(t, err)
	assert.Len(t, requests, 1)
	clock.Advance(time.Second)
	_, err = source.Token(context.Background(), "aws")
	require.NoError(t, err)
	assert.Len(t, requests, 2)

	// Each provider has its own token.
	token, err = source.Token(context.Background(), "gcp")
	require.NoError(t, err)
	assert.Equal(t, "token-cluster-gateway.cluster.core.oam.dev/credential-plugin/gcp", token)
	assert.Len(t, requests, 3)
}

func jwt(payload string) string {
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
}

func TestServiceAccountFromToken(t *testing.T) {
	cases := []struct {
		name      string
		token     string
		namespace string
		saName    string
		failure   bool
	}{
		{name: "service account", token: jwt(`{"sub":"system:serviceaccount:vela-system:cluster-gateway"}`), namespace: "vela-system", saName: "cluster-gateway"},
		{name: "trailing newline", token: jwt(`{"sub":"system:serviceaccount:ns:sa"}`) + "\n", namespace: "ns", saName: "sa"},
		{name: "not a service account", token: jwt(`{"sub":"alice"}`), failure: true},
		{name: "no subject", token: jwt(`{}`), failure: true},
		{name: "not a jwt", token: "opaque", failure: true},
		{name: "bad payload", token: "a.!!!.c", failure: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			namespace, name, err := serviceAccountFromToken(c.token)
			if c.failure {
				require.Error(t, err)
				assert.NotContains(t, err.Error(), c.token)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, c.namespace, namespace)
			assert.Equal(t, c.saName, name)
		})
	}
}
