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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/plugintest"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/server"
)

const gatewayUser = "system:serviceaccount:vela-system:cluster-gateway"

const (
	validClusterID = "my-project/us-central1/gke-spoke-b"
	validConfig    = `{"projectId":"my-project","location":"us-central1","clusterName":"gke-spoke-b"}`
	testSA         = "vela-spoke-b@my-project.iam.gserviceaccount.com"
	configWithSA   = `{"projectId":"my-project","location":"us-central1","clusterName":"gke-spoke-b","serviceAccountEmail":"` + testSA + `"}`
	allowlistYAML  = "allowedClusters:\n  - my-project/us-central1/gke-{cluster}\nallowedServiceAccounts:\n  - vela-{cluster}@my-project.iam.gserviceaccount.com\n"
)

var allowAll = &Allowlist{
	AllowedClusters:        []string{"my-project/us-central1/gke-{cluster}"},
	AllowedServiceAccounts: []string{"vela-{cluster}@my-project.iam.gserviceaccount.com"},
}

func TestParseConfig(t *testing.T) {
	cases := []struct {
		name     string
		config   string
		contains string
	}{
		{name: "required fields only", config: validConfig},
		{name: "with a service account", config: configWithSA},
		{name: "zone", config: `{"projectId":"my-project","location":"us-central1-a","clusterName":"c"}`},
		{name: "multi-word region", config: `{"projectId":"my-project","location":"northamerica-northeast1","clusterName":"c"}`},
		{name: "empty", config: ``, contains: "config is required"},
		{name: "not JSON", config: `{`, contains: "not valid"},
		{name: "unknown key", config: `{"projectId":"my-project","location":"us-central1","clusterName":"c","region":"x"}`, contains: "unknown field"},
		{name: "no projectId", config: `{"location":"us-central1","clusterName":"c"}`, contains: "projectId"},
		{name: "projectId is a number", config: `{"projectId":"123456789012","location":"us-central1","clusterName":"c"}`, contains: "projectId"},
		{name: "projectId with a slash", config: `{"projectId":"my/project","location":"us-central1","clusterName":"c"}`, contains: "projectId"},
		{name: "no location", config: `{"projectId":"my-project","clusterName":"c"}`, contains: "location"},
		{name: "location is not a location", config: `{"projectId":"my-project","location":"evil.example.com/","clusterName":"c"}`, contains: "location"},
		{name: "no clusterName", config: `{"projectId":"my-project","location":"us-central1"}`, contains: "clusterName"},
		{name: "clusterName in upper case", config: `{"projectId":"my-project","location":"us-central1","clusterName":"GKE"}`, contains: "clusterName"},
		{name: "service account is not an email", config: `{"projectId":"my-project","location":"us-central1","clusterName":"c","serviceAccountEmail":"vela"}`, contains: "serviceAccountEmail"},
		{name: "service account is a user", config: `{"projectId":"my-project","location":"us-central1","clusterName":"c","serviceAccountEmail":"alice@example.com"}`, contains: "serviceAccountEmail"},
		{name: "everything missing lists every field", config: `{}`, contains: "projectId must be a Google Cloud project ID; location must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(c.config))
			if c.contains != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), c.contains)
				return
			}
			require.NoError(t, err)
			assert.NotEmpty(t, cfg.ClusterID())
		})
	}
}

func TestAllowlist(t *testing.T) {
	clusters := []string{"my-project/us-central1/gke-{cluster}"}
	accounts := []string{"vela-{cluster}@my-project.iam.gserviceaccount.com"}
	cases := []struct {
		name     string
		list     *Allowlist
		cluster  string
		config   string
		allowed  bool
		contains string
	}{
		{name: "empty lists refuse everything", list: &Allowlist{}, cluster: "spoke-b", config: validConfig, contains: "GKE cluster"},
		{name: "cluster allowed, no impersonation", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-b", config: validConfig, allowed: true},
		{name: "exact cluster entry", list: &Allowlist{AllowedClusters: []string{validClusterID}}, cluster: "anything", config: validConfig, allowed: true},
		{name: "another cluster's Secret", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-c", config: validConfig, contains: "GKE cluster"},
		{name: "another project", list: &Allowlist{AllowedClusters: []string{"other-project/us-central1/gke-{cluster}"}}, cluster: "spoke-b", config: validConfig, contains: "GKE cluster"},
		{name: "not a wildcard", list: &Allowlist{AllowedClusters: []string{"my-project/*/*", "*"}}, cluster: "spoke-b", config: validConfig, contains: "GKE cluster"},
		{name: "only the service account list does not allow a cluster", list: &Allowlist{AllowedServiceAccounts: accounts}, cluster: "spoke-b", config: validConfig, contains: "GKE cluster"},
		{name: "cluster and service account allowed", list: &Allowlist{AllowedClusters: clusters, AllowedServiceAccounts: accounts}, cluster: "spoke-b", config: configWithSA, allowed: true},
		{name: "impersonation with an empty service account list", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-b", config: configWithSA, contains: "service account"},
		{name: "service account of another cluster", list: &Allowlist{AllowedClusters: []string{validClusterID}, AllowedServiceAccounts: accounts}, cluster: "spoke-c", config: configWithSA, contains: "service account"},
		{name: "service account allowed but the cluster is not", list: &Allowlist{AllowedServiceAccounts: []string{testSA}}, cluster: "spoke-b", config: configWithSA, contains: "GKE cluster"},
		{name: "service account list is ignored without impersonation", list: &Allowlist{AllowedClusters: clusters, AllowedServiceAccounts: []string{"other@p.iam.gserviceaccount.com"}}, cluster: "spoke-b", config: validConfig, allowed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(c.config))
			require.NoError(t, err)
			err = c.list.Check(c.cluster, cfg)
			assert.Equal(t, c.allowed, err == nil)
			if err != nil {
				assert.Contains(t, err.Error(), c.contains)
			}
		})
	}
}

type fakeCloud struct {
	info      *credentialplugin.ClusterInfo
	token     string
	expiry    time.Time
	err       error
	describes []*Config
	tokens    []*Config
}

func (f *fakeCloud) DescribeCluster(_ context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error) {
	f.describes = append(f.describes, cfg)
	return f.info, f.err
}

func (f *fakeCloud) Token(_ context.Context, cfg *Config) (string, time.Time, error) {
	f.tokens = append(f.tokens, cfg)
	return f.token, f.expiry, f.err
}

func staticAllowlist(list *Allowlist) AllowlistSource {
	return func() (*Allowlist, error) { return list, nil }
}

func TestProviderOrderOfChecks(t *testing.T) {
	expiry := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		cluster   string
		config    string
		allowlist AllowlistSource
		cloudErr  error
		noExpiry  bool
		kind      credentialplugin.ErrorKind
		untyped   bool
		cloudHit  bool
	}{
		{name: "allowed", cluster: "spoke-b", config: validConfig, allowlist: staticAllowlist(allowAll), cloudHit: true},
		{
			name: "invalid config is refused before the allowlist and the cloud", cluster: "spoke-b", config: `{"clusterName":"c"}`,
			allowlist: func() (*Allowlist, error) { return nil, errors.New("must not be read") }, kind: credentialplugin.ErrorKindInvalidConfig,
		},
		{name: "empty allowlist refuses before the cloud", cluster: "spoke-b", config: validConfig, allowlist: staticAllowlist(&Allowlist{}), kind: credentialplugin.ErrorKindDenied},
		{name: "the Secret of another cluster is refused", cluster: "spoke-c", config: validConfig, allowlist: staticAllowlist(allowAll), kind: credentialplugin.ErrorKindDenied},
		{
			name: "unreadable allowlist fails closed", cluster: "spoke-b", config: validConfig,
			allowlist: func() (*Allowlist, error) { return nil, errors.New("no such file") }, kind: credentialplugin.ErrorKindUnavailable,
		},
		{
			name: "a typed cloud error is passed on", cluster: "spoke-b", config: validConfig, allowlist: staticAllowlist(allowAll),
			cloudErr: credentialplugin.NewDeniedError("the cloud refused"), kind: credentialplugin.ErrorKindDenied, cloudHit: true,
		},
		{
			name: "an untyped cloud error stays untyped", cluster: "spoke-b", config: validConfig, allowlist: staticAllowlist(allowAll),
			cloudErr: errors.New("boom"), untyped: true, cloudHit: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cloud := &fakeCloud{
				info:   &credentialplugin.ClusterInfo{Endpoint: "https://spoke:443", CAData: []byte("ca")},
				token:  "cloud-token",
				expiry: expiry,
				err:    c.cloudErr,
			}
			p := New(cloud, c.allowlist)
			req := &credentialplugin.CredentialRequest{Cluster: c.cluster, Config: json.RawMessage(c.config)}
			cred, credErr := p.Mint(context.Background(), req)
			info, infoErr := p.ClusterInfo(context.Background(), req)

			if c.cloudHit {
				require.Len(t, cloud.tokens, 1)
				require.Len(t, cloud.describes, 1)
				assert.Equal(t, validClusterID, cloud.tokens[0].ClusterID())
			} else {
				assert.Empty(t, cloud.tokens)
				assert.Empty(t, cloud.describes)
			}
			if c.kind != "" || c.untyped {
				for _, err := range []error{credErr, infoErr} {
					require.Error(t, err)
					e, ok := credentialplugin.AsError(err)
					assert.Equal(t, !c.untyped, ok)
					if ok {
						assert.Equal(t, c.kind, e.Kind)
					}
				}
				return
			}
			require.NoError(t, credErr)
			require.NoError(t, infoErr)
			assert.Equal(t, "cloud-token", cred.Token)
			// The expiry is the one the cloud gave, never a later one.
			assert.Equal(t, expiry, cred.ExpirationTimestamp.Time)
			assert.Equal(t, "https://spoke:443", info.Endpoint)
		})
	}
}

func TestMintRefusesATokenWithoutExpiry(t *testing.T) {
	for name, cloud := range map[string]*fakeCloud{
		"no expiry": {token: "cloud-token"},
		"no token":  {expiry: time.Now().Add(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(cloud, staticAllowlist(allowAll))
			_, err := p.Mint(context.Background(), &credentialplugin.CredentialRequest{Cluster: "spoke-b", Config: json.RawMessage(validConfig)})
			e, ok := credentialplugin.AsError(err)
			require.True(t, ok)
			assert.Equal(t, credentialplugin.ErrorKindUnavailable, e.Kind)
			assert.NotContains(t, e.Message, "cloud-token")
		})
	}
}

func TestFileAllowlist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	source := FileAllowlist(path)
	_, err := source()
	require.Error(t, err)

	require.NoError(t, os.WriteFile(path, []byte(allowlistYAML), 0o600))
	list, err := source()
	require.NoError(t, err)
	assert.False(t, list.Empty())
	cfg, err := ParseConfig([]byte(validConfig))
	require.NoError(t, err)
	require.NoError(t, list.Check("spoke-b", cfg))

	// A change is picked up without a restart.
	require.NoError(t, os.WriteFile(path, []byte("allowedClusters: []\n"), 0o600))
	list, err = source()
	require.NoError(t, err)
	assert.True(t, list.Empty())
	require.Error(t, list.Check("spoke-b", cfg))

	// A key of another provider must not read as an empty list silently.
	require.NoError(t, os.WriteFile(path, []byte("allowedRoles: [x]\n"), 0o600))
	_, err = source()
	require.Error(t, err)

	var none *Allowlist
	assert.True(t, none.Empty())
	require.Error(t, none.Check("spoke-b", cfg))
}

type staticReviewer struct{}

func (staticReviewer) Review(_ context.Context, token string, audiences []string) (*server.ReviewResult, error) {
	return &server.ReviewResult{Authenticated: token == "gateway", Username: gatewayUser, Audiences: audiences}, nil
}

// TestPlaceholderThroughTheServer runs the placeholder behind the server
// helper, as the binary does: everything up to the cloud call is real, and
// the cloud call answers 503 with a message that names the placeholder.
func TestPlaceholderThroughTheServer(t *testing.T) {
	cloud := NewPlaceholderCloud()
	require.NoError(t, cloud.Ready(context.Background()))

	opts := server.NewOptions()
	opts.Audience = credentialplugin.Audience(Name)
	opts.AllowedCallers = []string{gatewayUser}
	opts.Reviewer = staticReviewer{}
	opts.ReadyCheck = cloud.Ready
	p := New(cloud, staticAllowlist(allowAll))
	handler := server.New(opts, p, p).Handler()

	call := func(path, token, cluster, config string) (int, string) {
		body := fmt.Sprintf(`{"apiVersion":%q,"kind":"CredentialRequest","cluster":%q,"config":%s}`,
			credentialplugin.APIVersion("v1alpha1"), cluster, config)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		er := &credentialplugin.ErrorResponse{}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), er))
		return rec.Code, er.Message
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	code, msg := call("/v1alpha1/credential", "gateway", "spoke-b", validConfig)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, fmt.Sprintf("provider %q is a placeholder: minting is not implemented yet", Name), msg)

	code, msg = call("/v1alpha1/cluster-info", "gateway", "spoke-b", validConfig)
	assert.Equal(t, http.StatusServiceUnavailable, code)
	assert.Equal(t, fmt.Sprintf("provider %q is a placeholder: cluster-info is not implemented yet", Name), msg)

	// The checks before the cloud are real.
	code, _ = call("/v1alpha1/credential", "gateway", "spoke-b", `{"unknown":"key"}`)
	assert.Equal(t, http.StatusBadRequest, code)
	code, _ = call("/v1alpha1/credential", "gateway", "spoke-c", validConfig)
	assert.Equal(t, http.StatusForbidden, code)
	code, _ = call("/v1alpha1/credential", "intruder", "spoke-b", validConfig)
	assert.Equal(t, http.StatusUnauthorized, code)
}

// TestTemplateMatchesConfig fails when template.cue, which a chart copies
// into the provider registration, and the Go config drift apart.
func TestTemplateMatchesConfig(t *testing.T) {
	problems, err := plugintest.CompareTemplate("../../template.cue", Config{})
	require.NoError(t, err)
	assert.Empty(t, problems)
}

// TestRequiredFieldsRefuseEmpty: the Go validation refuses an empty and a
// missing value for every required field, as the !="" constraints in
// template.cue do.
func TestRequiredFieldsRefuseEmpty(t *testing.T) {
	required := plugintest.RequiredFields(Config{})
	require.NotEmpty(t, required)
	for _, field := range required {
		for name, mutate := range map[string]func(m map[string]interface{}){
			"empty":   func(m map[string]interface{}) { m[field] = "" },
			"missing": func(m map[string]interface{}) { delete(m, field) },
		} {
			t.Run(field+" "+name, func(t *testing.T) {
				m := map[string]interface{}{}
				require.NoError(t, json.Unmarshal([]byte(validConfig), &m))
				require.Contains(t, m, field)
				mutate(m)
				raw, err := json.Marshal(m)
				require.NoError(t, err)
				_, err = ParseConfig(raw)
				require.Error(t, err)
				assert.Contains(t, err.Error(), field)
			})
		}
	}
}
