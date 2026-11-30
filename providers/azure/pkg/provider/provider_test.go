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
	testSub        = "11111111-2222-3333-4444-555555555555"
	validClusterID = testSub + "/rg-spoke-b/aks-spoke-b"
	validConfig    = `{"subscriptionId":"` + testSub + `","resourceGroup":"rg-spoke-b","clusterName":"aks-spoke-b"}`
	allowlistYAML  = "allowedClusters:\n  - " + testSub + "/rg-{cluster}/aks-{cluster}\n"
)

const (
	testClient  = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	testTenant  = "99999999-8888-7777-6666-555555555555"
	otherGUID   = "12345678-1234-1234-1234-123456789012"
	withClient  = `{"subscriptionId":"` + testSub + `","resourceGroup":"rg-spoke-b","clusterName":"aks-spoke-b","clientId":"` + testClient + `"}`
	withTenant  = `{"subscriptionId":"` + testSub + `","resourceGroup":"rg-spoke-b","clusterName":"aks-spoke-b","tenantId":"` + testTenant + `"}`
	withBoth    = `{"subscriptionId":"` + testSub + `","resourceGroup":"rg-spoke-b","clusterName":"aks-spoke-b","clientId":"` + testClient + `","tenantId":"` + testTenant + `"}`
	clusterRule = testSub + "/rg-{cluster}/aks-{cluster}"
)

// TestAllowlistIdentity covers the fields that choose an identity or a
// tenant: each must be on its own list, and the cluster on allowedClusters.
func TestAllowlistIdentity(t *testing.T) {
	clusters := []string{clusterRule}
	cases := []struct {
		name     string
		list     *Allowlist
		cluster  string
		config   string
		allowed  bool
		contains string
	}{
		{name: "neither set: only allowedClusters applies", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-b", config: validConfig, allowed: true},
		{name: "neither set: the identity lists are ignored", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{otherGUID}, AllowedTenantIDs: []string{otherGUID}}, cluster: "spoke-b", config: validConfig, allowed: true},

		{name: "clientId listed", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{otherGUID, testClient}}, cluster: "spoke-b", config: withClient, allowed: true},
		{name: "clientId listed in another case", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{strings.ToUpper(testClient)}}, cluster: "spoke-b", config: withClient, allowed: true},
		{name: "clientId not listed", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{otherGUID}}, cluster: "spoke-b", config: withClient, contains: "clientId"},
		{name: "clientId with an empty list", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-b", config: withClient, contains: "clientId"},
		{name: "clientId is not allowed by the tenant list", list: &Allowlist{AllowedClusters: clusters, AllowedTenantIDs: []string{testClient}}, cluster: "spoke-b", config: withClient, contains: "clientId"},
		{name: "clientId is not a wildcard", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{"*", "aaaaaaaa-"}}, cluster: "spoke-b", config: withClient, contains: "clientId"},
		{name: "clientId listed but the cluster is not", list: &Allowlist{AllowedClientIDs: []string{testClient}}, cluster: "spoke-b", config: withClient, contains: "AKS cluster"},
		{name: "clientId listed, another cluster's Secret", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{testClient}}, cluster: "spoke-c", config: withClient, contains: "AKS cluster"},

		{name: "tenantId listed", list: &Allowlist{AllowedClusters: clusters, AllowedTenantIDs: []string{testTenant}}, cluster: "spoke-b", config: withTenant, allowed: true},
		{name: "tenantId not listed", list: &Allowlist{AllowedClusters: clusters, AllowedTenantIDs: []string{otherGUID}}, cluster: "spoke-b", config: withTenant, contains: "tenantId"},
		{name: "tenantId with an empty list", list: &Allowlist{AllowedClusters: clusters}, cluster: "spoke-b", config: withTenant, contains: "tenantId"},
		{name: "tenantId is not allowed by the client list", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{testTenant}}, cluster: "spoke-b", config: withTenant, contains: "tenantId"},

		{name: "both listed", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{testClient}, AllowedTenantIDs: []string{testTenant}}, cluster: "spoke-b", config: withBoth, allowed: true},
		{name: "both set, only the client listed", list: &Allowlist{AllowedClusters: clusters, AllowedClientIDs: []string{testClient}}, cluster: "spoke-b", config: withBoth, contains: "tenantId"},
		{name: "both set, only the tenant listed", list: &Allowlist{AllowedClusters: clusters, AllowedTenantIDs: []string{testTenant}}, cluster: "spoke-b", config: withBoth, contains: "clientId"},

		// A {cluster} entry gives each cluster its own identity: here the
		// requesting cluster is named like the client ID.
		{name: "{cluster} template matches the requesting cluster", list: &Allowlist{AllowedClusters: []string{testSub + "/rg-spoke-b/aks-spoke-b"}, AllowedClientIDs: []string{"{cluster}"}}, cluster: testClient, config: withClient, allowed: true},
		{name: "{cluster} template does not match another cluster", list: &Allowlist{AllowedClusters: []string{testSub + "/rg-spoke-b/aks-spoke-b"}, AllowedClientIDs: []string{"{cluster}"}}, cluster: "spoke-b", config: withClient, contains: "clientId"},
		{name: "{cluster} template in the tenant list", list: &Allowlist{AllowedClusters: []string{testSub + "/rg-spoke-b/aks-spoke-b"}, AllowedTenantIDs: []string{"{cluster}"}}, cluster: testTenant, config: withTenant, allowed: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := ParseConfig([]byte(c.config))
			require.NoError(t, err)
			err = c.list.Check(c.cluster, cfg)
			assert.Equal(t, c.allowed, err == nil, "%v", err)
			if err != nil {
				assert.Contains(t, err.Error(), c.contains)
			}
		})
	}
}

// TestIdentityIsRefusedBeforeTheCloud checks the whole path: an identity or
// a tenant that is not listed is a 403, and the cloud is never called.
func TestIdentityIsRefusedBeforeTheCloud(t *testing.T) {
	for name, config := range map[string]string{"clientId": withClient, "tenantId": withTenant} {
		t.Run(name, func(t *testing.T) {
			cloud := &fakeCloud{token: "cloud-token", expiry: time.Now().Add(time.Hour)}
			p := New(cloud, staticAllowlist(allowAll))
			req := &credentialplugin.CredentialRequest{Cluster: "spoke-b", Config: json.RawMessage(config)}
			_, credErr := p.Mint(context.Background(), req)
			_, infoErr := p.ClusterInfo(context.Background(), req)
			for _, err := range []error{credErr, infoErr} {
				e, ok := credentialplugin.AsError(err)
				require.True(t, ok)
				assert.Equal(t, credentialplugin.ErrorKindDenied, e.Kind)
				assert.Equal(t, 403, e.HTTPStatus())
				assert.Contains(t, e.Message, name)
			}
			assert.Empty(t, cloud.tokens)
			assert.Empty(t, cloud.describes)
		})
	}
}

var allowAll = &Allowlist{AllowedClusters: []string{testSub + "/rg-{cluster}/aks-{cluster}"}}

func TestParseConfig(t *testing.T) {
	const other = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	cases := []struct {
		name     string
		config   string
		contains string
	}{
		{name: "required fields only", config: validConfig},
		{name: "with tenant and client", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg","clusterName":"aks","tenantId":"` + other + `","clientId":"` + other + `"}`},
		{name: "upper case GUID", config: `{"subscriptionId":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","resourceGroup":"rg","clusterName":"aks"}`},
		{name: "resource group with dots and parentheses", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"my.rg_(1)","clusterName":"aks"}`},
		{name: "empty", config: ``, contains: "config is required"},
		{name: "not JSON", config: `{`, contains: "not valid"},
		{name: "unknown key", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg","clusterName":"aks","roleArn":"x"}`, contains: "unknown field"},
		{name: "no subscriptionId", config: `{"resourceGroup":"rg","clusterName":"aks"}`, contains: "subscriptionId"},
		{name: "subscriptionId is not a GUID", config: `{"subscriptionId":"my-sub","resourceGroup":"rg","clusterName":"aks"}`, contains: "subscriptionId"},
		{name: "no resourceGroup", config: `{"subscriptionId":"` + testSub + `","clusterName":"aks"}`, contains: "resourceGroup"},
		{name: "resourceGroup ends in a period", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg.","clusterName":"aks"}`, contains: "resourceGroup"},
		{name: "resourceGroup with a slash", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"a/b","clusterName":"aks"}`, contains: "resourceGroup"},
		{name: "no clusterName", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg"}`, contains: "clusterName"},
		{name: "clusterName with a slash", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg","clusterName":"a/b"}`, contains: "clusterName"},
		{name: "tenantId is not a GUID", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg","clusterName":"aks","tenantId":"contoso.com"}`, contains: "tenantId"},
		{name: "clientId is not a GUID", config: `{"subscriptionId":"` + testSub + `","resourceGroup":"rg","clusterName":"aks","clientId":"x"}`, contains: "clientId"},
		{name: "everything missing lists every field", config: `{}`, contains: "subscriptionId must be a GUID; resourceGroup must be"},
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
	cases := []struct {
		name    string
		entries []string
		cluster string
		allowed bool
	}{
		{name: "empty list refuses everything", cluster: "spoke-b"},
		{name: "exact entry", entries: []string{validClusterID}, cluster: "anything", allowed: true},
		{name: "placeholder in two segments", entries: []string{testSub + "/rg-{cluster}/aks-{cluster}"}, cluster: "spoke-b", allowed: true},
		{name: "placeholder as a whole segment", entries: []string{testSub + "/rg-spoke-b/{cluster}"}, cluster: "aks-spoke-b", allowed: true},
		{name: "another cluster's Secret", entries: []string{testSub + "/rg-{cluster}/aks-{cluster}"}, cluster: "spoke-c"},
		{name: "another subscription", entries: []string{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/rg-{cluster}/aks-{cluster}"}, cluster: "spoke-b"},
		{name: "a subscription alone is not a prefix", entries: []string{testSub, testSub + "/"}, cluster: "spoke-b"},
		{name: "not a wildcard", entries: []string{testSub + "/*/*", "*"}, cluster: "spoke-b"},
		{name: "case is ignored", entries: []string{strings.ToUpper(testSub) + "/RG-Spoke-B/AKS-{cluster}"}, cluster: "spoke-b", allowed: true},
	}
	cfg, err := ParseConfig([]byte(validConfig))
	require.NoError(t, err)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := (&Allowlist{AllowedClusters: c.entries}).Check(c.cluster, cfg)
			assert.Equal(t, c.allowed, err == nil)
			if err != nil {
				assert.Contains(t, err.Error(), validClusterID)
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

	// The identity lists are read.
	require.NoError(t, os.WriteFile(path, []byte(allowlistYAML+"allowedClientIds:\n  - "+testClient+"\nallowedTenantIds:\n  - "+testTenant+"\n"), 0o600))
	list, err = source()
	require.NoError(t, err)
	assert.Equal(t, []string{testClient}, list.AllowedClientIDs)
	assert.Equal(t, []string{testTenant}, list.AllowedTenantIDs)

	// A misspelled identity key must not read as an empty list silently.
	for _, key := range []string{"allowedClients", "allowedTenants", "allowedServiceAccounts"} {
		require.NoError(t, os.WriteFile(path, []byte(allowlistYAML+key+": [x]\n"), 0o600))
		_, err = source()
		require.Error(t, err, key)
	}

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
