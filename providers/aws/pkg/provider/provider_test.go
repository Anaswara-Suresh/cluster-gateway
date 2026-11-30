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
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin/plugintest"
)

const (
	spokeRole   = "arn:aws:iam::222222222222:role/vela-spoke-b"
	validConfig = `{"clusterName":"atmos-spoke-b","region":"us-west-2","roleArn":"` + spokeRole + `","externalId":"us-west-2/111111111111/hub1/vela-system/provider-aws"}`
)

func TestParseConfig(t *testing.T) {
	cases := []struct {
		name     string
		config   string
		contains string
	}{
		{name: "valid", config: validConfig},
		{name: "govcloud partition", config: `{"clusterName":"c","region":"us-gov-west-1","roleArn":"arn:aws-us-gov:iam::222222222222:role/r","externalId":"x"}`},
		{name: "empty", config: ``, contains: "config is required"},
		{name: "not JSON", config: `{`, contains: "not valid"},
		{name: "unknown field", config: `{"clusterName":"c","region":"us-west-2","roleArn":"` + spokeRole + `","externalId":"x","authMode":"irsa"}`, contains: "unknown field"},
		{name: "no clusterName", config: `{"region":"us-west-2","roleArn":"` + spokeRole + `","externalId":"x"}`, contains: "clusterName"},
		{name: "no region", config: `{"clusterName":"c","roleArn":"` + spokeRole + `","externalId":"x"}`, contains: "region"},
		{name: "region is not a region", config: `{"clusterName":"c","region":"evil.example.com/","roleArn":"` + spokeRole + `","externalId":"x"}`, contains: "region"},
		{name: "no roleArn", config: `{"clusterName":"c","region":"us-west-2","externalId":"x"}`, contains: "roleArn"},
		{name: "roleArn is a user", config: `{"clusterName":"c","region":"us-west-2","roleArn":"arn:aws:iam::222222222222:user/u","externalId":"x"}`, contains: "roleArn"},
		{name: "roleArn with a character IAM does not allow", config: `{"clusterName":"c","region":"us-west-2","roleArn":"arn:aws:iam::222222222222:role/a|b","externalId":"x"}`, contains: "roleArn"},
		{name: "roleArn with a path", config: `{"clusterName":"c","region":"us-west-2","roleArn":"arn:aws:iam::222222222222:role/team/vela-spoke","externalId":"x"}`},
		{name: "no externalId", config: `{"clusterName":"c","region":"us-west-2","roleArn":"` + spokeRole + `"}`, contains: "externalId"},
		{name: "everything missing lists every field", config: `{}`, contains: "clusterName must be an EKS cluster name; region must be"},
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
			assert.NotEmpty(t, cfg.ClusterName)
		})
	}
}

func TestAllowlist(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
		cluster string
		role    string
		allowed bool
	}{
		{name: "empty list refuses everything", cluster: "spoke-b", role: spokeRole},
		{name: "exact ARN", entries: []string{spokeRole}, cluster: "anything", role: spokeRole, allowed: true},
		{name: "exact ARN, other role", entries: []string{spokeRole}, cluster: "spoke-b", role: "arn:aws:iam::222222222222:role/admin"},
		{name: "template matches the requesting cluster", entries: []string{"arn:aws:iam::222222222222:role/vela-{cluster}"}, cluster: "spoke-b", role: spokeRole, allowed: true},
		{name: "template does not match another cluster's role", entries: []string{"arn:aws:iam::222222222222:role/vela-{cluster}"}, cluster: "spoke-c", role: spokeRole},
		{name: "template in another account", entries: []string{"arn:aws:iam::333333333333:role/vela-{cluster}"}, cluster: "spoke-b", role: spokeRole},
		{name: "second entry matches", entries: []string{"arn:aws:iam::333333333333:role/vela-{cluster}", " arn:aws:iam::222222222222:role/vela-{cluster} "}, cluster: "spoke-b", role: spokeRole, allowed: true},
		{name: "an entry is not a prefix", entries: []string{"arn:aws:iam::222222222222:role/vela-"}, cluster: "spoke-b", role: spokeRole},
		{name: "an entry is not a wildcard", entries: []string{"arn:aws:iam::222222222222:role/*", "*"}, cluster: "spoke-b", role: spokeRole},
		{name: "blank entry matches nothing", entries: []string{"", " "}, cluster: "spoke-b", role: ""},
		{name: "empty cluster", entries: []string{spokeRole}, cluster: "", role: spokeRole},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			list := &Allowlist{AllowedRoles: c.entries}
			assert.Equal(t, c.allowed, list.Allows(c.cluster, c.role))
		})
	}
	var none *Allowlist
	assert.False(t, none.Allows("spoke-b", spokeRole))
}

func TestFileAllowlist(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	source := FileAllowlist(path)

	_, err := source()
	require.Error(t, err)

	require.NoError(t, os.WriteFile(path, []byte("allowedRoles:\n  - arn:aws:iam::222222222222:role/vela-{cluster}\n"), 0o600))
	list, err := source()
	require.NoError(t, err)
	assert.True(t, list.Allows("spoke-b", spokeRole))

	// A change is picked up without a restart.
	require.NoError(t, os.WriteFile(path, []byte("allowedRoles: []\n"), 0o600))
	list, err = source()
	require.NoError(t, err)
	assert.False(t, list.Allows("spoke-b", spokeRole))

	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0o600))
	list, err = source()
	require.NoError(t, err)
	assert.False(t, list.Allows("spoke-b", spokeRole))

	require.NoError(t, os.WriteFile(path, []byte("allowedRole: [x]\n"), 0o600))
	_, err = source()
	require.Error(t, err, "a misspelled key must not read as an empty list silently")
}

type fakeCloud struct {
	info      *credentialplugin.ClusterInfo
	token     string
	err       error
	describes []*Config
	presigns  []*Config
}

func (f *fakeCloud) DescribeCluster(_ context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error) {
	f.describes = append(f.describes, cfg)
	return f.info, f.err
}

func (f *fakeCloud) PresignToken(_ context.Context, cfg *Config) (string, error) {
	f.presigns = append(f.presigns, cfg)
	return f.token, f.err
}

func staticAllowlist(entries ...string) AllowlistSource {
	return func() (*Allowlist, error) { return &Allowlist{AllowedRoles: entries}, nil }
}

func TestProvider(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		cluster   string
		config    string
		allowlist AllowlistSource
		cloudErr  error
		kind      credentialplugin.ErrorKind
		untyped   bool
		cloudHit  bool
	}{
		{
			name: "allowed role", cluster: "spoke-b", config: validConfig,
			allowlist: staticAllowlist("arn:aws:iam::222222222222:role/vela-{cluster}"), cloudHit: true,
		},
		{
			name: "invalid config is refused before AWS is called", cluster: "spoke-b", config: `{"clusterName":"c"}`,
			allowlist: staticAllowlist(spokeRole), kind: credentialplugin.ErrorKindInvalidConfig,
		},
		{
			name: "empty allowlist refuses", cluster: "spoke-b", config: validConfig,
			allowlist: staticAllowlist(), kind: credentialplugin.ErrorKindDenied,
		},
		{
			name: "the Secret of one cluster cannot reach the role of another", cluster: "spoke-c", config: validConfig,
			allowlist: staticAllowlist("arn:aws:iam::222222222222:role/vela-{cluster}"), kind: credentialplugin.ErrorKindDenied,
		},
		{
			name: "unreadable allowlist fails closed", cluster: "spoke-b", config: validConfig,
			allowlist: func() (*Allowlist, error) { return nil, errors.New("no such file") }, kind: credentialplugin.ErrorKindUnavailable,
		},
		{
			name: "a typed cloud error is passed on", cluster: "spoke-b", config: validConfig,
			allowlist: staticAllowlist(spokeRole), cloudErr: credentialplugin.NewDeniedError("AWS refused"),
			kind: credentialplugin.ErrorKindDenied, cloudHit: true,
		},
		{
			name: "an untyped cloud error stays untyped", cluster: "spoke-b", config: validConfig,
			allowlist: staticAllowlist(spokeRole), cloudErr: errors.New("boom"), untyped: true, cloudHit: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cloud := &fakeCloud{
				info:  &credentialplugin.ClusterInfo{Endpoint: "https://ABC.gr7.us-west-2.eks.amazonaws.com", CAData: []byte("ca")},
				token: "k8s-aws-v1.abc",
				err:   c.cloudErr,
			}
			p := New(cloud, c.allowlist)
			p.now = func() time.Time { return now }
			req := &credentialplugin.CredentialRequest{Cluster: c.cluster, Config: json.RawMessage(c.config)}

			cred, credErr := p.Mint(context.Background(), req)
			info, infoErr := p.ClusterInfo(context.Background(), req)

			if c.cloudHit {
				require.Len(t, cloud.presigns, 1)
				require.Len(t, cloud.describes, 1)
				assert.Equal(t, "atmos-spoke-b", cloud.presigns[0].ClusterName)
				assert.Equal(t, "us-west-2", cloud.presigns[0].Region)
				assert.Equal(t, spokeRole, cloud.presigns[0].RoleARN)
				assert.Equal(t, "us-west-2/111111111111/hub1/vela-system/provider-aws", cloud.presigns[0].ExternalID)
			} else {
				assert.Empty(t, cloud.presigns)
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
			assert.Equal(t, "k8s-aws-v1.abc", cred.Token)
			// Reported as 14 minutes. EKS accepts it for 15.
			assert.Equal(t, now.Add(14*time.Minute), cred.ExpirationTimestamp.Time)
			assert.Equal(t, "https://ABC.gr7.us-west-2.eks.amazonaws.com", info.Endpoint)
			assert.Equal(t, "ca", string(info.CAData))
		})
	}
}

type fakePresigner struct {
	err error
}

func (f *fakePresigner) PresignGetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.PresignOptions)) (*v4.PresignedHTTPRequest, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &v4.PresignedHTTPRequest{URL: "https://sts.us-west-2.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Expires=900"}, nil
}

type fakeEKS struct {
	out *eks.DescribeClusterOutput
	err error
	in  *eks.DescribeClusterInput
}

func (f *fakeEKS) DescribeCluster(_ context.Context, in *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	f.in = in
	return f.out, f.err
}

func testCloud(eksAPI eksDescribeAPI, presigner stsPresignAPI) *AWSCloud {
	return &AWSCloud{clients: func(*Config) (eksDescribeAPI, stsPresignAPI) { return eksAPI, presigner }}
}

func mustConfig(t *testing.T) *Config {
	cfg, err := ParseConfig([]byte(validConfig))
	require.NoError(t, err)
	return cfg
}

func TestGenerateEKSToken(t *testing.T) {
	token, err := generateEKSToken(context.Background(), &fakePresigner{}, "atmos-spoke-b")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(token, "k8s-aws-v1."))
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "k8s-aws-v1."))
	require.NoError(t, err)
	assert.Equal(t, "https://sts.us-west-2.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Expires=900", string(raw))

	_, err = generateEKSToken(context.Background(), &fakePresigner{}, "")
	require.Error(t, err)
}

// TestPresignBindsTheCluster signs with the real STS presign client and
// static credentials. No call leaves the process: presigning is local.
func TestPresignBindsTheCluster(t *testing.T) {
	cfg := aws.Config{
		Region: "us-west-2",
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session"}, nil
		}),
	}
	token, err := generateEKSToken(context.Background(), sts.NewPresignClient(sts.NewFromConfig(cfg)), "atmos-spoke-b")
	require.NoError(t, err)
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "k8s-aws-v1."))
	require.NoError(t, err)
	url := string(raw)
	assert.Contains(t, url, "sts.us-west-2.amazonaws.com")
	assert.Contains(t, url, "Action=GetCallerIdentity")
	assert.Contains(t, url, "X-Amz-Expires=900")
	assert.Contains(t, url, "x-k8s-aws-id", "the cluster ID header must be signed")
	assert.NotContains(t, url, "secret")
}

func TestAWSCloudDescribeCluster(t *testing.T) {
	ca := base64.StdEncoding.EncodeToString([]byte("pem-ca"))
	cases := []struct {
		name string
		out  *eks.DescribeClusterOutput
		err  error
		kind credentialplugin.ErrorKind
	}{
		{
			name: "endpoint and CA",
			out: &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{
				Endpoint:             aws.String("https://ABC.gr7.us-west-2.eks.amazonaws.com"),
				CertificateAuthority: &ekstypes.Certificate{Data: aws.String(ca)},
			}},
		},
		{name: "incomplete", out: &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{}}, kind: credentialplugin.ErrorKindUnavailable},
		{
			name: "unreadable CA",
			out: &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{
				Endpoint:             aws.String("https://ABC"),
				CertificateAuthority: &ekstypes.Certificate{Data: aws.String("!!!")},
			}},
			kind: credentialplugin.ErrorKindUnavailable,
		},
		{name: "access denied", err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized to perform sts:AssumeRole"}, kind: credentialplugin.ErrorKindDenied},
		{name: "access denied by EKS", err: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}, kind: credentialplugin.ErrorKindDenied},
		{name: "cluster not found", err: &smithy.GenericAPIError{Code: "ResourceNotFoundException", Message: "no"}, kind: credentialplugin.ErrorKindInvalidConfig},
		{name: "throttled", err: &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}, kind: credentialplugin.ErrorKindUnavailable},
		{name: "network", err: errors.New("dial tcp: i/o timeout"), kind: credentialplugin.ErrorKindUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eksAPI := &fakeEKS{out: c.out, err: c.err}
			info, err := testCloud(eksAPI, &fakePresigner{}).DescribeCluster(context.Background(), mustConfig(t))
			assert.Equal(t, "atmos-spoke-b", *eksAPI.in.Name)
			if c.kind != "" {
				e, ok := credentialplugin.AsError(err)
				require.True(t, ok)
				assert.Equal(t, c.kind, e.Kind)
				// The AWS message stays in the log.
				assert.NotContains(t, e.Message, "not authorized to perform")
				assert.NotContains(t, e.Message, "i/o timeout")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "https://ABC.gr7.us-west-2.eks.amazonaws.com", info.Endpoint)
			assert.Equal(t, "pem-ca", string(info.CAData))
		})
	}
}

func TestAWSCloudPresignToken(t *testing.T) {
	token, err := testCloud(&fakeEKS{}, &fakePresigner{}).PresignToken(context.Background(), mustConfig(t))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(token, "k8s-aws-v1."))

	_, err = testCloud(&fakeEKS{}, &fakePresigner{err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "no"}}).
		PresignToken(context.Background(), mustConfig(t))
	e, ok := credentialplugin.AsError(err)
	require.True(t, ok)
	assert.Equal(t, credentialplugin.ErrorKindDenied, e.Kind)
}

func TestAWSCloudReady(t *testing.T) {
	c := &AWSCloud{}
	require.Error(t, c.Ready(context.Background()))

	c.base.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{}, errors.New("no identity yet")
	})
	require.Error(t, c.Ready(context.Background()))

	c.base.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "AKID", SecretAccessKey: "secret"}, nil
	})
	require.NoError(t, c.Ready(context.Background()))
}

func TestAssumedClientsShareCredentialsPerRole(t *testing.T) {
	c := &AWSCloud{base: aws.Config{Region: "us-east-1"}, creds: map[credsKey]aws.CredentialsProvider{}}
	cfg := mustConfig(t)
	c.assumedClients(cfg)
	c.assumedClients(cfg)
	assert.Len(t, c.creds, 1)

	other := *cfg
	other.ExternalID = "other"
	c.assumedClients(&other)
	assert.Len(t, c.creds, 2)

	// Two configs whose fields join to the same text are still two sessions.
	left, right := *cfg, *cfg
	left.RoleARN, left.ExternalID = cfg.RoleARN+"|x", "y"
	right.RoleARN, right.ExternalID = cfg.RoleARN, "x|y"
	c.assumedClients(&left)
	c.assumedClients(&right)
	assert.Len(t, c.creds, 4)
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
