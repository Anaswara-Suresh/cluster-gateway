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
	"errors"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

// eksDescribeAPI is the part of the EKS API the provider needs.
type eksDescribeAPI interface {
	DescribeCluster(ctx context.Context, params *eks.DescribeClusterInput, optFns ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
}

// clientFactory builds the EKS and the STS presign client of one config,
// with the credentials of the assumed role.
type clientFactory func(cfg *Config) (eksDescribeAPI, stsPresignAPI)

// credsKey names one assumed session. It is a struct, not a joined string,
// so that no value of one field can be read as part of another.
type credsKey struct {
	region, roleARN, externalID string
}

// AWSCloud is the Cloud backed by AWS. It uses the identity of the pod (Pod
// Identity or IRSA) to assume the role of each cluster.
type AWSCloud struct {
	base    aws.Config
	clients clientFactory

	mu    sync.Mutex
	creds map[credsKey]aws.CredentialsProvider
}

// NewAWSCloud loads the ambient identity of the pod.
func NewAWSCloud(ctx context.Context) (*AWSCloud, error) {
	base, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	c := &AWSCloud{base: base, creds: map[credsKey]aws.CredentialsProvider{}}
	c.clients = c.assumedClients
	return c, nil
}

// Ready reports whether the pod's cloud identity can be used. A pod that
// started before its Pod Identity association took effect is not ready.
func (c *AWSCloud) Ready(ctx context.Context) error {
	if c.base.Credentials == nil {
		return errors.New("no AWS credentials provider is configured")
	}
	_, err := c.base.Credentials.Retrieve(ctx)
	return err
}

// assumedClients chains from the pod's identity into the role of the config.
// The assumed credentials are kept per role, region and external ID, so
// that cluster-info and credential share one AssumeRole call.
func (c *AWSCloud) assumedClients(cfg *Config) (eksDescribeAPI, stsPresignAPI) {
	// Copy the base config: it carries the endpoint overrides, the HTTP
	// client and the retryer.
	regional := c.base.Copy()
	regional.Region = cfg.Region

	key := credsKey{region: cfg.Region, roleARN: cfg.RoleARN, externalID: cfg.ExternalID}
	c.mu.Lock()
	creds, ok := c.creds[key]
	if !ok {
		externalID := cfg.ExternalID
		assumed := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(regional), cfg.RoleARN, func(o *stscreds.AssumeRoleOptions) {
			o.ExternalID = &externalID
		})
		creds = aws.NewCredentialsCache(assumed)
		c.creds[key] = creds
	}
	c.mu.Unlock()

	scoped := regional.Copy()
	scoped.Credentials = creds

	// The presign client must not share that cache. An EKS token is a presigned STS
	// request, and EKS accepts it only while the session that signed it is alive. A
	// session lasts 15 minutes by default. A token signed with a session that is already
	// 11 minutes old therefore stops working 4 minutes later, long before the expiry this
	// provider reports. So every token is signed with a session of its own, made by one
	// AssumeRole call when the token is presigned.
	externalID := cfg.ExternalID
	fresh := regional.Copy()
	fresh.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(regional), cfg.RoleARN, func(o *stscreds.AssumeRoleOptions) {
		o.ExternalID = &externalID
		o.Duration = tokenSessionDuration
	}))
	return eks.NewFromConfig(scoped), sts.NewPresignClient(sts.NewFromConfig(fresh))
}

// tokenSessionDuration is the life of the role session that signs one EKS token. It is
// the shortest AssumeRole allows and the longest EKS accepts a token for.
const tokenSessionDuration = 15 * time.Minute

// DescribeCluster calls eks:DescribeCluster as the assumed role.
func (c *AWSCloud) DescribeCluster(ctx context.Context, cfg *Config) (*credentialplugin.ClusterInfo, error) {
	eksClient, _ := c.clients(cfg)
	out, err := eksClient.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: &cfg.ClusterName})
	if err != nil {
		return nil, classifyAWSError("eks:DescribeCluster", cfg, err)
	}
	if out.Cluster == nil || out.Cluster.Endpoint == nil || out.Cluster.CertificateAuthority == nil || out.Cluster.CertificateAuthority.Data == nil {
		return nil, credentialplugin.NewUnavailableError("eks:DescribeCluster returned incomplete data for cluster %q", cfg.ClusterName)
	}
	caData, err := base64.StdEncoding.DecodeString(*out.Cluster.CertificateAuthority.Data)
	if err != nil {
		return nil, credentialplugin.NewUnavailableError("eks:DescribeCluster returned an unreadable CA for cluster %q", cfg.ClusterName)
	}
	return &credentialplugin.ClusterInfo{Endpoint: *out.Cluster.Endpoint, CAData: caData}, nil
}

// PresignToken presigns the EKS token as the assumed role.
func (c *AWSCloud) PresignToken(ctx context.Context, cfg *Config) (string, error) {
	_, presigner := c.clients(cfg)
	token, err := generateEKSToken(ctx, presigner, cfg.ClusterName)
	if err != nil {
		return "", classifyAWSError("sts presign", cfg, err)
	}
	return token, nil
}

// classifyAWSError maps an AWS failure to one of the contract's errors. The
// full error is logged here and only a short message is returned.
func classifyAWSError(op string, cfg *Config, err error) error {
	klog.Errorf("%s failed for cluster %q with role %q: %v", op, cfg.ClusterName, cfg.RoleARN, err)
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation":
			return credentialplugin.NewDeniedError("AWS refused %s for cluster %q with role %q: %s", op, cfg.ClusterName, cfg.RoleARN, apiErr.ErrorCode())
		case "ResourceNotFoundException":
			return credentialplugin.NewInvalidConfigError("EKS cluster %q was not found in region %q", cfg.ClusterName, cfg.Region)
		case "InvalidParameterException", "ValidationError", "InvalidClientTokenId", "RegionDisabledException":
			return credentialplugin.NewInvalidConfigError("AWS rejected %s for cluster %q: %s", op, cfg.ClusterName, apiErr.ErrorCode())
		}
		return credentialplugin.NewUnavailableError("%s failed for cluster %q: %s", op, cfg.ClusterName, apiErr.ErrorCode())
	}
	return credentialplugin.NewUnavailableError("%s failed for cluster %q: AWS cannot be reached or the provider has no usable identity", op, cfg.ClusterName)
}
