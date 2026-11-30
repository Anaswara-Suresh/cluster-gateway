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
	"fmt"
	"strconv"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// Ported from pkg/spokecluster/credential/aws_token.go in KubeVela.
const (
	// eksTokenPrefix is the scheme EKS expects on the bearer token.
	eksTokenPrefix = "k8s-aws-v1."
	// clusterIDHeader binds the presigned URL to one cluster, so that a
	// token for one cluster cannot be replayed against another.
	clusterIDHeader = "x-k8s-aws-id"
	// presignExpirySeconds is the X-Amz-Expires value in the presigned URL.
	// EKS accepts the token for 15 minutes whatever this says, and 900 is
	// the largest value it takes.
	presignExpirySeconds = 900
)

// setExpiresMiddleware puts X-Amz-Expires into the query in the Build step,
// before the presign signer runs, so that it is part of the signed URL.
// Without it EKS answers 401.
type setExpiresMiddleware struct{ seconds int }

func (m setExpiresMiddleware) ID() string {
	return "ClusterGatewaySetPresignExpires:" + strconv.Itoa(m.seconds)
}

func (m setExpiresMiddleware) HandleBuild(ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler) (middleware.BuildOutput, middleware.Metadata, error) {
	if req, ok := in.Request.(*smithyhttp.Request); ok {
		q := req.URL.Query()
		q.Set("X-Amz-Expires", strconv.Itoa(m.seconds))
		req.URL.RawQuery = q.Encode()
	}
	return next.HandleBuild(ctx, in)
}

func withPresignExpires(seconds int) func(*middleware.Stack) error {
	return func(stack *middleware.Stack) error {
		return stack.Build.Add(setExpiresMiddleware{seconds: seconds}, middleware.After)
	}
}

// stsPresignAPI is the part of the STS presign client the token needs.
type stsPresignAPI interface {
	PresignGetCallerIdentity(ctx context.Context, params *sts.GetCallerIdentityInput, optFns ...func(*sts.PresignOptions)) (*v4.PresignedHTTPRequest, error)
}

// generateEKSToken presigns an STS GetCallerIdentity request bound to the
// cluster by the x-k8s-aws-id header, and encodes the URL as an EKS token.
// It is what `aws eks get-token` does.
func generateEKSToken(ctx context.Context, presigner stsPresignAPI, clusterName string) (string, error) {
	if clusterName == "" {
		return "", fmt.Errorf("clusterName is required to mint an EKS token")
	}
	presigned, err := presigner.PresignGetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(o *sts.PresignOptions) {
		o.ClientOptions = append(o.ClientOptions, func(so *sts.Options) {
			so.APIOptions = append(so.APIOptions,
				smithyhttp.SetHeaderValue(clusterIDHeader, clusterName),
				withPresignExpires(presignExpirySeconds),
			)
		})
	})
	if err != nil {
		return "", err
	}
	return eksTokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(presigned.URL)), nil
}
