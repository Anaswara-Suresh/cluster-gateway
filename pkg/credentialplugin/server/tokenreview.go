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

package server

import (
	"context"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// ReviewResult is what a TokenReview says about a token.
type ReviewResult struct {
	Authenticated bool
	Username      string
	// Audiences are the requested audiences the token is valid for.
	Audiences []string
}

// TokenReviewer checks a caller's token.
type TokenReviewer interface {
	Review(ctx context.Context, token string, audiences []string) (*ReviewResult, error)
}

type kubeTokenReviewer struct {
	client kubernetes.Interface
}

// NewKubeTokenReviewer checks tokens with the TokenReview API. That is the
// only Kubernetes access a provider needs (system:auth-delegator).
func NewKubeTokenReviewer(kubeconfig string) (TokenReviewer, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, err
	}
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return NewTokenReviewerForClient(client), nil
}

// NewTokenReviewerForClient is NewKubeTokenReviewer with a given client.
func NewTokenReviewerForClient(client kubernetes.Interface) TokenReviewer {
	return &kubeTokenReviewer{client: client}
}

func (k *kubeTokenReviewer) Review(ctx context.Context, token string, audiences []string) (*ReviewResult, error) {
	review, err := k.client.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token, Audiences: audiences},
	}, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	return &ReviewResult{
		Authenticated: review.Status.Authenticated && review.Status.Error == "",
		Username:      review.Status.User.Username,
		Audiences:     review.Status.Audiences,
	}, nil
}
