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
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/oam-dev/cluster-gateway/pkg/config"
	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
	"github.com/oam-dev/cluster-gateway/pkg/util/singleton"
)

const (
	registrationTTL = 30 * time.Second
	// gatewayTokenSeconds is the life cluster-gateway asks for. 600 is the
	// shortest the TokenRequest API accepts.
	gatewayTokenSeconds = 600
	gatewayTokenMargin  = time.Minute
	providerHTTPTimeout = 15 * time.Second

	serviceAccountTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountPrefix    = "system:serviceaccount:"
)

// KubeClientFunc returns the client, which may not exist yet at start.
type KubeClientFunc func() kubernetes.Interface

var (
	defaultOnce     sync.Once
	defaultResolver *Resolver
)

// Default is the Resolver of the running cluster-gateway. It reads provider
// registrations from config.SecretNamespace through the loopback client.
func Default() *Resolver {
	defaultOnce.Do(func() {
		defaultResolver = New(Options{
			Registrations: NewConfigMapRegistrationSource(singleton.GetKubeClient, time.Now),
			Tokens:        NewServiceAccountTokenSource(singleton.GetKubeClient, time.Now),
			HTTPClient:    NewHTTPClient,
			Now:           time.Now,
		})
	})
	return defaultResolver
}

type cachedRegistration struct {
	reg     *credentialplugin.Registration
	expires time.Time
}

type configMapRegistrationSource struct {
	client KubeClientFunc
	now    func() time.Time

	mu    sync.Mutex
	cache map[string]cachedRegistration
}

// NewConfigMapRegistrationSource lists the registration ConfigMaps in
// config.SecretNamespace by label. A found registration is kept for a short
// time. A failed lookup is not kept.
func NewConfigMapRegistrationSource(client KubeClientFunc, now func() time.Time) RegistrationSource {
	return &configMapRegistrationSource{client: client, now: now, cache: map[string]cachedRegistration{}}
}

func (s *configMapRegistrationSource) Get(ctx context.Context, provider string) (*credentialplugin.Registration, error) {
	s.mu.Lock()
	if c, ok := s.cache[provider]; ok && s.now().Before(c.expires) {
		s.mu.Unlock()
		return c.reg, nil
	}
	s.mu.Unlock()

	client := s.client()
	if client == nil {
		return nil, errors.New("the Kubernetes client is not ready")
	}
	list, err := client.CoreV1().ConfigMaps(config.SecretNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: credentialplugin.RegistrationLabelKey() + "=" + provider,
	})
	if err != nil {
		return nil, fmt.Errorf("cannot list provider registrations in namespace %q: %w", config.SecretNamespace, err)
	}
	reg, err := credentialplugin.SelectRegistration(provider, list.Items)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cache[provider] = cachedRegistration{reg: reg, expires: s.now().Add(registrationTTL)}
	s.mu.Unlock()
	return reg, nil
}

type cachedToken struct {
	token   string
	renewAt time.Time
}

type serviceAccountTokenSource struct {
	client KubeClientFunc
	now    func() time.Time
	// identity returns the namespace and name of the gateway's ServiceAccount.
	identity func() (string, string, error)

	mu    sync.Mutex
	cache map[string]cachedToken
}

// NewServiceAccountTokenSource asks the TokenRequest API for a token of
// cluster-gateway's own ServiceAccount, with an audience that names the
// provider. A token is kept until shortly before it expires.
func NewServiceAccountTokenSource(client KubeClientFunc, now func() time.Time) TokenSource {
	return &serviceAccountTokenSource{
		client:   client,
		now:      now,
		identity: ownServiceAccount,
		cache:    map[string]cachedToken{},
	}
}

func (s *serviceAccountTokenSource) Token(ctx context.Context, provider string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.cache[provider]; ok && s.now().Before(c.renewAt) {
		return c.token, nil
	}
	client := s.client()
	if client == nil {
		return "", errors.New("the Kubernetes client is not ready")
	}
	namespace, name, err := s.identity()
	if err != nil {
		return "", err
	}
	seconds := int64(gatewayTokenSeconds)
	tr, err := client.CoreV1().ServiceAccounts(namespace).CreateToken(ctx, name, &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			Audiences:         []string{credentialplugin.Audience(provider)},
			ExpirationSeconds: &seconds,
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("TokenRequest for ServiceAccount %s/%s failed: %w", namespace, name, err)
	}
	if tr.Status.Token == "" {
		return "", fmt.Errorf("TokenRequest for ServiceAccount %s/%s returned no token", namespace, name)
	}
	renewAt := s.now().Add(time.Duration(seconds)*time.Second - gatewayTokenMargin)
	if exp := tr.Status.ExpirationTimestamp; !exp.IsZero() {
		renewAt = exp.Add(-gatewayTokenMargin)
	}
	s.cache[provider] = cachedToken{token: tr.Status.Token, renewAt: renewAt}
	return tr.Status.Token, nil
}

// ownServiceAccount reads the namespace and the name of the ServiceAccount
// the pod runs as from the subject of its mounted token.
func ownServiceAccount() (string, string, error) {
	raw, err := os.ReadFile(serviceAccountTokenFile)
	if err != nil {
		return "", "", fmt.Errorf("cannot read the ServiceAccount token of cluster-gateway: %w", err)
	}
	return serviceAccountFromToken(string(raw))
}

// serviceAccountFromToken reads the subject claim. The token is not
// verified: it is the pod's own, and is only used to learn who the pod is.
func serviceAccountFromToken(token string) (string, string, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", "", errors.New("the ServiceAccount token of cluster-gateway is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", errors.New("the ServiceAccount token of cluster-gateway has an unreadable payload")
	}
	claims := struct {
		Subject string `json:"sub"`
	}{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", "", errors.New("the ServiceAccount token of cluster-gateway has an unreadable payload")
	}
	rest := strings.TrimPrefix(claims.Subject, serviceAccountPrefix)
	nsName := strings.Split(rest, ":")
	if rest == claims.Subject || len(nsName) != 2 || nsName[0] == "" || nsName[1] == "" {
		return "", "", errors.New("the token of cluster-gateway does not belong to a ServiceAccount")
	}
	return nsName[0], nsName[1], nil
}

// NewHTTPClient builds a client that trusts only the CA in the registration.
func NewHTTPClient(reg *credentialplugin.Registration) (*http.Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(reg.CAData) {
		return nil, fmt.Errorf("%s holds no certificate", credentialplugin.RegistrationKeyCA)
	}
	return &http.Client{
		Timeout: providerHTTPTimeout,
		// Never follow a redirect: it would send the provider-config, and on
		// the same host the token, to wherever the answer points.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
			// A provider is in the cluster: never go through a proxy.
			Proxy: nil,
		},
	}, nil
}
