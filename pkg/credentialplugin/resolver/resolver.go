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

// Package resolver gets access to a provider cluster: it finds the provider
// registration, calls the provider and keeps the answer in memory.
package resolver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"k8s.io/apimachinery/pkg/util/uuid"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

const (
	// refreshFraction is the part of a credential's life after which the
	// provider is asked again.
	refreshFraction = 0.8
	// expiryMargin is how long before its expiry a credential stops being
	// used when a refresh keeps failing.
	expiryMargin = 30 * time.Second
	// noExpiryRefresh is the refresh interval of a credential that has no
	// expiry.
	noExpiryRefresh = 10 * time.Minute
	// noExpiryStale is how long past its refresh a credential with no expiry
	// is still used when the refresh keeps failing. Nothing says when such a
	// credential stops working, so the bound is short.
	noExpiryStale = 5 * time.Minute
	// refreshBackoff is the wait after a failed refresh before the provider
	// is asked again. It doubles with every failure, up to the maximum. In
	// between, the cached credential is served at once.
	refreshBackoff    = 5 * time.Second
	refreshBackoffMax = time.Minute
	// idleTTL is how long an entry that no request used is kept. It bounds
	// the entries of clusters that were deleted.
	idleTTL = 30 * time.Minute
	// sweepInterval is how often unused and expired entries are removed.
	sweepInterval = time.Minute
	// callTimeout bounds one resolve, which is at most two provider calls.
	callTimeout = 30 * time.Second
	// retryAfterSeconds is sent when the provider cannot be reached.
	retryAfterSeconds = 5

	maxResponseBytes = 1 << 20
	maxMessageLen    = 1024
)

// Request names the cluster to get access to.
type Request struct {
	// Cluster is the cluster name.
	Cluster string
	// Provider is the provider name from the Secret.
	Provider string
	// Config is the provider-config value from the Secret.
	Config []byte
	// Endpoint and CAData are set only when the Secret holds them. They win
	// over what the provider says, and are part of the cache key. Never pass
	// values that came from the cache: cluster-info would not be called
	// again, and a rotated CA would never be seen.
	Endpoint string
	CAData   []byte
	// TriggeredBy is the user whose request caused the call. Audit only.
	TriggeredBy string
}

// Access is what a proxied request needs.
type Access struct {
	Endpoint string
	CAData   []byte
	// Token, or the certificate pair, is set.
	Token                 string
	ClientCertificateData []byte
	ClientKeyData         []byte
	// Expiration is zero when the credential has no expiry.
	Expiration time.Time
}

// Error is a failed resolve. It carries what the proxy needs to answer.
type Error struct {
	Reason credentialplugin.Reason
	// Code is the HTTP status the proxied request gets.
	Code int
	// Message names the provider and carries its message. It never holds a
	// credential.
	Message string
	// RetryAfterSeconds is set when the provider cannot be reached.
	RetryAfterSeconds int
}

func (e *Error) Error() string {
	return e.Message
}

func newError(reason credentialplugin.Reason, code int, format string, args ...interface{}) *Error {
	return &Error{Reason: reason, Code: code, Message: fmt.Sprintf(format, args...)}
}

// RegistrationSource finds the registration of a provider. It fails when
// there is none or more than one.
type RegistrationSource interface {
	Get(ctx context.Context, provider string) (*credentialplugin.Registration, error)
}

// TokenSource gives the token cluster-gateway presents to a provider.
type TokenSource interface {
	Token(ctx context.Context, provider string) (string, error)
}

// HTTPClientFactory builds the client for one provider. The client must
// trust only the CA in the registration.
type HTTPClientFactory func(reg *credentialplugin.Registration) (*http.Client, error)

// Options are the dependencies of a Resolver. All are required.
type Options struct {
	Registrations RegistrationSource
	Tokens        TokenSource
	HTTPClient    HTTPClientFactory
	Now           func() time.Time
}

// Resolver resolves and caches access to provider clusters. The cache is in
// memory only.
type Resolver struct {
	opts Options

	mu        sync.RWMutex
	cache     map[string]*entry
	nextSweep time.Time
	group     singleflight.Group
}

type entry struct {
	access    *Access
	refreshAt time.Time
	// staleUntil is when the entry stops being used although every refresh
	// fails.
	staleUntil time.Time

	// The fields below change after the entry is stored. Resolver.mu guards
	// them.

	// retryAt is when the provider may be asked again after a failed
	// refresh. failures counts the failed refreshes in a row.
	retryAt  time.Time
	failures int
	// lastUsed is when a request last got this entry.
	lastUsed time.Time
}

// New builds a Resolver.
func New(opts Options) *Resolver {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Resolver{opts: opts, cache: map[string]*entry{}}
}

func clusterPrefix(provider, cluster string) string {
	return provider + "/" + cluster + "/"
}

// cacheKey is provider/cluster/hash. The hash covers the provider-config and
// what the Secret holds of the endpoint and the CA, so that an edit of any
// of them makes a new entry.
func cacheKey(req Request) string {
	h := sha256.New()
	for _, part := range [][]byte{req.Config, []byte(req.Endpoint), req.CAData} {
		// The length keeps two parts from running into each other.
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(part)))
		h.Write(size[:])
		h.Write(part)
	}
	return clusterPrefix(req.Provider, req.Cluster) + hex.EncodeToString(h.Sum(nil))
}

// Peek returns the endpoint and CA the cache holds for a cluster. It never
// calls a provider and does not count as a use of the entry. It is for
// showing a cluster, never for proxying to it.
func (r *Resolver) Peek(req Request) (string, []byte, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.cache[cacheKey(req)]
	if !ok {
		return "", nil, false
	}
	return e.access.Endpoint, e.access.CAData, true
}

// cachedAccess returns the entry's access when it can be served without a
// provider call: it is fresh, or it is stale but a refresh failed a moment
// ago and the back-off has not passed.
func (r *Resolver) cachedAccess(key string, now time.Time) (*Access, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked(now)
	e := r.cache[key]
	if e == nil {
		return nil, false
	}
	fresh := now.Before(e.refreshAt)
	backingOff := now.Before(e.retryAt) && now.Before(e.staleUntil)
	if !fresh && !backingOff {
		return nil, false
	}
	e.lastUsed = now
	return e.access, true
}

// Resolve returns access to the cluster. A warm cache answers without a
// provider call. Concurrent requests for one cluster share one call.
func (r *Resolver) Resolve(ctx context.Context, req Request) (*Access, error) {
	key := cacheKey(req)
	if access, ok := r.cachedAccess(key, r.opts.Now()); ok {
		return access, nil
	}

	v, err, _ := r.group.Do(key, func() (interface{}, error) {
		// Another request may have refreshed the entry, or failed to, while
		// this one waited.
		if access, ok := r.cachedAccess(key, r.opts.Now()); ok {
			return access, nil
		}
		// One caller's cancellation must not fail the requests that share
		// this call.
		callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), callTimeout)
		defer cancel()
		access, err := r.fetch(callCtx, req)
		if err != nil {
			return r.refreshFailed(req, key, err)
		}
		r.store(req, key, access)
		return access, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*Access), nil
}

// refreshFailed decides what a request gets when the provider did not give
// a credential: the cached one while it may still be used, or the error.
func (r *Resolver) refreshFailed(req Request, key string, err error) (*Access, error) {
	now := r.opts.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.cache[key]
	if e == nil {
		return nil, err
	}
	var resolveErr *Error
	if errors.As(err, &resolveErr) && resolveErr.Reason == credentialplugin.ReasonAccessDenied {
		// The provider refused this cluster. Its old credential is not
		// served any longer.
		delete(r.cache, key)
		return nil, err
	}
	if !now.Before(e.staleUntil) {
		delete(r.cache, key)
		return nil, err
	}
	backoff := refreshBackoffMax
	if e.failures < 4 {
		backoff = refreshBackoff << e.failures
	}
	e.failures++
	e.retryAt = now.Add(backoff)
	e.lastUsed = now
	klog.Warningf("refreshing the credential of cluster %q from provider %q failed, using the cached one and asking again in %s: %v",
		req.Cluster, req.Provider, backoff, err)
	return e.access, nil
}

func (r *Resolver) store(req Request, key string, access *Access) {
	now := r.opts.Now()
	e := &entry{
		access:     access,
		refreshAt:  now.Add(noExpiryRefresh),
		staleUntil: now.Add(noExpiryRefresh + noExpiryStale),
		lastUsed:   now,
	}
	if !access.Expiration.IsZero() {
		life := access.Expiration.Sub(now)
		e.refreshAt = now.Add(time.Duration(float64(life) * refreshFraction))
		e.staleUntil = access.Expiration.Add(-expiryMargin)
		// A short-lived credential reaches the margin before 80% of its
		// life. It is never used inside the margin.
		if e.refreshAt.After(e.staleUntil) {
			e.refreshAt = e.staleUntil
		}
	}
	prefix := clusterPrefix(req.Provider, req.Cluster)
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.cache {
		// A change of the config, or of the endpoint or CA in the Secret,
		// makes a new entry: drop the old ones of this cluster.
		if k != key && strings.HasPrefix(k, prefix) {
			delete(r.cache, k)
		}
	}
	r.cache[key] = e
}

// sweepLocked removes the entries that can no longer be used and the ones
// no request has used for a while, such as those of deleted clusters. It
// runs at most once per sweepInterval. The caller holds r.mu.
func (r *Resolver) sweepLocked(now time.Time) {
	if now.Before(r.nextSweep) {
		return
	}
	r.nextSweep = now.Add(sweepInterval)
	for k, e := range r.cache {
		if !now.Before(e.staleUntil) || now.Sub(e.lastUsed) >= idleTTL {
			delete(r.cache, k)
		}
	}
}

// fetch asks the provider: cluster-info when the endpoint or the CA is
// missing, then credential.
func (r *Resolver) fetch(ctx context.Context, req Request) (*Access, error) {
	reg, err := r.opts.Registrations.Get(ctx, req.Provider)
	if err != nil {
		return nil, newError(credentialplugin.ReasonProviderNotRegistered, http.StatusServiceUnavailable,
			"provider %q: %v", req.Provider, err)
	}
	version, err := credentialplugin.NegotiateVersion(credentialplugin.SupportedVersions, reg.ProtocolVersions)
	if err != nil {
		return nil, newError(credentialplugin.ReasonProviderIncompatible, http.StatusServiceUnavailable,
			"provider %q: %v", req.Provider, err)
	}
	client, err := r.opts.HTTPClient(reg)
	if err != nil {
		return nil, newError(credentialplugin.ReasonProviderNotRegistered, http.StatusServiceUnavailable,
			"provider %q: invalid registration: %v", req.Provider, err)
	}
	defer client.CloseIdleConnections()
	token, err := r.opts.Tokens.Token(ctx, req.Provider)
	if err != nil {
		return nil, unavailable(req.Provider, "cluster-gateway cannot get a token for the provider: %v", err)
	}

	body := &credentialplugin.CredentialRequest{
		APIVersion:  credentialplugin.APIVersion(version),
		Kind:        credentialplugin.KindCredentialRequest,
		Cluster:     req.Cluster,
		Config:      json.RawMessage(req.Config),
		RequestID:   string(uuid.NewUUID()),
		TriggeredBy: req.TriggeredBy,
	}
	if len(req.Config) == 0 {
		body.Config = nil
	}
	c := &call{client: client, reg: reg, token: token, provider: req.Provider}

	access := &Access{Endpoint: req.Endpoint, CAData: req.CAData}
	if access.Endpoint == "" || len(access.CAData) == 0 {
		if !reg.HasCapability(credentialplugin.CapabilityClusterInfo) {
			return nil, newError(credentialplugin.ReasonConfigInvalid, http.StatusServiceUnavailable,
				"provider %q: the Secret of cluster %q has no endpoint or no CA, and the provider does not have the %s capability",
				req.Provider, req.Cluster, credentialplugin.CapabilityClusterInfo)
		}
		info := &credentialplugin.ClusterInfo{}
		if err := c.post(ctx, credentialplugin.ClusterInfoPath(version), body, info, true); err != nil {
			return nil, err
		}
		if err := validateEndpoint(info.Endpoint); err != nil {
			return nil, unavailable(req.Provider, "cluster-info returned an unusable endpoint: %v", err)
		}
		if len(info.CAData) == 0 {
			return nil, unavailable(req.Provider, "cluster-info returned no CA")
		}
		// What the Secret holds wins over what the provider says.
		if access.Endpoint == "" {
			access.Endpoint = info.Endpoint
		}
		if len(access.CAData) == 0 {
			access.CAData = info.CAData
		}
	}

	body.Endpoint = access.Endpoint
	cred := &credentialplugin.ExecCredential{}
	if err := c.post(ctx, credentialplugin.CredentialPath(version), body, cred, false); err != nil {
		return nil, err
	}
	if cred.Status == nil {
		return nil, unavailable(req.Provider, "the provider returned no credential")
	}
	switch {
	case cred.Status.Token != "":
		access.Token = cred.Status.Token
	case cred.Status.ClientCertificateData != "" && cred.Status.ClientKeyData != "":
		access.ClientCertificateData = []byte(cred.Status.ClientCertificateData)
		access.ClientKeyData = []byte(cred.Status.ClientKeyData)
	default:
		return nil, unavailable(req.Provider, "the provider returned no credential")
	}
	if ts := cred.Status.ExpirationTimestamp; ts != nil && !ts.IsZero() {
		access.Expiration = ts.Time
		if !access.Expiration.After(r.opts.Now().Add(expiryMargin)) {
			return nil, unavailable(req.Provider, "the provider returned a credential that is already expired")
		}
	}
	klog.V(4).Infof("requestID=%q resolved the credential of cluster %q from provider %q, expires %s",
		body.RequestID, req.Cluster, req.Provider, access.Expiration)
	return access, nil
}

func unavailable(provider, format string, args ...interface{}) *Error {
	return newError(credentialplugin.ReasonProviderUnavailable, http.StatusServiceUnavailable,
		"provider %q: %s", provider, fmt.Sprintf(format, args...))
}

func validateEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("not a URL")
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("it must be an https URL")
	}
	if u.User != nil {
		return fmt.Errorf("it must not hold user info")
	}
	return nil
}

type call struct {
	client   *http.Client
	reg      *credentialplugin.Registration
	token    string
	provider string
}

// post makes one provider call and maps a failure to an Error.
func (c *call) post(ctx context.Context, path string, in *credentialplugin.CredentialRequest, out interface{}, clusterInfo bool) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return newError(credentialplugin.ReasonConfigInvalid, http.StatusServiceUnavailable,
			"provider %q: provider-config is not valid JSON", c.provider)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.reg.Endpoint, "/")+path, bytes.NewReader(payload))
	if err != nil {
		return newError(credentialplugin.ReasonProviderNotRegistered, http.StatusServiceUnavailable,
			"provider %q: invalid registration endpoint", c.provider)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+c.token)
	httpReq.Header.Set(credentialplugin.HeaderRequestID, in.RequestID)

	resp, err := c.client.Do(httpReq)
	if err != nil {
		// A *url.Error does not hold request headers, so the token cannot
		// leak through it.
		e := unavailable(c.provider, "the provider cannot be reached: %v", err)
		e.RetryAfterSeconds = retryAfterSeconds
		return e
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		e := unavailable(c.provider, "the provider's answer cannot be read: %v", err)
		e.RetryAfterSeconds = retryAfterSeconds
		return e
	}

	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			// The body may hold a credential: do not echo it.
			return unavailable(c.provider, "the provider's answer is not valid JSON")
		}
		return nil
	}

	msg := providerMessage(data, resp.StatusCode)
	switch {
	case resp.StatusCode == http.StatusForbidden:
		return newError(credentialplugin.ReasonAccessDenied, http.StatusForbidden, "provider %q: %s", c.provider, msg)
	case resp.StatusCode == http.StatusBadRequest:
		return newError(credentialplugin.ReasonConfigInvalid, http.StatusServiceUnavailable, "provider %q: %s", c.provider, msg)
	case resp.StatusCode == http.StatusNotFound && clusterInfo:
		return newError(credentialplugin.ReasonConfigInvalid, http.StatusServiceUnavailable,
			"provider %q cannot give the endpoint and CA the Secret lacks: %s", c.provider, msg)
	case resp.StatusCode == http.StatusNotFound:
		return newError(credentialplugin.ReasonProviderIncompatible, http.StatusServiceUnavailable,
			"provider %q does not serve %s: %s", c.provider, path, msg)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// The client does not follow redirects: the body holds the
		// provider-config and the request holds cluster-gateway's token.
		return unavailable(c.provider, "the provider answered with a redirect (%d), which cluster-gateway does not follow", resp.StatusCode)
	case resp.StatusCode == http.StatusUnauthorized:
		return unavailable(c.provider, "the provider did not accept cluster-gateway's token: %s", msg)
	default:
		return unavailable(c.provider, "%s", msg)
	}
}

// providerMessage reads the {"message": "..."} body of a provider error.
func providerMessage(data []byte, code int) string {
	er := &credentialplugin.ErrorResponse{}
	if err := json.Unmarshal(data, er); err != nil || er.Message == "" {
		return fmt.Sprintf("the provider answered %d", code)
	}
	if len(er.Message) > maxMessageLen {
		return er.Message[:maxMessageLen] + "..."
	}
	return er.Message
}
