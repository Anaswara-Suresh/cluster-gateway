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

// Package server is the helper a provider binary uses to serve the
// credential plugin contract. It owns TLS, the caller check and the mapping
// of errors to status codes. The provider supplies the Minter.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"k8s.io/klog/v2"

	"github.com/oam-dev/cluster-gateway/pkg/credentialplugin"
)

const (
	maxRequestBytes  = 1 << 20
	serviceAccountNS = "system:serviceaccount:"
)

// Minter makes a credential for one cluster. Return a *credentialplugin.Error
// to choose the status code. Any other error is answered with a 500 and a
// generic message, so that an unexpected error cannot leak a secret.
type Minter interface {
	Mint(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.Credential, error)
}

// ClusterInfoProvider looks up the endpoint and the CA of one cluster. It is
// optional: a provider without it does not have the clusterInfo capability.
type ClusterInfoProvider interface {
	ClusterInfo(ctx context.Context, req *credentialplugin.CredentialRequest) (*credentialplugin.ClusterInfo, error)
}

// Options configure the server.
type Options struct {
	// BindAddress is the address the HTTPS server listens on.
	BindAddress string
	// CertFile and KeyFile are the mounted serving certificate and key.
	CertFile string
	KeyFile  string
	// Audience is the audience a caller's token must carry.
	Audience string
	// AllowedCallers are the ServiceAccount usernames that may call. Empty
	// means nobody may call.
	AllowedCallers []string
	// Kubeconfig is only for running outside a cluster.
	Kubeconfig string

	// ReadyCheck, when set, decides the answer of /readyz.
	ReadyCheck func(ctx context.Context) error
	// Reviewer checks tokens. Run builds one from the cluster when it is nil.
	Reviewer TokenReviewer
}

// NewOptions returns the defaults.
func NewOptions() *Options {
	return &Options{
		BindAddress: ":8443",
		CertFile:    "/etc/credential-plugin/tls/tls.crt",
		KeyFile:     "/etc/credential-plugin/tls/tls.key",
	}
}

// AddFlags registers the flags every provider binary shares.
func (o *Options) AddFlags(fs *pflag.FlagSet) {
	fs.StringVar(&o.BindAddress, "bind-address", o.BindAddress, "the address the HTTPS server listens on")
	fs.StringVar(&o.CertFile, "tls-cert-file", o.CertFile, "the mounted serving certificate")
	fs.StringVar(&o.KeyFile, "tls-private-key-file", o.KeyFile, "the mounted serving key")
	fs.StringVar(&o.Audience, "audience", o.Audience,
		"the audience a caller's ServiceAccount token must carry, e.g. "+credentialplugin.Audience("<provider>"))
	fs.StringArrayVar(&o.AllowedCallers, "allowed-caller", o.AllowedCallers,
		"a ServiceAccount that may call this provider, as system:serviceaccount:<namespace>:<name> "+
			"or <namespace>/<name>; repeatable; with none, every call is refused")
	fs.StringVar(&o.Kubeconfig, "kubeconfig", o.Kubeconfig, "a kubeconfig for TokenReview, only for running outside a cluster")
}

// Validate checks the options that have no safe default.
func (o *Options) Validate() error {
	if o.Audience == "" {
		return errors.New("--audience is required")
	}
	if o.CertFile == "" || o.KeyFile == "" {
		return errors.New("--tls-cert-file and --tls-private-key-file are required")
	}
	return nil
}

// Server serves the contract.
type Server struct {
	opts     *Options
	minter   Minter
	info     ClusterInfoProvider
	reviewer TokenReviewer
	allowed  map[string]struct{}
}

// New builds a server. info may be nil.
func New(opts *Options, minter Minter, info ClusterInfoProvider) *Server {
	allowed := make(map[string]struct{}, len(opts.AllowedCallers))
	for _, c := range opts.AllowedCallers {
		if c = normalizeCaller(c); c != "" {
			allowed[c] = struct{}{}
		}
	}
	return &Server{opts: opts, minter: minter, info: info, reviewer: opts.Reviewer, allowed: allowed}
}

// normalizeCaller accepts <namespace>/<name> as a short form of the username.
func normalizeCaller(c string) string {
	c = strings.TrimSpace(c)
	if c == "" || strings.HasPrefix(c, serviceAccountNS) {
		return c
	}
	if parts := strings.Split(c, "/"); len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		return serviceAccountNS + parts[0] + ":" + parts[1]
	}
	return c
}

// Handler returns the HTTP handler. It is exported for tests and for
// the conformance suite.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, v := range credentialplugin.SupportedVersions {
		mux.HandleFunc(credentialplugin.CredentialPath(v), s.serve(v, s.credential))
		mux.HandleFunc(credentialplugin.ClusterInfoPath(v), s.serve(v, s.clusterInfo))
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.opts.ReadyCheck != nil {
			if err := s.opts.ReadyCheck(r.Context()); err != nil {
				klog.Warningf("not ready: %v", err)
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// Run serves until the context is done.
func (s *Server) Run(ctx context.Context) error {
	if err := s.opts.Validate(); err != nil {
		return err
	}
	if s.reviewer == nil {
		reviewer, err := NewKubeTokenReviewer(s.opts.Kubeconfig)
		if err != nil {
			return fmt.Errorf("failed to build the TokenReview client: %w", err)
		}
		s.reviewer = reviewer
	}
	if len(s.allowed) == 0 {
		klog.Warning("no --allowed-caller is set: every call will be refused")
	}
	if _, err := tls.LoadX509KeyPair(s.opts.CertFile, s.opts.KeyFile); err != nil {
		return fmt.Errorf("failed to load the serving certificate: %w", err)
	}
	httpServer := &http.Server{
		Addr:              s.opts.BindAddress,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Read the files on every handshake, so that a renewed
			// certificate is picked up without a restart.
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				cert, err := tls.LoadX509KeyPair(s.opts.CertFile, s.opts.KeyFile)
				if err != nil {
					return nil, err
				}
				return &cert, nil
			},
		},
	}
	errCh := make(chan error, 1)
	go func() {
		klog.Infof("serving the credential plugin contract on %s", s.opts.BindAddress)
		errCh <- httpServer.ListenAndServeTLS("", "")
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(shutdownCtx)
	}
}

type callFunc func(ctx context.Context, req *credentialplugin.CredentialRequest) (interface{}, error)

func (s *Server) serve(version string, call callFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "only POST is allowed")
			return
		}
		caller, code, msg := s.authenticate(r)
		if code != 0 {
			klog.Warningf("refused a call to %s from %s: %s", r.URL.Path, r.RemoteAddr, msg)
			writeError(w, code, msg)
			return
		}

		req := &credentialplugin.CredentialRequest{}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
		if err != nil || len(body) > maxRequestBytes {
			writeError(w, http.StatusBadRequest, "the request body cannot be read or is too large")
			return
		}
		if err := json.Unmarshal(body, req); err != nil {
			writeError(w, http.StatusBadRequest, "the request body is not valid JSON")
			return
		}
		if req.APIVersion != credentialplugin.APIVersion(version) || req.Kind != credentialplugin.KindCredentialRequest {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("expected apiVersion %s and kind %s",
				credentialplugin.APIVersion(version), credentialplugin.KindCredentialRequest))
			return
		}
		if req.Cluster == "" {
			writeError(w, http.StatusBadRequest, "cluster is required")
			return
		}
		if req.RequestID == "" {
			req.RequestID = r.Header.Get(credentialplugin.HeaderRequestID)
		}

		out, err := call(r.Context(), req)
		if err != nil {
			code, msg := statusOf(err)
			// The config is not logged: a provider's config may hold a secret.
			klog.Warningf("requestID=%q path=%s cluster=%q caller=%q triggeredBy=%q code=%d: %v",
				req.RequestID, r.URL.Path, req.Cluster, caller, req.TriggeredBy, code, err)
			writeError(w, code, msg)
			return
		}
		klog.Infof("requestID=%q path=%s cluster=%q caller=%q triggeredBy=%q code=200",
			req.RequestID, r.URL.Path, req.Cluster, caller, req.TriggeredBy)
		writeJSON(w, http.StatusOK, out)
	}
}

func (s *Server) credential(ctx context.Context, req *credentialplugin.CredentialRequest) (interface{}, error) {
	cred, err := s.minter.Mint(ctx, req)
	if err != nil {
		return nil, err
	}
	if cred == nil || (cred.Token == "" && (cred.ClientCertificateData == "" || cred.ClientKeyData == "")) {
		return nil, errors.New("the minter returned no credential")
	}
	return credentialplugin.NewExecCredential(cred), nil
}

func (s *Server) clusterInfo(ctx context.Context, req *credentialplugin.CredentialRequest) (interface{}, error) {
	if s.info == nil {
		return nil, credentialplugin.NewNotSupportedError("this provider does not serve cluster-info")
	}
	// The endpoint is not part of a cluster-info call.
	req.Endpoint = ""
	info, err := s.info.ClusterInfo(ctx, req)
	if err != nil {
		return nil, err
	}
	if info == nil || info.Endpoint == "" || len(info.CAData) == 0 {
		return nil, errors.New("the provider returned incomplete cluster info")
	}
	return info, nil
}

// authenticate returns the caller's username, or a status code and a message.
func (s *Server) authenticate(r *http.Request) (string, int, string) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return "", http.StatusUnauthorized, "a bearer token is required"
	}
	if s.reviewer == nil {
		return "", http.StatusServiceUnavailable, "the token cannot be checked"
	}
	result, err := s.reviewer.Review(r.Context(), strings.TrimSpace(header[len(prefix):]), []string{s.opts.Audience})
	if err != nil {
		klog.Errorf("TokenReview failed: %v", err)
		return "", http.StatusServiceUnavailable, "the token cannot be checked"
	}
	if !result.Authenticated {
		return "", http.StatusUnauthorized, "the token is not valid"
	}
	audienceOK := false
	for _, a := range result.Audiences {
		if a == s.opts.Audience {
			audienceOK = true
			break
		}
	}
	if !audienceOK {
		return "", http.StatusUnauthorized, "the token is not valid for this provider's audience"
	}
	if _, ok := s.allowed[result.Username]; !ok {
		return "", http.StatusForbidden, fmt.Sprintf("caller %q may not call this provider", result.Username)
	}
	return result.Username, 0, ""
}

func statusOf(err error) (int, string) {
	if e, ok := credentialplugin.AsError(err); ok {
		return e.HTTPStatus(), e.Message
	}
	return http.StatusInternalServerError, "internal error"
}

func writeError(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, &credentialplugin.ErrorResponse{Message: message})
}

func writeJSON(w http.ResponseWriter, code int, obj interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(obj)
}
