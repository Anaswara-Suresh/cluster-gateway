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

package credentialplugin

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrorKind is one of the four errors a provider can answer with.
type ErrorKind string

const (
	// ErrorKindInvalidConfig means the provider rejected the config. HTTP 400.
	ErrorKindInvalidConfig ErrorKind = "InvalidConfig"
	// ErrorKindDenied means the provider's policy, or the cloud, refused the
	// identity or the role. HTTP 403.
	ErrorKindDenied ErrorKind = "Denied"
	// ErrorKindNotSupported means the provider does not serve the call.
	// HTTP 404.
	ErrorKindNotSupported ErrorKind = "NotSupported"
	// ErrorKindUnavailable means the provider cannot reach its cloud. HTTP 503.
	ErrorKindUnavailable ErrorKind = "Unavailable"
)

// Error is an error a provider returns from Mint or ClusterInfo. Its message
// is sent to cluster-gateway and ends up in a condition, so it must never
// hold a credential.
type Error struct {
	Kind    ErrorKind
	Message string
}

func (e *Error) Error() string {
	return e.Message
}

// HTTPStatus is the status code the kind maps to.
func (e *Error) HTTPStatus() int {
	switch e.Kind {
	case ErrorKindInvalidConfig:
		return http.StatusBadRequest
	case ErrorKindDenied:
		return http.StatusForbidden
	case ErrorKindNotSupported:
		return http.StatusNotFound
	case ErrorKindUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// NewInvalidConfigError reports a config the provider rejects.
func NewInvalidConfigError(format string, args ...interface{}) *Error {
	return &Error{Kind: ErrorKindInvalidConfig, Message: fmt.Sprintf(format, args...)}
}

// NewDeniedError reports a request refused by policy or by the cloud.
func NewDeniedError(format string, args ...interface{}) *Error {
	return &Error{Kind: ErrorKindDenied, Message: fmt.Sprintf(format, args...)}
}

// NewNotSupportedError reports a call the provider does not serve.
func NewNotSupportedError(format string, args ...interface{}) *Error {
	return &Error{Kind: ErrorKindNotSupported, Message: fmt.Sprintf(format, args...)}
}

// NewUnavailableError reports a cloud that cannot be reached.
func NewUnavailableError(format string, args ...interface{}) *Error {
	return &Error{Kind: ErrorKindUnavailable, Message: fmt.Sprintf(format, args...)}
}

// AsError returns the typed error inside err, if there is one.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// Reason is why cluster-gateway could not get access to a provider cluster.
// It is the `reason` of the first cause in the Status the proxy returns.
type Reason string

const (
	// ReasonFeatureDisabled: the ClusterCredentialPlugins gate is off.
	ReasonFeatureDisabled Reason = "FeatureDisabled"
	// ReasonProviderNotRegistered: no registration, or more than one.
	ReasonProviderNotRegistered Reason = "ProviderNotRegistered"
	// ReasonProviderIncompatible: no shared protocol version.
	ReasonProviderIncompatible Reason = "ProviderIncompatible"
	// ReasonProviderUnavailable: the provider or its cloud cannot be reached.
	ReasonProviderUnavailable Reason = "ProviderUnavailable"
	// ReasonAccessDenied: the provider or the cloud refused the request.
	ReasonAccessDenied Reason = "AccessDenied"
	// ReasonConfigInvalid: the provider rejected the config.
	ReasonConfigInvalid Reason = "ConfigInvalid"
)
