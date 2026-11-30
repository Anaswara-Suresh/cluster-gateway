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
	"fmt"
	"net/url"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/version"

	"github.com/oam-dev/cluster-gateway/pkg/config"
)

// Data keys of a provider registration ConfigMap.
const (
	RegistrationKeyEndpoint         = "endpoint"
	RegistrationKeyCA               = "ca.crt"
	RegistrationKeyProtocolVersions = "protocolVersions"
	RegistrationKeyCapabilities     = "capabilities"
	RegistrationKeyTemplate         = "template.cue"
)

// RegistrationLabelKey is the label that marks a ConfigMap as the
// registration of a provider. Its value is the provider name.
func RegistrationLabelKey() string {
	return config.MetaApiGroupName + "/cluster-credential-plugin"
}

// Registration tells cluster-gateway where a provider is and what it speaks.
type Registration struct {
	// Name is the provider name, from the label.
	Name string
	// Endpoint is the HTTPS URL of the provider.
	Endpoint string
	// CAData is the PEM CA of the provider's serving certificate.
	CAData []byte
	// ProtocolVersions are the versions the provider speaks.
	ProtocolVersions []string
	// Capabilities are the calls the provider serves.
	Capabilities []string
	// Template is the provider's CUE schema. cluster-gateway does not read it.
	Template string
}

// HasCapability reports whether the provider serves the capability.
func (r *Registration) HasCapability(capability string) bool {
	for _, c := range r.Capabilities {
		if c == capability {
			return true
		}
	}
	return false
}

// ParseRegistration reads a registration from its ConfigMap.
func ParseRegistration(cm *corev1.ConfigMap) (*Registration, error) {
	name := cm.Labels[RegistrationLabelKey()]
	if name == "" {
		return nil, fmt.Errorf("configmap %s/%s has no %s label", cm.Namespace, cm.Name, RegistrationLabelKey())
	}
	r := &Registration{
		Name:             name,
		Endpoint:         strings.TrimSpace(cm.Data[RegistrationKeyEndpoint]),
		CAData:           []byte(cm.Data[RegistrationKeyCA]),
		ProtocolVersions: splitList(cm.Data[RegistrationKeyProtocolVersions]),
		Capabilities:     splitList(cm.Data[RegistrationKeyCapabilities]),
		Template:         cm.Data[RegistrationKeyTemplate],
	}
	if len(r.CAData) == 0 {
		r.CAData = cm.BinaryData[RegistrationKeyCA]
	}
	u, err := url.Parse(r.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("registration %s/%s: %s must be an https URL", cm.Namespace, cm.Name, RegistrationKeyEndpoint)
	}
	if len(r.CAData) == 0 {
		return nil, fmt.Errorf("registration %s/%s: %s is required", cm.Namespace, cm.Name, RegistrationKeyCA)
	}
	if len(r.ProtocolVersions) == 0 {
		return nil, fmt.Errorf("registration %s/%s: %s is required", cm.Namespace, cm.Name, RegistrationKeyProtocolVersions)
	}
	return r, nil
}

// SelectRegistration picks the registration of the named provider out of the
// ConfigMaps that carry the registration label. It fails closed: no match, or
// more than one, is an error.
func SelectRegistration(provider string, cms []corev1.ConfigMap) (*Registration, error) {
	var matched []*corev1.ConfigMap
	for i := range cms {
		if cms[i].Labels[RegistrationLabelKey()] == provider {
			matched = append(matched, &cms[i])
		}
	}
	switch len(matched) {
	case 0:
		return nil, fmt.Errorf("provider %q is not registered", provider)
	case 1:
		return ParseRegistration(matched[0])
	default:
		names := make([]string, 0, len(matched))
		for _, cm := range matched {
			names = append(names, cm.Name)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("provider %q has %d registrations (%s), using none of them",
			provider, len(matched), strings.Join(names, ", "))
	}
}

// NegotiateVersion returns the highest protocol version both lists hold.
func NegotiateVersion(ours, theirs []string) (string, error) {
	best := ""
	for _, a := range ours {
		for _, b := range theirs {
			if a == b && (best == "" || version.CompareKubeAwareVersionStrings(a, best) > 0) {
				best = a
			}
		}
	}
	if best == "" {
		return "", fmt.Errorf("no shared protocol version: cluster-gateway speaks [%s], the provider speaks [%s]",
			strings.Join(ours, ","), strings.Join(theirs, ","))
	}
	return best, nil
}

func splitList(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}
