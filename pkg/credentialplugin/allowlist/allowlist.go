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

// Package allowlist holds what every provider's allowlist shares: reading
// the mounted file and matching an entry that may name the cluster.
package allowlist

import (
	"os"
	"strings"

	"sigs.k8s.io/yaml"
)

// ClusterPlaceholder in an entry stands for the name of the requesting
// cluster, so that the Secret of one cluster cannot reach the identity of
// another.
const ClusterPlaceholder = "{cluster}"

// Match reports whether value is on the list for the requesting cluster. An
// entry matches when it equals value after every {cluster} is replaced by
// the cluster name. There are no wildcards and no prefixes. An empty list
// matches nothing.
func Match(entries []string, cluster, value string) bool {
	if cluster == "" || value == "" {
		return false
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.ReplaceAll(entry, ClusterPlaceholder, cluster) == value {
			return true
		}
	}
	return false
}

// LoadFile reads a provider's own config from a mounted YAML file into out.
// It is strict: an unknown key is an error, so that a misspelled key cannot
// read as an empty list. Call it on every request to pick up a changed
// ConfigMap without a restart.
func LoadFile(path string, out interface{}) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.UnmarshalStrict(raw, out)
}
