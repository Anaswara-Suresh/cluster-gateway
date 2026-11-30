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

package plugintest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	repoRoot = "../../.."
	chartDir = repoRoot + "/charts/cluster-gateway"
)

// TestChartSchemasAreCopies fails when a schema the chart puts into a
// provider registration differs from the provider's own template.cue.
// charts/cluster-gateway/files/<name>.cue is a copy, because a chart cannot
// load a file from outside its directory. To fix a failure:
//
//	cp providers/<name>/template.cue charts/cluster-gateway/files/<name>.cue
func TestChartSchemasAreCopies(t *testing.T) {
	providers, err := filepath.Glob(filepath.Join(repoRoot, "providers", "*", "template.cue"))
	require.NoError(t, err)
	require.NotEmpty(t, providers)

	var names []string
	for _, source := range providers {
		name := filepath.Base(filepath.Dir(source))
		names = append(names, name)
		t.Run(name, func(t *testing.T) {
			want, err := os.ReadFile(source)
			require.NoError(t, err)
			got, err := os.ReadFile(filepath.Join(chartDir, "files", name+".cue"))
			require.NoError(t, err, "every provider with a template.cue needs a copy in the chart")
			assert.Equal(t, string(want), string(got),
				"charts/cluster-gateway/files/%s.cue must be a copy of providers/%s/template.cue", name, name)
		})
	}

	// And nothing in files/ that no provider owns.
	copies, err := filepath.Glob(filepath.Join(chartDir, "files", "*.cue"))
	require.NoError(t, err)
	for _, c := range copies {
		assert.Contains(t, names, strings.TrimSuffix(filepath.Base(c), ".cue"), "%s has no provider", c)
	}
}

// TestChartAllowlistKeysMatchProviders fails when the chart writes an
// allowlist key a provider does not read, or leaves one out. A provider
// refuses an unknown key at start, and an absent key is an empty list.
func TestChartAllowlistKeysMatchProviders(t *testing.T) {
	templates, err := os.ReadFile(filepath.Join(chartDir, "templates", "providers.yaml"))
	require.NoError(t, err)
	values, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	require.NoError(t, err)

	call := regexp.MustCompile(`"name" "([a-z]+)" .*"allowlist" \(list ([^)]*)\)`)
	jsonTag := regexp.MustCompile("`json:\"(allowed[A-Za-z]+)\"`")
	calls := call.FindAllStringSubmatch(string(templates), -1)
	require.NotEmpty(t, calls)
	for _, m := range calls {
		name, chartKeys := m[1], strings.Fields(strings.ReplaceAll(m[2], `"`, ""))
		t.Run(name, func(t *testing.T) {
			source, err := os.ReadFile(filepath.Join(repoRoot, "providers", name, "pkg", "provider", "config.go"))
			require.NoError(t, err)
			var goKeys []string
			for _, tag := range jsonTag.FindAllStringSubmatch(string(source), -1) {
				goKeys = append(goKeys, tag[1])
			}
			require.NotEmpty(t, goKeys)
			assert.ElementsMatch(t, goKeys, chartKeys, "the allowlist keys of provider %s", name)
			for _, key := range chartKeys {
				assert.Regexp(t, `(?m)^    `+key+`: \[\]$`, string(values), "values.yaml must default providers.%s.%s to []", name, key)
			}
		})
	}
}
