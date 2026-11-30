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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sampleConfig struct {
	Name     string `json:"name"`
	Region   string `json:"region"`
	TenantID string `json:"tenantId,omitempty"`
	internal string
	Skipped  string `json:"-"`
}

func writeTemplate(t *testing.T, content string) string {
	path := filepath.Join(t.TempDir(), "template.cue")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestCompareTemplate(t *testing.T) {
	cases := []struct {
		name     string
		template string
		problems []string
		failure  bool
	}{
		{
			name: "in step",
			template: `// a comment with a colon: here
#Other: {
	ignored: string
}
#ProviderConfig: {
	// name: is the name
	name:      string & !=""
	region:    !="" & =~"^[a-z]{2}-[a-z]+-[0-9]+$" // region: comment
	tenantId?: string
}
after: string
`,
		},
		{
			name:     "field missing in the template",
			template: "#ProviderConfig: {\n\tname: !=\"\"\n\ttenantId?: string\n}\n",
			problems: []string{`field "region" is in the Go config but not in`},
		},
		{
			name:     "field missing in Go",
			template: "#ProviderConfig: {\n\tname: !=\"\"\n\tregion: !=\"\"\n\ttenantId?: string\n\textra?: string\n}\n",
			problems: []string{`field "extra" is in`},
		},
		{
			name:     "optional in Go, required in the template",
			template: "#ProviderConfig: {\n\tname: !=\"\"\n\tregion: !=\"\"\n\ttenantId: !=\"\"\n}\n",
			problems: []string{`field "tenantId": required=false in Go, required=true in`},
		},
		{
			name:     "required in Go, optional in the template",
			template: "#ProviderConfig: {\n\tname?: string\n\tregion: !=\"\"\n\ttenantId?: string\n}\n",
			problems: []string{`field "name": required=true in Go, required=false in`},
		},
		{
			name:     "required field that may be empty",
			template: "#ProviderConfig: {\n\tname: string\n\tregion: =~\"^https://x$\" // !=\"\" in a comment does not count\n\ttenantId?: string\n}\n",
			problems: []string{`required field "name" in`, `required field "region" in`},
		},
		{name: "no definition", template: "#Other: {\n\tname: string\n}\n", failure: true},
		{name: "definition not closed", template: "#ProviderConfig: {\n\tname: string\n", failure: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			problems, err := CompareTemplate(writeTemplate(t, c.template), &sampleConfig{})
			if c.failure {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Len(t, problems, len(c.problems))
			for i, p := range c.problems {
				assert.Contains(t, problems[i], p)
			}
		})
	}
	_, err := CompareTemplate(filepath.Join(t.TempDir(), "missing.cue"), sampleConfig{})
	require.Error(t, err)
	_ = sampleConfig{}.internal
	assert.Equal(t, []string{"name", "region"}, RequiredFields(sampleConfig{}))
}
