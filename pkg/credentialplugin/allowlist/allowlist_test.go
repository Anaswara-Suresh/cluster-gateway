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

package allowlist

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatch(t *testing.T) {
	const role = "arn:aws:iam::222222222222:role/vela-spoke-b"
	cases := []struct {
		name    string
		entries []string
		cluster string
		value   string
		matched bool
	}{
		{name: "empty list matches nothing", cluster: "spoke-b", value: role},
		{name: "exact entry", entries: []string{role}, cluster: "anything", value: role, matched: true},
		{name: "exact entry, other value", entries: []string{role}, cluster: "spoke-b", value: "arn:aws:iam::222222222222:role/admin"},
		{name: "placeholder matches the requesting cluster", entries: []string{"arn:aws:iam::222222222222:role/vela-{cluster}"}, cluster: "spoke-b", value: role, matched: true},
		{name: "placeholder does not match another cluster", entries: []string{"arn:aws:iam::222222222222:role/vela-{cluster}"}, cluster: "spoke-c", value: role},
		{name: "placeholder used twice", entries: []string{"{cluster}/rg/{cluster}"}, cluster: "a", value: "a/rg/a", matched: true},
		{name: "second entry matches", entries: []string{"x", " " + role + " "}, cluster: "spoke-b", value: role, matched: true},
		{name: "an entry is not a prefix", entries: []string{"arn:aws:iam::222222222222:role/vela-"}, cluster: "spoke-b", value: role},
		{name: "an entry is not a wildcard", entries: []string{"*", "arn:aws:iam::222222222222:role/*"}, cluster: "spoke-b", value: role},
		{name: "blank entries match nothing", entries: []string{"", " "}, cluster: "spoke-b", value: " "},
		{name: "empty cluster", entries: []string{role}, value: role},
		{name: "empty value", entries: []string{""}, cluster: "spoke-b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.matched, Match(c.entries, c.cluster, c.value))
		})
	}
}

func TestLoadFile(t *testing.T) {
	type list struct {
		AllowedRoles []string `json:"allowedRoles"`
	}
	path := filepath.Join(t.TempDir(), "config.yaml")

	require.Error(t, LoadFile(path, &list{}))

	require.NoError(t, os.WriteFile(path, []byte("allowedRoles:\n  - a\n  - b\n"), 0o600))
	out := &list{}
	require.NoError(t, LoadFile(path, out))
	assert.Equal(t, []string{"a", "b"}, out.AllowedRoles)

	// A change is picked up by the next call.
	require.NoError(t, os.WriteFile(path, []byte("allowedRoles: []\n"), 0o600))
	out = &list{}
	require.NoError(t, LoadFile(path, out))
	assert.Empty(t, out.AllowedRoles)

	require.NoError(t, os.WriteFile(path, []byte("{}\n"), 0o600))
	require.NoError(t, LoadFile(path, &list{}))

	// A misspelled key must not read as an empty list.
	require.NoError(t, os.WriteFile(path, []byte("allowedRole: [a]\n"), 0o600))
	require.Error(t, LoadFile(path, &list{}))

	require.NoError(t, os.WriteFile(path, []byte("allowedRoles: {"), 0o600))
	require.Error(t, LoadFile(path, &list{}))
}
