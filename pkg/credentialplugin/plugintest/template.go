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

// Package plugintest holds test helpers for provider authors.
package plugintest

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

var (
	definitionStart = regexp.MustCompile(`^#ProviderConfig:\s*\{\s*$`)
	// fieldLine matches `name: ...` and `name?: ...` at the first level.
	fieldLine = regexp.MustCompile(`^\s+([A-Za-z_][A-Za-z0-9_]*)(\?)?:(.*)$`)
)

// TemplateFields reads the fields of the #ProviderConfig definition in a
// template.cue file. The value is true for a required field. It is a plain
// text reading, which is enough for the flat definitions providers ship: one
// field per line, the closing brace on a line of its own.
func TemplateFields(path string) (map[string]bool, error) {
	fields, _, err := templateFields(path)
	return fields, err
}

// nonEmpty is the constraint a required field must carry, so that the
// schema refuses an empty string as the Go validation does.
const nonEmpty = `!=""`

// templateFields also returns the constraint of every field: the text after
// the colon on the field's line.
func templateFields(path string) (map[string]bool, map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	fields := map[string]bool{}
	constraints := map[string]string{}
	inside, closed := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		// A comment starts at a // that is not inside a string. The
		// definitions here have no // in a string except after a quote, as in
		// "^https://", so only a // at the start or after a space counts.
		if i := commentStart(line); i >= 0 {
			line = line[:i]
		}
		switch {
		case !inside:
			inside = definitionStart.MatchString(line)
		case strings.TrimSpace(line) == "}":
			closed = true
		case closed:
		default:
			if m := fieldLine.FindStringSubmatch(line); m != nil {
				fields[m[1]] = m[2] == ""
				constraints[m[1]] = strings.TrimSpace(m[3])
			}
		}
		if closed {
			break
		}
	}
	if !inside || !closed {
		return nil, nil, fmt.Errorf("%s has no #ProviderConfig: { ... } definition", path)
	}
	return fields, constraints, nil
}

func commentStart(line string) int {
	trimmed := strings.TrimLeft(line, " \t")
	if strings.HasPrefix(trimmed, "//") {
		return len(line) - len(trimmed)
	}
	for _, sep := range []string{" //", "\t//"} {
		if i := strings.Index(line, sep); i >= 0 {
			return i
		}
	}
	return -1
}

// StructFields reads the JSON fields of a config struct. The value is true
// for a required field, which is one without omitempty.
func StructFields(config interface{}) map[string]bool {
	t := reflect.TypeOf(config)
	for t.Kind() == reflect.Ptr {
		t = t.Elem()
	}
	fields := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		parts := strings.Split(t.Field(i).Tag.Get("json"), ",")
		if parts[0] == "" || parts[0] == "-" {
			continue
		}
		required := true
		for _, opt := range parts[1:] {
			if opt == "omitempty" {
				required = false
			}
		}
		fields[parts[0]] = required
	}
	return fields
}

// CompareTemplate returns the differences between the #ProviderConfig
// definition in a template.cue file and the provider's Go config struct. The
// schema in the registration is a copy of what the provider checks in Go, so
// the two must name the same fields, required or optional alike. Every
// required field must also carry the constraint !="" in the template, so
// that the schema refuses an empty string as the Go validation does. An
// empty result means they agree.
func CompareTemplate(templatePath string, config interface{}) ([]string, error) {
	cue, constraints, err := templateFields(templatePath)
	if err != nil {
		return nil, err
	}
	var problems []string
	goFields := StructFields(config)
	for name, required := range goFields {
		cueRequired, ok := cue[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("field %q is in the Go config but not in %s", name, templatePath))
		case cueRequired != required:
			problems = append(problems, fmt.Sprintf("field %q: required=%v in Go, required=%v in %s", name, required, cueRequired, templatePath))
		}
	}
	for name, required := range cue {
		if required && !strings.Contains(constraints[name], nonEmpty) {
			problems = append(problems, fmt.Sprintf("required field %q in %s must be non-empty: add & %s", name, templatePath, nonEmpty))
		}
		if _, ok := goFields[name]; !ok {
			problems = append(problems, fmt.Sprintf("field %q is in %s but not in the Go config", name, templatePath))
		}
	}
	sort.Strings(problems)
	return problems, nil
}

// RequiredFields returns the sorted names of the required JSON fields of a
// config struct. A provider's test uses it to check that its Go validation
// refuses an empty and a missing value for each of them.
func RequiredFields(config interface{}) []string {
	var names []string
	for name, required := range StructFields(config) {
		if required {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
