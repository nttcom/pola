// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package config_test

import (
	"encoding/json"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/internal/config"
	"github.com/nttcom/pola/pkg/packet/pcep"
)

const schemaPath = "../../docs/schemas/server/polad_config.json"

type schemaNode struct {
	Ref        string                `json:"$ref"`
	Properties map[string]schemaNode `json:"properties"`
}

type schemaDoc struct {
	schemaNode

	Defs map[string]schemaNode `json:"$defs"`
}

func (d schemaDoc) collect(n schemaNode, prefix string, out map[string]bool) {
	if ref, ok := strings.CutPrefix(n.Ref, "#/$defs/"); ok {
		n = d.Defs[ref]
	}

	for name, child := range n.Properties {
		path := prefix + name
		out[path] = true
		d.collect(child, path+".", out)
	}
}

func yamlKeys(t reflect.Type, prefix string, out map[string]bool) {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	if t.Kind() != reflect.Struct {
		return
	}

	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		path := prefix + name
		out[path] = true
		yamlKeys(f.Type, path+".", out)
	}
}

// TestSchemaMatchesConfig checks that the server config schema matches
// the YAML keys in config.Config. CLI schemas are out of scope.
func TestSchemaMatchesConfig(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(schemaPath)
	require.NoError(t, err)

	var doc schemaDoc
	require.NoError(t, json.Unmarshal(raw, &doc))

	got := map[string]bool{}
	doc.collect(doc.schemaNode, "", got)

	want := map[string]bool{}
	yamlKeys(reflect.TypeFor[config.Config](), "", want)

	require.Equal(t, want, got)
}

// strictObjects reports object schemas that do not reject unknown properties.
// Conditional keywords are skipped because they do not define object properties.
func strictObjects(node any, path string, missing *[]string) {
	switch v := node.(type) {
	case map[string]any:
		_, hasProps := v["properties"]
		additional, isBool := v["additionalProperties"].(bool)

		if hasProps && (!isBool || additional) {
			*missing = append(*missing, "#"+path)
		}

		for k, child := range v {
			if isConditional(k) && !strings.HasSuffix(path, "/properties") {
				continue
			}

			strictObjects(child, path+"/"+k, missing)
		}
	case []any:
		for i, child := range v {
			strictObjects(child, path+"/"+strconv.Itoa(i), missing)
		}
	}
}

func isConditional(keyword string) bool {
	return keyword == "if" || keyword == "then" || keyword == "else"
}

// TestSchemaRejectsUnknownProperties checks that the schema rejects unknown
// keys, matching the YAML loader's KnownFields(true) behavior.
func TestSchemaRejectsUnknownProperties(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(schemaPath)
	require.NoError(t, err)

	var doc any
	require.NoError(t, json.Unmarshal(raw, &doc))

	var missing []string

	strictObjects(doc, "", &missing)
	slices.Sort(missing)

	require.Empty(t, missing, "schema objects without additionalProperties: false")
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	raw, err := os.ReadFile(schemaPath)
	require.NoError(t, err)

	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	require.NoError(t, err)

	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("polad_config.json", doc))

	schema, err := c.Compile("polad_config.json")
	require.NoError(t, err)

	return schema
}

// schemaAcceptsPCEP reports whether schema accepts a minimal config whose
// global.pcep object is pcepBody (comma-separated JSON members).
func schemaAcceptsPCEP(t *testing.T, schema *jsonschema.Schema, pcepBody string) bool {
	t.Helper()

	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(
		`{"global":{"pcep":{` + pcepBody + `},` +
			`"grpcServer":{"address":"127.0.0.1","port":50052},"log":{"path":"/l","name":"n"}}}`))
	require.NoError(t, err)

	return schema.Validate(inst) == nil
}

// TestSchemaTimerFields checks the timer ranges and zero-value constraints
// enforced by the schema.
func TestSchemaTimerFields(t *testing.T) {
	t.Parallel()

	schema := compileSchema(t)

	tests := []struct {
		name   string
		fields string
		want   bool
	}{
		{"keepalive 0", `"keepalive":0`, true},
		{"keepalive 254", `"keepalive":254`, true},
		{"keepalive 255", `"keepalive":255`, false},
		{"keepalive -1", `"keepalive":-1`, false},
		{"keepalive not an integer", `"keepalive":"30"`, false},
		{"deadTimer 255", `"deadTimer":255`, true},
		{"deadTimer 256", `"deadTimer":256`, false},
		{"minKeepalive 255", `"minKeepalive":255`, true},
		{"maxDeadTimer 256", `"maxDeadTimer":256`, false},
		{"minDeadTimer -1", `"minDeadTimer":-1`, false},
		{"port 0", `"port":0`, false},
		{"port 65536", `"port":65536`, false},
		{"keepalive 0 with deadTimer 0", `"keepalive":0,"deadTimer":0`, true},
		{"keepalive 0 with deadTimer omitted", `"keepalive":0`, true},
		{"keepalive 0 with nonzero deadTimer", `"keepalive":0,"deadTimer":120`, false},
		{"deadTimer 0 with keepalive omitted", `"deadTimer":0`, false},
		{"deadTimer 0 with nonzero keepalive", `"keepalive":30,"deadTimer":0`, false},
		{"ordering violation is left to polad", `"keepalive":30,"deadTimer":10`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			pcepBody := `"address":"192.0.2.1","port":4189`
			if strings.HasPrefix(tt.fields, `"port"`) {
				pcepBody = `"address":"192.0.2.1",` + tt.fields
			} else {
				pcepBody += "," + tt.fields
			}

			require.Equal(t, tt.want, schemaAcceptsPCEP(t, schema, pcepBody))
		})
	}
}

// TestSchemaTimersAgreeWithValidateTimers checks that the schema accepts all
// timer configurations accepted by ValidateTimers.
func TestSchemaTimersAgreeWithValidateTimers(t *testing.T) {
	t.Parallel()

	schema := compileSchema(t)

	// nil means the key is omitted.
	values := make([]*uint8, 0, math.MaxUint8+2)
	values = append(values, nil)

	for v := range math.MaxUint8 + 1 {
		values = append(values, new(uint8(v)))
	}

	member := func(key string, v *uint8) string {
		if v == nil {
			return ""
		}

		return `,"` + key + `":` + strconv.Itoa(int(*v))
	}

	for _, keepalive := range values {
		for _, deadTimer := range values {
			// Resolve an omitted keepalive as polad does; an omitted deadTimer
			// is passed as nil so that ValidateTimers applies its own default.
			resolved := config.DefaultKeepalive
			if keepalive != nil {
				resolved = *keepalive
			}

			poladOK := pcep.ValidateTimers(resolved, deadTimer) == nil
			schemaOK := schemaAcceptsPCEP(t, schema,
				`"address":"192.0.2.1","port":4189`+member("keepalive", keepalive)+member("deadTimer", deadTimer))

			if poladOK && !schemaOK {
				t.Fatalf("schema rejects a config ValidateTimers accepts: {%s}",
					strings.TrimPrefix(member("keepalive", keepalive)+member("deadTimer", deadTimer), ","))
			}
		}
	}
}
