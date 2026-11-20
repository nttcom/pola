// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package config_test

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/internal/config"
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
