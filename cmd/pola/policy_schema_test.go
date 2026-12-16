// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
)

func compilePolicySchema(t *testing.T) *jsonschema.Schema {
	t.Helper()

	c := jsonschema.NewCompiler()

	const policyID = "https://nttcom.github.io/pola/schemas/cli/policy.json"

	for _, f := range []struct{ id, path string }{
		{"https://nttcom.github.io/pola/schemas/cli/segment.json", "../../docs/schemas/cli/segment.json"},
		{policyID, "../../docs/schemas/cli/policy.json"},
	} {
		raw, err := os.ReadFile(f.path)
		require.NoError(t, err)

		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		require.NoError(t, err)
		require.NoError(t, c.AddResource(f.id, doc))
	}

	schema, err := c.Compile(policyID)
	require.NoError(t, err)

	return schema
}

func TestPolicySchema_DynamicAlgorithm(t *testing.T) {
	t.Parallel()

	schema := compilePolicySchema(t)

	base := `{
		"asn": 65000,
		"srPolicy": {
			"pcepSessionAddr": "192.0.2.1",
			"headendRouterID": "0000.0aff.0001",
			"endpointRouterID": "0000.0aff.0004",
			"name": "name",
			"color": 100,
			"candidatePath": { "dynamic": %s }
		}
	}`

	tests := []struct {
		name    string
		dynamic string
		valid   bool
	}{
		{"metric alone (default SPF) is valid", `{"metric": "igp"}`, true},
		{"algorithm 0 with metric is valid", `{"metric": "igp", "algorithm": 0}`, true},
		{"min-delay metric is valid", `{"metric": "min-delay"}`, true},
		{"Flex-Algo with no metric is valid", `{"algorithm": 128}`, true},
		{"Flex-Algo with a metric is invalid", `{"metric": "igp", "algorithm": 128}`, false},
		{"no metric and no algorithm is invalid", `{}`, false},
		{"algorithm 1 (Strict SPF) is invalid", `{"algorithm": 1}`, false},
		{"algorithm above 255 is invalid", `{"algorithm": 256}`, false},
		{"algorithm 0 without metric is invalid", `{"algorithm": 0}`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var v any

			doc := strings.Replace(base, "%s", tt.dynamic, 1)
			require.NoError(t, json.Unmarshal([]byte(doc), &v))

			err := schema.Validate(v)
			if tt.valid {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
		})
	}
}
