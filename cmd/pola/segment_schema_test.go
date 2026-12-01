package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
)

func TestSegmentSchema(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../docs/schemas/cli/segment.json")
	require.NoError(t, err)

	doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	require.NoError(t, err)

	c := jsonschema.NewCompiler()
	require.NoError(t, c.AddResource("segment.json", doc))
	schema, err := c.Compile("segment.json")
	require.NoError(t, err)

	tests := []struct {
		name    string
		segment string
		valid   bool
	}{
		{"SID only", `{"sid": 16001}`, true},
		{"SID with behavior", `{"sid": "2001:db8::1", "behavior": 48}`, true},
		{"SID-absent node NAI", `{"sidAbsent": true, "dataPlane": "sr-mpls", "localAddr": "10.0.0.1"}`, true},
		{"SID-absent SRv6", `{"sidAbsent": true, "dataPlane": "srv6", "localAddr": "2001:db8::1"}`, true},
		{"missing SID without sidAbsent", `{"localAddr": "10.0.0.1"}`, false},
		{"sidAbsent false needs SID", `{"sidAbsent": false}`, false},
		{"unknown dataPlane", `{"sidAbsent": true, "dataPlane": "mpls"}`, false},
		{"behavior out of range", `{"sid": 1, "behavior": 65536}`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var v any
			require.NoError(t, json.Unmarshal([]byte(tt.segment), &v))

			err := schema.Validate(v)
			if tt.valid {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
		})
	}
}
