// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

func TestAffinity_IntersectsAny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		g     table.Affinity
		other table.Affinity
		want  bool
	}{
		{"no overlap", table.Affinity{0b0001}, table.Affinity{0b0010}, false},
		{"overlap in first word", table.Affinity{0b0011}, table.Affinity{0b0010}, true},
		{"shorter operand is zero-extended", table.Affinity{0, 0b0001}, table.Affinity{0b0001}, false},
		{"overlap in second word", table.Affinity{0, 0b0001}, table.Affinity{0, 0b0001}, true},
		{"empty operands never intersect", table.Affinity{}, table.Affinity{0xFFFFFFFF}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.g.IntersectsAny(tt.other))
			assert.Equal(t, tt.want, tt.other.IntersectsAny(tt.g), "IntersectsAny must be symmetric")
		})
	}
}

func TestAffinity_ContainsAll(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		g     table.Affinity
		other table.Affinity
		want  bool
	}{
		{"all required bits present", table.Affinity{0b0111}, table.Affinity{0b0011}, true},
		{"missing a required bit", table.Affinity{0b0101}, table.Affinity{0b0011}, false},
		{"shorter g is zero-extended, so a second-word requirement fails", table.Affinity{0b0001}, table.Affinity{0, 0b0001}, false},
		{"longer g can satisfy a second-word requirement", table.Affinity{0b0001, 0b0001}, table.Affinity{0, 0b0001}, true},
		{"empty requirement is always satisfied", table.Affinity{0b0001}, table.Affinity{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.g.ContainsAll(tt.other))
		})
	}
}

func TestAffinity_IsZero(t *testing.T) {
	t.Parallel()

	assert.True(t, table.Affinity(nil).IsZero())
	assert.True(t, table.Affinity{}.IsZero())
	assert.True(t, table.Affinity{0, 0}.IsZero())
	assert.False(t, table.Affinity{0, 1}.IsZero())
}

func TestFlexAlgoDefinition_ResolveMetricType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		def     table.FlexAlgoDefinition
		want    table.MetricType
		wantErr string
	}{
		{
			name: "metric type 0 resolves to IGP",
			def:  table.FlexAlgoDefinition{MetricType: 0, MetricTypeKnown: true},
			want: table.IGPMetric,
		},
		{
			name: "metric type 1 resolves to min-delay",
			def:  table.FlexAlgoDefinition{MetricType: 1, MetricTypeKnown: true},
			want: table.MinDelayMetric,
		},
		{
			name: "metric type 2 resolves to TE",
			def:  table.FlexAlgoDefinition{MetricType: 2, MetricTypeKnown: true},
			want: table.TEMetric,
		},
		{
			name:    "metric type 3 is unsupported",
			def:     table.FlexAlgoDefinition{Algorithm: 128, MetricType: 3, MetricTypeKnown: true},
			wantErr: "Flex-Algo 128 uses unsupported metric type 3",
		},
		{
			name:    "an unknown metric type is rejected even if the raw value looks valid",
			def:     table.FlexAlgoDefinition{Algorithm: 128, MetricType: 0, MetricTypeKnown: false},
			wantErr: "Flex-Algo 128 uses reserved metric type 0",
		},
		{
			name:    "a non-SPF calculation type is unsupported",
			def:     table.FlexAlgoDefinition{Algorithm: 128, CalcType: 1, MetricType: 0, MetricTypeKnown: true},
			wantErr: "Flex-Algo 128 uses unsupported calculation type 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.def.ResolveMetricType()
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFlexAlgoDefinition_PermitsLink(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		def  table.FlexAlgoDefinition
		link table.LsLink
		want bool
	}{
		{
			name: "no constraints permits any link",
			def:  table.FlexAlgoDefinition{},
			link: table.LsLink{},
			want: true,
		},
		{
			name: "exclude-any hit is rejected",
			def:  table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}},
			link: table.LsLink{AdminGroup: 0b0010},
			want: false,
		},
		{
			name: "exclude-any miss is permitted",
			def:  table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}},
			link: table.LsLink{AdminGroup: 0b0001},
			want: true,
		},
		{
			name: "include-any requires at least one matching bit",
			def:  table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0110}},
			link: table.LsLink{AdminGroup: 0b0001},
			want: false,
		},
		{
			name: "include-any matches one bit",
			def:  table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0110}},
			link: table.LsLink{AdminGroup: 0b0010},
			want: true,
		},
		{
			name: "include-all requires every bit",
			def:  table.FlexAlgoDefinition{IncludeAll: table.Affinity{0b0110}},
			link: table.LsLink{AdminGroup: 0b0010},
			want: false,
		},
		{
			name: "include-all satisfied",
			def:  table.FlexAlgoDefinition{IncludeAll: table.Affinity{0b0110}},
			link: table.LsLink{AdminGroup: 0b0110},
			want: true,
		},
		{
			name: "a link advertising no admin group fails a non-empty include rule",
			def:  table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0001}},
			link: table.LsLink{},
			want: false,
		},
		{
			name: "SRLG exclusion hit is rejected",
			def:  table.FlexAlgoDefinition{ExcludeSRLG: []uint32{10, 20}},
			link: table.LsLink{SRLGs: []uint32{20}},
			want: false,
		},
		{
			name: "SRLG exclusion miss is permitted",
			def:  table.FlexAlgoDefinition{ExcludeSRLG: []uint32{10, 20}},
			link: table.LsLink{SRLGs: []uint32{30}},
			want: true,
		},
		{
			name: "extended admin group takes precedence over admin group",
			def:  table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}},
			link: table.LsLink{AdminGroup: 0b0010, ExtendedAdminGroup: []uint32{0b0001}},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.def.PermitsLink(&tt.link))
		})
	}
}
