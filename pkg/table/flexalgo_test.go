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
			name: "unsupported content makes an otherwise valid FAD unusable",
			def: table.FlexAlgoDefinition{
				Algorithm: 128, MetricTypeKnown: true,
				Unsupported: []string{"unknown FAD sub-TLV 1999", "unsupported FAD flag bits in 0x40"},
			},
			wantErr: "Flex-Algo 128 definition cannot be used: unknown FAD sub-TLV 1999; unsupported FAD flag bits in 0x40",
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

func flexLink(attrs table.LinkAttributes) table.LsLink {
	return table.LsLink{ASLA: []*table.ASLA{{
		Applications: table.ApplicationMask{Standard: []byte{0x10, 0, 0, 0}},
		Attributes:   attrs,
	}}}
}

func TestFlexAlgoDefinition_PermitsLink(t *testing.T) {
	t.Parallel()

	aff := func(a ...uint32) table.LsLink { return flexLink(table.LinkAttributes{Affinity: a}) }

	tests := []struct {
		name string
		def  table.FlexAlgoDefinition
		link table.LsLink
		want bool
	}{
		{"no constraints permits any link", table.FlexAlgoDefinition{}, table.LsLink{}, true},
		{"exclude-any hit is rejected", table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}}, aff(0b0010), false},
		{"exclude-any miss is permitted", table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}}, aff(0b0001), true},
		{"include-any requires a matching bit", table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0110}}, aff(0b0001), false},
		{"include-any matches one bit", table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0110}}, aff(0b0010), true},
		{"include-all requires every bit", table.FlexAlgoDefinition{IncludeAll: table.Affinity{0b0110}}, aff(0b0010), false},
		{"include-all satisfied", table.FlexAlgoDefinition{IncludeAll: table.Affinity{0b0110}}, aff(0b0110), true},
		{"a link advertising no affinity fails a non-empty include rule", table.FlexAlgoDefinition{IncludeAny: table.Affinity{0b0001}}, table.LsLink{}, false},
		{
			"SRLG exclusion hit is rejected",
			table.FlexAlgoDefinition{ExcludeSRLG: []uint32{10, 20}},
			flexLink(table.LinkAttributes{SRLGs: []uint32{20}}),
			false,
		},
		{
			"SRLG exclusion miss is permitted",
			table.FlexAlgoDefinition{ExcludeSRLG: []uint32{10, 20}},
			flexLink(table.LinkAttributes{SRLGs: []uint32{30}}),
			true,
		},
		{
			"legacy top-level attributes are ignored",
			table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}, ExcludeSRLG: []uint32{10}},
			table.LsLink{AdminGroup: 0b0010, SRLGs: []uint32{10}},
			true,
		},
		{
			"ASLA without the Flex-Algo bit is ignored",
			table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}},
			table.LsLink{ASLA: []*table.ASLA{{
				Applications: table.ApplicationMask{Standard: []byte{0x80, 0, 0, 0}},
				Attributes:   table.LinkAttributes{Affinity: table.Affinity{0b0010}},
			}}},
			true,
		},
		{
			"empty-mask ASLA applies when no ASLA names Flex-Algo",
			table.FlexAlgoDefinition{ExcludeAny: table.Affinity{0b0010}},
			table.LsLink{ASLA: []*table.ASLA{{Attributes: table.LinkAttributes{Affinity: table.Affinity{0b0010}}}}},
			false,
		},
		{
			"a malformed ASLA prunes the link",
			table.FlexAlgoDefinition{},
			table.LsLink{ASLAMalformed: true},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.def.PermitsLink(&tt.link))
		})
	}
}

func TestLsLink_FlexAlgoAttributes(t *testing.T) {
	t.Parallel()

	u := func(v uint32) *uint32 { return &v }
	flexMask := table.ApplicationMask{Standard: []byte{0x10}}

	t.Run("empty-mask ASLA is shadowed by an explicit Flex-Algo ASLA", func(t *testing.T) {
		t.Parallel()

		l := table.LsLink{ASLA: []*table.ASLA{
			{Attributes: table.LinkAttributes{TEMetric: u(1)}},
			{Applications: flexMask, Attributes: table.LinkAttributes{TEMetric: u(2)}},
		}}
		got, err := l.FlexAlgoAttributes()
		require.NoError(t, err)
		assert.Equal(t, u(2), got.TEMetric)
	})

	t.Run("first advertisement wins and others fill gaps", func(t *testing.T) {
		t.Parallel()

		l := table.LsLink{ASLA: []*table.ASLA{
			{Applications: flexMask, Attributes: table.LinkAttributes{TEMetric: u(5)}},
			{Applications: flexMask, Attributes: table.LinkAttributes{TEMetric: u(9), MinDelay: u(7)}},
		}}
		got, err := l.FlexAlgoAttributes()
		require.NoError(t, err)
		assert.Equal(t, u(5), got.TEMetric)
		assert.Equal(t, u(7), got.MinDelay)
	})

	t.Run("malformed link reports the sentinel error", func(t *testing.T) {
		t.Parallel()

		_, err := (&table.LsLink{ASLAMalformed: true}).FlexAlgoAttributes()
		assert.ErrorIs(t, err, table.ErrMalformedASLA)
	})
}

func TestLsLink_FlexAlgoMetric(t *testing.T) {
	t.Parallel()

	u := func(v uint32) *uint32 { return &v }
	l := flexLink(table.LinkAttributes{TEMetric: u(30), MinDelay: u(40), Delay: u(50)})
	l.Metrics = []*table.Metric{table.NewMetric(table.IGPMetric, 10), table.NewMetric(table.TEMetric, 99)}

	got, err := l.FlexAlgoMetric(table.IGPMetric)
	require.NoError(t, err)
	assert.Equal(t, uint32(10), got, "IGP metric comes from the top level")

	got, err = l.FlexAlgoMetric(table.TEMetric)
	require.NoError(t, err)
	assert.Equal(t, uint32(30), got, "TE metric comes from ASLA, not the top-level TLV")

	got, err = l.FlexAlgoMetric(table.MinDelayMetric)
	require.NoError(t, err)
	assert.Equal(t, uint32(40), got)

	legacyOnly := table.LsLink{Metrics: []*table.Metric{table.NewMetric(table.TEMetric, 5), table.NewMetric(table.MinDelayMetric, 6)}}
	_, err = legacyOnly.FlexAlgoMetric(table.TEMetric)
	require.Error(t, err, "a metric advertised only at the top level is unavailable")

	zero := flexLink(table.LinkAttributes{TEMetric: u(0), MinDelay: u(0)})
	empty := flexLink(table.LinkAttributes{})

	for _, mt := range []table.MetricType{table.TEMetric, table.MinDelayMetric} {
		got, err = zero.FlexAlgoMetric(mt)
		require.NoError(t, err, "an advertised ASLA metric of 0 is valid")
		assert.Equal(t, uint32(0), got)
	}

	_, err = empty.FlexAlgoMetric(table.MinDelayMetric)
	require.Error(t, err, "an absent or anomalous (nil) min-delay is unavailable")

	_, err = (&table.LsLink{ASLAMalformed: true}).FlexAlgoMetric(table.MinDelayMetric)
	require.ErrorIs(t, err, table.ErrMalformedASLA)

	_, err = l.FlexAlgoMetric(table.UnspecifiedMetric)
	require.ErrorContains(t, err, "is not a Flex-Algo metric")
}

func TestFlexAlgoAttributes_EAGPrecedesAcrossASLAs(t *testing.T) {
	t.Parallel()

	flexAlgo := table.ApplicationMask{Standard: []byte{0x10}}
	link := &table.LsLink{ASLA: []*table.ASLA{
		{Applications: flexAlgo, Attributes: table.LinkAttributes{Affinity: table.Affinity{1}}},
		{Applications: flexAlgo, Attributes: table.LinkAttributes{Affinity: table.Affinity{1, 1}, AffinityExtended: true}},
	}}

	attrs, err := link.FlexAlgoAttributes()
	require.NoError(t, err)
	assert.Equal(t, table.Affinity{1, 1}, attrs.Affinity)
}
