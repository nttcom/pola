// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package gobgp

import (
	"testing"

	"github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

func fadTLV(algo byte, subTLVs ...[]byte) []byte {
	return tlv(tlvTypeFAD, cat(append([][]byte{{algo, 0, 0, 100}}, subTLVs...)...)...)
}

func TestFlexAlgoUnsupportedFromAttributes(t *testing.T) {
	t.Parallel()

	parse := func(t *testing.T, fads ...[]byte) map[table.Algorithm][]string {
		t.Helper()

		got, err := flexAlgoUnsupportedFromAttributes([][]byte{lsPathAttr(cat(fads...))})
		require.NoError(t, err)

		return got
	}

	t.Run("a FAD with every supported sub-TLV is clean", func(t *testing.T) {
		t.Parallel()

		got := parse(t, fadTLV(128,
			tlv(fadSubTLVExcludeAny, u32be(1)...),
			tlv(fadSubTLVIncludeAny, u32be(2)...),
			tlv(fadSubTLVIncludeAll, u32be(3)...),
			tlv(fadSubTLVFlags, 0x80, 0, 0, 0),
			tlv(fadSubTLVExcludeSRLG, u32be(4)...),
		))
		assert.Equal(t, map[table.Algorithm][]string{128: nil}, got)
	})

	t.Run("an unknown sub-TLV is reported", func(t *testing.T) {
		t.Parallel()

		got := parse(t, fadTLV(128, tlv(1999, 1, 2)))
		assert.Equal(t, []string{"unknown FAD sub-TLV 1999"}, got[128])
	})

	t.Run("the FAD Unsupported sub-TLV is reported", func(t *testing.T) {
		t.Parallel()

		got := parse(t, fadTLV(128, tlv(fadSubTLVUnsupported, 1, 0x20)))
		require.Len(t, got[128], 1)
		assert.Contains(t, got[128][0], "FAD Unsupported sub-TLV")
	})

	t.Run("flag bits", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name   string
			flags  []byte
			reject bool
		}{
			{"M-flag only", []byte{0x80, 0, 0, 0}, false},
			{"no bits", []byte{0, 0, 0, 0}, false},
			{"bit 1", []byte{0x40, 0, 0, 0}, true},
			{"M-flag and bit 7", []byte{0x81, 0, 0, 0}, true},
			{"bit in a later octet", []byte{0x80, 0, 0, 0x01}, true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				got := parse(t, fadTLV(128, tlv(fadSubTLVFlags, tt.flags...)))
				if tt.reject {
					require.Len(t, got[128], 1)
					assert.Contains(t, got[128][0], "unsupported FAD flag bits")
				} else {
					assert.Empty(t, got[128])
				}
			})
		}
	})

	t.Run("a repeated sub-TLV is reported", func(t *testing.T) {
		t.Parallel()

		got := parse(t, fadTLV(128,
			tlv(fadSubTLVFlags, 0, 0, 0, 0),
			tlv(fadSubTLVFlags, 0x80, 0, 0, 0),
		))
		assert.Equal(t, []string{"FAD sub-TLV 1043 appears more than once"}, got[128])
	})

	t.Run("problems are attributed to their own algorithm", func(t *testing.T) {
		t.Parallel()

		got := parse(t, fadTLV(128), fadTLV(129, tlv(1999)))
		assert.Empty(t, got[128])
		assert.Len(t, got[129], 1)
	})

	t.Run("unrelated TLVs are ignored", func(t *testing.T) {
		t.Parallel()

		got := parse(t, tlv(1026, 'r', '1'), fadTLV(128))
		assert.Equal(t, map[table.Algorithm][]string{128: nil}, got)
	})

	t.Run("malformed content is an error", func(t *testing.T) {
		t.Parallel()

		for name, attr := range map[string][]byte{
			"short FAD":           lsPathAttr(tlv(tlvTypeFAD, 128, 0)),
			"truncated sub-TLV":   lsPathAttr(tlv(tlvTypeFAD, 128, 0, 0, 0, 0x04, 0x10, 0, 8, 1)),
			"no BGP-LS attribute": {0x40, 1, 1, 0},
		} {
			_, err := flexAlgoUnsupportedFromAttributes([][]byte{attr})
			require.Error(t, err, name)
		}

		_, err := flexAlgoUnsupportedFromAttributes(nil)
		assert.Error(t, err)
	})

	t.Run("parses GoBGP's serialization of unknown and unsupported sub-TLVs", func(t *testing.T) {
		t.Parallel()

		def := &bgp.LsTLVFlexAlgoDef{
			Algorithm:   128,
			Priority:    100,
			Unsupported: &bgp.LsTLVFADUnsupported{ProtocolID: 1, SubTLVTypes: []uint16{99}},
			Unknown:     []bgp.LsTLVFlexAlgoSubTLVRaw{{Type: 1999, Value: []byte{1}}},
		}
		def.Type = bgp.LS_TLV_FLEX_ALGO_DEF

		raw, err := def.Serialize()
		require.NoError(t, err)

		got := parse(t, raw)
		assert.Len(t, got[128], 2)
	})
}

func TestApplyFlexAlgoUnsupported(t *testing.T) {
	t.Parallel()

	newNode := func() *table.LsNode {
		n := table.NewLsNode(65000, testRouterID1)
		n.FlexAlgoDefs = map[table.Algorithm]*table.FlexAlgoDefinition{
			128: {Algorithm: 128, MetricTypeKnown: true},
			129: {Algorithm: 129, MetricTypeKnown: true},
		}

		return n
	}

	t.Run("only the offending FAD is marked, and ResolveMetricType rejects it", func(t *testing.T) {
		t.Parallel()

		n := newNode()
		applyFlexAlgoUnsupported(n, [][]byte{lsPathAttr(cat(fadTLV(128), fadTLV(129, tlv(1999))))})

		assert.Empty(t, n.FlexAlgoDefs[128].Unsupported)
		assert.Len(t, n.FlexAlgoDefs[129].Unsupported, 1)

		_, err := n.FlexAlgoDefs[128].ResolveMetricType()
		require.NoError(t, err)

		_, err = n.FlexAlgoDefs[129].ResolveMetricType()
		require.ErrorContains(t, err, "unknown FAD sub-TLV 1999")
	})

	t.Run("an unverifiable raw attribute fails closed", func(t *testing.T) {
		t.Parallel()

		for name, pattrs := range map[string][][]byte{
			"missing":    nil,
			"malformed":  {lsPathAttr(tlv(tlvTypeFAD, 128))},
			"FAD absent": {lsPathAttr(fadTLV(128))},
		} {
			n := newNode()
			applyFlexAlgoUnsupported(n, pattrs)

			_, err := n.FlexAlgoDefs[129].ResolveMetricType()
			require.ErrorContains(t, err, "could not be verified", name)
		}
	})

	t.Run("a node without FADs is untouched", func(t *testing.T) {
		t.Parallel()

		n := table.NewLsNode(65000, testRouterID1)
		applyFlexAlgoUnsupported(n, nil)
		assert.Nil(t, n.FlexAlgoDefs)
	})
}

func TestConvertNodeFlagsUnsupportedFAD(t *testing.T) {
	t.Parallel()

	nlri := &api.LsAddrPrefix{Nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{Node: &api.LsNodeNLRI{
		LocalNode: &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: testRouterID1},
	}}}}
	lsAttr := &api.Attribute_Ls{Ls: &api.LsAttribute{Node: &api.LsAttributeNode{
		FlexAlgoDefs: []*api.LsAttributeFlexAlgoDef{{Algorithm: 128, MetricTypeKnown: true}},
	}}}

	elems, err := convertNode(nlri, lsAttr, &api.Path{PattrsBinary: [][]byte{lsPathAttr(fadTLV(128, tlv(1999)))}})
	require.NoError(t, err)
	require.Len(t, elems, 1)

	node, ok := elems[0].(*table.LsNode)
	require.True(t, ok)
	assert.Equal(t, []string{"unknown FAD sub-TLV 1999"}, node.FlexAlgoDefs[128].Unsupported)
}

func TestConvertNodeMultipleFADsForOneAlgorithm(t *testing.T) {
	t.Parallel()

	nlri := &api.LsAddrPrefix{Nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Node{Node: &api.LsNodeNLRI{
		LocalNode: &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: testRouterID1},
	}}}}

	convert := func(t *testing.T, defs []*api.LsAttributeFlexAlgoDef, raw []byte) *table.LsNode {
		t.Helper()

		lsAttr := &api.Attribute_Ls{Ls: &api.LsAttribute{Node: &api.LsAttributeNode{FlexAlgoDefs: defs}}}

		elems, err := convertNode(nlri, lsAttr, &api.Path{PattrsBinary: [][]byte{lsPathAttr(raw)}})
		require.NoError(t, err)
		require.Len(t, elems, 1)

		node, ok := elems[0].(*table.LsNode)
		require.True(t, ok)

		return node
	}

	t.Run("a later empty FAD must not erase Exclude-Any of an earlier one", func(t *testing.T) {
		t.Parallel()

		node := convert(t,
			[]*api.LsAttributeFlexAlgoDef{
				{Algorithm: 128, MetricTypeKnown: true, ExcludeAnyAffinity: []uint32{1}},
				{Algorithm: 128, MetricTypeKnown: true},
				{Algorithm: 129, MetricTypeKnown: true},
			},
			cat(
				fadTLV(128, tlv(fadSubTLVExcludeAny, u32be(1)...)),
				fadTLV(128),
				fadTLV(129),
			))

		_, err := node.FlexAlgoDefs[128].ResolveMetricType()
		require.ErrorContains(t, err, "2 FAD TLVs")
		assert.Len(t, node.FlexAlgoDefs[128].Unsupported, 1, "the API and raw views report one reason")
		assert.Empty(t, node.FlexAlgoDefs[129].Unsupported)
	})

	t.Run("split Exclude-SRLG FADs are not merged", func(t *testing.T) {
		t.Parallel()

		node := convert(t,
			[]*api.LsAttributeFlexAlgoDef{
				{Algorithm: 128, MetricTypeKnown: true, ExcludeSrlg: []uint32{1}},
				{Algorithm: 128, MetricTypeKnown: true, ExcludeSrlg: []uint32{2}},
			},
			cat(
				fadTLV(128, tlv(fadSubTLVExcludeSRLG, u32be(1)...)),
				fadTLV(128, tlv(fadSubTLVExcludeSRLG, u32be(2)...)),
			))

		_, err := node.FlexAlgoDefs[128].ResolveMetricType()
		require.ErrorContains(t, err, "2 FAD TLVs")
	})

	t.Run("raw detection alone marks the algorithm", func(t *testing.T) {
		t.Parallel()

		got, err := flexAlgoUnsupportedFromAttributes([][]byte{lsPathAttr(cat(fadTLV(128), fadTLV(128), fadTLV(129)))})
		require.NoError(t, err)
		assert.Equal(t, []string{multipleFADReason(2)}, got[128])
		assert.Empty(t, got[129])
	})

	t.Run("API detection alone marks the algorithm", func(t *testing.T) {
		t.Parallel()

		defs, err := flexAlgoDefsFromAPI([]*api.LsAttributeFlexAlgoDef{
			{Algorithm: 128, MetricTypeKnown: true},
			{Algorithm: 128, MetricTypeKnown: true},
			{Algorithm: 130, MetricTypeKnown: true},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{multipleFADReason(2)}, defs[128].Unsupported)
		assert.Empty(t, defs[130].Unsupported)
	})
}

func TestFlexAlgoUnsupportedFromAttributes_MalformedAttribute(t *testing.T) {
	t.Parallel()

	_, err := flexAlgoUnsupportedFromAttributes([][]byte{{0x80, pathAttrTypeLS, 5, 1}})
	assert.ErrorContains(t, err, "does not match")
}

func TestFlexAlgoUnsupportedFromAttributes_EmptyUnsupportedSubTLV(t *testing.T) {
	t.Parallel()

	got, err := flexAlgoUnsupportedFromAttributes([][]byte{lsPathAttr(fadTLV(128, tlv(fadSubTLVUnsupported)))})
	require.NoError(t, err)
	assert.Equal(t, []string{"FAD Unsupported sub-TLV present"}, got[128])
}
