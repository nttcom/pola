// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package gobgp

import (
	"encoding/binary"
	"testing"

	"github.com/osrg/gobgp/v4/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

func tlv(t uint16, v ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))

	return append(b, v...)
}

func u32be(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}

	return out
}

func asla(sabm, udabm []byte, subTLVs ...[]byte) []byte {
	v := append([]byte{byte(len(sabm)), byte(len(udabm)), 0, 0}, sabm...)
	v = append(v, udabm...)

	return tlv(tlvTypeASLA, cat(append([][]byte{v}, subTLVs...)...)...)
}

// lsPathAttr serializes a BGP-LS path attribute (flags, type 29, length).
func lsPathAttr(value []byte) []byte {
	if len(value) > 255 {
		return cat([]byte{0x80 | 0x10, pathAttrTypeLS}, binary.BigEndian.AppendUint16(nil, uint16(len(value))), value)
	}

	return cat([]byte{0x80, pathAttrTypeLS, byte(len(value))}, value)
}

var flexSABM = []byte{0x10, 0, 0, 0}

func TestLinkASLAFromAttributes(t *testing.T) {
	t.Parallel()

	delay := func(a byte, d uint32) []byte { return []byte{a, byte(d >> 16), byte(d >> 8), byte(d)} }
	minMax := func(a byte, minD, maxD uint32) []byte {
		return append(delay(a, minD), delay(0, maxD)...)
	}
	u := func(v uint32) *uint32 { return &v }

	t.Run("decodes every Flex-Algo attribute", func(t *testing.T) {
		t.Parallel()

		attr := lsPathAttr(asla(flexSABM, nil,
			tlv(tlvTypeExtAdminGroup, cat(u32be(0b11), u32be(0b1))...),
			tlv(tlvTypeSRLG, cat(u32be(5), u32be(6))...),
			tlv(tlvTypeTEMetric, u32be(77)...),
			tlv(tlvTypeLinkDelay, delay(0, 300)...),
			tlv(tlvTypeMinMaxDelay, minMax(0, 100, 900)...),
		))

		got, err := linkASLAFromAttributes([][]byte{attr})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, table.ApplicationMask{Standard: flexSABM}, got[0].Applications)
		assert.Equal(t, table.LinkAttributes{
			Affinity: table.Affinity{0b11, 0b1}, AffinityExtended: true,
			SRLGs:    []uint32{5, 6},
			TEMetric: u(77),
			Delay:    u(300),
			MinDelay: u(100),
		}, got[0].Attributes)
	})

	t.Run("extended admin group supersedes admin group in either order", func(t *testing.T) {
		t.Parallel()

		for _, subs := range [][][]byte{
			{tlv(tlvTypeAdminGroup, u32be(1)...), tlv(tlvTypeExtAdminGroup, u32be(2)...)},
			{tlv(tlvTypeExtAdminGroup, u32be(2)...), tlv(tlvTypeAdminGroup, u32be(1)...)},
		} {
			got, err := linkASLAFromAttributes([][]byte{lsPathAttr(asla(flexSABM, nil, subs...))})
			require.NoError(t, err)
			assert.Equal(t, table.Affinity{2}, got[0].Attributes.Affinity)
		}
	})

	t.Run("ASLAs keep the order of the BGP-LS attribute", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(cat(
			asla(flexSABM, nil, tlv(tlvTypeTEMetric, u32be(1)...)),
			asla(flexSABM, nil, tlv(tlvTypeTEMetric, u32be(2)...)),
		))})
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.Equal(t, u(1), got[0].Attributes.TEMetric)
		assert.Equal(t, u(2), got[1].Attributes.TEMetric)
	})

	t.Run("an anomalous delay is treated as not advertised", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(asla(flexSABM, nil,
			tlv(tlvTypeLinkDelay, delay(0x80, 5)...),
			tlv(tlvTypeMinMaxDelay, minMax(0x80, 1, 2)...),
		))})
		require.NoError(t, err)
		assert.Nil(t, got[0].Attributes.Delay)
		assert.Nil(t, got[0].Attributes.MinDelay)
	})

	t.Run("an advertised zero metric differs from an absent one", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeTEMetric, u32be(0)...)))})
		require.NoError(t, err)
		assert.Equal(t, u(0), got[0].Attributes.TEMetric)
	})

	t.Run("zero-length masks and user-defined masks are preserved", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(cat(
			asla(nil, nil, tlv(tlvTypeTEMetric, u32be(1)...)),
			asla(nil, []byte{0x80, 0, 0, 0}, tlv(tlvTypeTEMetric, u32be(2)...)),
		))})
		require.NoError(t, err)
		require.Len(t, got, 2)
		assert.True(t, got[0].Applications.IsEmpty())
		assert.Equal(t, []byte{0x80, 0, 0, 0}, got[1].Applications.UserDefined)
	})

	t.Run("an oversized mask is ignored, not an error", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(asla(make([]byte, 12), nil))})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("a long attribute with the extended-length flag", func(t *testing.T) {
		t.Parallel()

		subs := make([][]byte, 0, 40)
		for range 40 {
			subs = append(subs, tlv(tlvTypeTEMetric, u32be(9)...))
		}

		got, err := linkASLAFromAttributes([][]byte{lsPathAttr(asla(flexSABM, nil, subs...))})
		require.NoError(t, err)
		require.Len(t, got, 1)
	})

	t.Run("no BGP-LS attribute or no ASLA yields nothing", func(t *testing.T) {
		t.Parallel()

		got, err := linkASLAFromAttributes(nil)
		require.NoError(t, err)
		assert.Nil(t, got)

		got, err = linkASLAFromAttributes([][]byte{{0x40, 1, 1, 0}, lsPathAttr(tlv(tlvTypeTEMetric, u32be(1)...))})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	malformed := map[string][]byte{
		"truncated ASLA header":             lsPathAttr(tlv(tlvTypeASLA, 0, 0)),
		"mask length not a multiple of 4":   lsPathAttr(asla([]byte{1, 2}, nil)),
		"masks overrun the TLV":             lsPathAttr(tlv(tlvTypeASLA, 4, 0, 0, 0, 1)),
		"sub-TLV overruns the ASLA":         lsPathAttr(tlv(tlvTypeASLA, 0, 0, 0, 0, 0x04, 0x44, 0, 8, 1)),
		"TE metric with the wrong length":   lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeTEMetric, 1, 2))),
		"SRLG not a multiple of 4":          lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeSRLG, 1, 2, 3))),
		"empty extended admin group":        lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeExtAdminGroup))),
		"link delay with the wrong length":  lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeLinkDelay, 0, 0))),
		"min/max delay with wrong length":   lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeMinMaxDelay, 0, 0, 0, 0))),
		"admin group with the wrong length": lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeAdminGroup, 1))),
		"BGP-LS length mismatch":            {0x80, pathAttrTypeLS, 9, 0},
		"truncated path attribute":          {0x80, pathAttrTypeLS},
	}
	for name, attr := range malformed {
		t.Run("malformed: "+name, func(t *testing.T) {
			t.Parallel()

			_, err := linkASLAFromAttributes([][]byte{attr})
			assert.Error(t, err)
		})
	}
}

func TestConvertLink_ASLA(t *testing.T) {
	t.Parallel()

	node := func(id string) *api.LsNodeDescriptor { return &api.LsNodeDescriptor{Asn: 65000, IgpRouterId: id} }
	nlri := &api.LsAddrPrefix{Nlri: &api.LsAddrPrefix_LsNLRI{Nlri: &api.LsAddrPrefix_LsNLRI_Link{Link: &api.LsLinkNLRI{
		LocalNode:      node("a"),
		RemoteNode:     node("b"),
		LinkDescriptor: &api.LsLinkDescriptor{InterfaceAddrIpv4: "10.0.0.1", NeighborAddrIpv4: "10.0.0.2"},
	}}}}
	// The decoded attribute carries legacy TLVs that Flex-Algo must not consume.
	lsAttr := &api.Attribute_Ls{Ls: &api.LsAttribute{Link: &api.LsAttributeLink{IgpMetric: 10, DefaultTeMetric: 99, AdminGroup: 1}}}

	convert := func(t *testing.T, pattrs ...[]byte) *table.LsLink {
		t.Helper()

		elems, err := convertLink(nlri, lsAttr, &api.Path{PattrsBinary: pattrs})
		require.NoError(t, err)
		require.Len(t, elems, 1)

		return elems[0].(*table.LsLink) //nolint:forcetypeassert // convertLink returns a link
	}

	t.Run("ASLA from the raw attribute lands on the link", func(t *testing.T) {
		t.Parallel()

		l := convert(t, lsPathAttr(asla(flexSABM, nil, tlv(tlvTypeTEMetric, u32be(7)...))))
		require.Len(t, l.ASLA, 1)
		assert.False(t, l.ASLAMalformed)

		got, err := l.FlexAlgoMetric(table.TEMetric)
		require.NoError(t, err)
		assert.Equal(t, uint32(7), got, "the top-level TE metric 99 must not be used")
	})

	t.Run("a link without ASLA has no Flex-Algo TE metric", func(t *testing.T) {
		t.Parallel()

		l := convert(t)
		assert.Empty(t, l.ASLA)

		_, err := l.FlexAlgoMetric(table.TEMetric)
		assert.Error(t, err)
	})

	t.Run("a malformed ASLA flags the link but keeps it", func(t *testing.T) {
		t.Parallel()

		l := convert(t, lsPathAttr(tlv(tlvTypeASLA, 0, 0)))
		assert.True(t, l.ASLAMalformed)
		assert.Nil(t, l.ASLA)

		m, err := l.Metric(table.IGPMetric)
		require.NoError(t, err)
		assert.Equal(t, uint32(10), m, "non-Flex-Algo computation is unaffected")
	})
}

func TestLsAttributeValue_TruncatedExtendedHeader(t *testing.T) {
	t.Parallel()

	_, _, err := lsAttributeValue([]byte{pathAttrFlagExtendedLength, pathAttrTypeLS, 0})
	assert.EqualError(t, err, "BGP-LS attribute header is truncated")
}

func TestSplitTLVs_TruncatedHeader(t *testing.T) {
	t.Parallel()

	err := splitTLVs([]byte{0, 1, 0}, func(uint16, []byte) error { return nil })
	assert.EqualError(t, err, "TLV header is truncated")
}

func TestAttributeDecoder_ExtendedAdminGroupNotMultipleOf4(t *testing.T) {
	t.Parallel()

	d := &attributeDecoder{attrs: &table.LinkAttributes{}}
	err := d.decode(tlvTypeExtAdminGroup, []byte{1, 2, 3})
	require.ErrorContains(t, err, "not a multiple of 4")
	assert.False(t, d.attrs.AffinityExtended)
}
