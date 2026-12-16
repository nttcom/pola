// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/packet/pcep"
)

func findAssocTypeList(t *testing.T, caps []pcep.CapabilityInterface) *pcep.AssocTypeList {
	t.Helper()

	for _, capability := range caps {
		if v, ok := capability.(*pcep.AssocTypeList); ok {
			return v
		}
	}

	require.Fail(t, "expected DefaultCapabilities to include an AssocTypeList")

	return nil
}

func TestDefaultCapabilities(t *testing.T) {
	t.Parallel()

	caps := pcep.DefaultCapabilities()
	require.Len(t, caps, 5)

	statefulCap, ok := caps[0].(*pcep.StatefulPCECapability)
	require.True(t, ok, "expected DefaultCapabilities[0] to be a StatefulPCECapability")
	assert.True(t, statefulCap.LSPUpdateCapability)
	assert.True(t, statefulCap.LSPInstantiationCapability)
	assert.True(t, statefulCap.ColorCapability)

	pstCap, ok := caps[1].(*pcep.PathSetupTypeCapability)
	require.True(t, ok, "expected DefaultCapabilities[1] to be a PathSetupTypeCapability")
	assert.Equal(t, pcep.Psts{pcep.PathSetupTypeSRTE, pcep.PathSetupTypeSRv6TE}, pstCap.PathSetupTypes)
	require.Len(t, pstCap.SubTLVs, 2)

	srCap, ok := pstCap.SubTLVs[0].(*pcep.SRPCECapability)
	require.True(t, ok, "expected the first PST-CAPABILITY sub-TLV to be SR-PCE-CAPABILITY")
	// RFC 8664 §5.1: a PCE MUST set N-Flag=0, X-Flag=1, and MSD=0.
	assert.False(t, srCap.IsNAISupported)
	assert.True(t, srCap.HasUnlimitedMaxSIDDepth)
	assert.Equal(t, uint8(0), srCap.MaximumSidDepth)

	srv6Cap, ok := pstCap.SubTLVs[1].(*pcep.SRv6PCECapability)
	require.True(t, ok, "expected the second PST-CAPABILITY sub-TLV to be SRv6-PCE-CAPABILITY")
	// RFC 9603 §5.1: a PCE MUST set the N flag to zero and omit the MSD.
	assert.False(t, srv6Cap.IsNAISupported)

	assocCap, ok := caps[2].(*pcep.AssocTypeList)
	require.True(t, ok, "expected DefaultCapabilities[2] to be an AssocTypeList")
	// RFC 9862 §5.2: a PCEP speaker MUST advertise the SRPA type before using it.
	assert.Equal(t, []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation}, assocCap.AssocTypes)
	assert.NotContains(t, assocCap.AssocTypes, pcep.AssocTypeSRPolicyAssociationCisco)
	assert.NotContains(t, assocCap.AssocTypes, pcep.AssocTypeSRPolicyAssociationJuniper)

	srPolicyCap, ok := caps[3].(*pcep.SRPolicyCapability)
	require.True(t, ok, "expected DefaultCapabilities[3] to be an SRPolicyCapability")
	// RFC 9862 §5.1: SRPOLICY-CAPABILITY accompanies SRPA in ASSOC-TYPE-LIST.
	// Pola does not support the P/E/I/L features.
	assert.Equal(t, &pcep.SRPolicyCapability{}, srPolicyCap)

	multipathCap, ok := caps[4].(*pcep.MultipathCapability)
	require.True(t, ok, "expected DefaultCapabilities[4] to be a MultipathCapability")
	assert.Equal(t, uint16(1), multipathCap.MaxMultipaths)
	assert.False(t, multipathCap.IsWeightedSupported)
	assert.False(t, multipathCap.IsOppositeDirSupported)
	assert.False(t, multipathCap.IsForwardClassSupported)
	assert.False(t, multipathCap.IsCompositePathSupported)
}

func TestPolaAssocTypes(t *testing.T) {
	t.Parallel()

	assocCap := findAssocTypeList(t, pcep.DefaultCapabilities())

	assert.Equal(t, assocCap.AssocTypes, pcep.PolaAssocTypes())

	// Ensure the returned slice is a copy and cannot mutate the defaults.
	got := pcep.PolaAssocTypes()
	got[0] = pcep.AssocTypeSRPolicyAssociationCisco

	rebuiltAssocCap := findAssocTypeList(t, pcep.DefaultCapabilities())
	assert.Equal(t, []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation}, rebuiltAssocCap.AssocTypes)
}

func TestFlattenCapabilities(t *testing.T) {
	t.Parallel()

	statefulCap := &pcep.StatefulPCECapability{LSPUpdateCapability: true}
	srCap := &pcep.SRPCECapability{HasUnlimitedMaxSIDDepth: true}
	srv6Cap := &pcep.SRv6PCECapability{IsNAISupported: true}
	pstCap := &pcep.PathSetupTypeCapability{
		PathSetupTypes: pcep.Psts{pcep.PathSetupTypeSRTE, pcep.PathSetupTypeSRv6TE},
		SubTLVs:        []pcep.TLVInterface{srCap, srv6Cap},
	}

	cases := map[string]struct {
		input    []pcep.CapabilityInterface
		expected []pcep.CapabilityInterface
	}{
		"Nil": {nil, []pcep.CapabilityInterface{}},
		"TopLevelOnly": {
			[]pcep.CapabilityInterface{statefulCap},
			[]pcep.CapabilityInterface{statefulCap},
		},
		"PSTCapAppendsSubCapabilitiesAfterTopLevel": {
			[]pcep.CapabilityInterface{statefulCap, pstCap},
			[]pcep.CapabilityInterface{statefulCap, pstCap, srCap, srv6Cap},
		},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, c.expected, pcep.FlattenCapabilities(c.input))
		})
	}
}

func TestDefaultCapabilities_WireRoundTrip(t *testing.T) {
	t.Parallel()

	for _, capability := range pcep.DefaultCapabilities() {
		b, err := capability.Serialize()
		require.NoError(t, err, "%T must serialize", capability)

		decodedTLVs, err := pcep.DecodeTLVs(b)
		require.NoError(t, err, "%T must decode its own serialized bytes", capability)
		require.Len(t, decodedTLVs, 1)
		assert.Equal(t, capability, decodedTLVs[0], "%T round-trip mismatch", capability)
	}
}

func TestCapabilityNegotiationHelpers(t *testing.T) {
	t.Parallel()

	color := &pcep.StatefulPCECapability{ColorCapability: true}
	noColor := &pcep.StatefulPCECapability{}
	srpaList := &pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation}}
	ciscoList := &pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociationCisco}}
	srPolicyCap := &pcep.SRPolicyCapability{}
	local := pcep.DefaultCapabilities()

	cases := map[string]struct {
		peer           []pcep.CapabilityInterface
		wantColor      bool
		wantAdvertises bool
		wantExchanged  bool
		wantNegotiated bool
		wantAssocType  bool
	}{
		"Nothing":                 {peer: nil},
		"ColorOnly":               {peer: []pcep.CapabilityInterface{color}, wantColor: true},
		"ColorFlagClear":          {peer: []pcep.CapabilityInterface{noColor}},
		"AssocTypeListOnly":       {peer: []pcep.CapabilityInterface{srpaList}, wantAdvertises: true, wantAssocType: true},
		"SRPolicyCapabilityOnly":  {peer: []pcep.CapabilityInterface{srPolicyCap}, wantAdvertises: true, wantExchanged: true},
		"CiscoLegacyWithCapTLV":   {peer: []pcep.CapabilityInterface{ciscoList, srPolicyCap}, wantAdvertises: true, wantExchanged: true},
		"FullSRPolicyAssociation": {peer: []pcep.CapabilityInterface{color, srpaList, srPolicyCap}, wantColor: true, wantAdvertises: true, wantExchanged: true, wantNegotiated: true, wantAssocType: true},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.wantColor, pcep.HasColorCapability(tt.peer))
			assert.Equal(t, tt.wantAdvertises, pcep.AdvertisesSRPolicyAssociation(tt.peer))
			assert.Equal(t, tt.wantExchanged, pcep.SRPolicyCapabilityExchanged(local, tt.peer))
			assert.Equal(t, tt.wantNegotiated, pcep.SRPolicyAssociationNegotiated(local, tt.peer))
			assert.Equal(t, tt.wantAssocType, pcep.SRPolicyAssociationTypeExchanged(local, tt.peer))
		})
	}

	// Exchange requires the TLV on both sides.
	full := []pcep.CapabilityInterface{color, srpaList, srPolicyCap}
	localWithoutCapTLV := []pcep.CapabilityInterface{color, srpaList}
	assert.False(t, pcep.SRPolicyCapabilityExchanged(localWithoutCapTLV, full))
	assert.False(t, pcep.SRPolicyAssociationNegotiated(localWithoutCapTLV, full))
	assert.True(t, pcep.SRPolicyAssociationTypeExchanged(localWithoutCapTLV, full))
}

// Pola advertises SRPOLICY-CAPABILITY with SR Policy Association in
// ASSOC-TYPE-LIST (RFC 9862 §5.1); verify typed decoding.
func TestDefaultCapabilities_OpenCarriesSRPolicyCapability(t *testing.T) {
	t.Parallel()

	raw, err := pcep.NewOpenMessage(1, 30, 120, pcep.DefaultCapabilities()).Serialize()
	require.NoError(t, err)

	assert.True(t, bytes.Contains(raw, []byte{0x00, 0x47, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00}),
		"Open must carry SRPOLICY-CAPABILITY (type 71, length 4, no flags)")
	assert.True(t, bytes.Contains(raw, []byte{0x00, 0x23, 0x00, 0x02, 0x00, 0x06}),
		"Open must carry ASSOC-TYPE-LIST listing SR Policy Association (6)")

	decoded := &pcep.OpenMessage{}
	require.NoError(t, decoded.DecodeFromBytes(raw[pcep.CommonHeaderLength:]))
	assert.True(t, pcep.HasSRPolicyCapability(decoded.OpenObject.Caps))
	assert.True(t, pcep.AdvertisesSRPolicyAssociation(decoded.OpenObject.Caps))
	assert.True(t, pcep.SRPolicyAssociationNegotiated(pcep.DefaultCapabilities(), decoded.OpenObject.Caps))
}
