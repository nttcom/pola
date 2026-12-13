// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
)

func srpaNegotiatedPeerCaps() []pcep.CapabilityInterface {
	return []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList, &pcep.SRPolicyCapability{}}
}

// newSRPASession returns a session whose Opens negotiated peerCaps, and the
// PCC side of its connection.
func newSRPASession(t *testing.T, peerCaps []pcep.CapabilityInterface) (*Session, *net.TCPConn) {
	t.Helper()

	server, client := newTCPConnPair(t)
	t.Cleanup(func() {
		assertCloseIgnoringClosed(t, server)
		assert.NoError(t, client.Close())
	})

	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
	ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.DeterminePccType(peerCaps), peerCaps)
	ss.setState(SessionStateUp)

	return ss, client
}

func requirePCErr(t *testing.T, r io.Reader, errorType, errorValue uint8) {
	t.Helper()

	pcerr := readPCErrMessage(t, r)
	require.Len(t, pcerr.Errors, 1)
	assert.Equal(t, errorType, pcerr.Errors[0].ErrorType, "Error-Type")
	assert.Equal(t, errorValue, pcerr.Errors[0].ErrorValue, "Error-value")
}

func cpathIDOf(t *testing.T, assoc *pcep.AssociationObject) *pcep.SRPolicyCandidatePathIdentifier {
	t.Helper()

	cpath := assoc.CandidatePathIdentifier()
	require.NotNil(t, cpath)

	return cpath
}

// RFC 9862 §4: a PCC-originated SR Policy LSP on a session that negotiated
// the SR Policy Association must carry one; otherwise PCErr (6, 22).
func TestHandleStateReport_MissingSRPolicyAssociation(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		peerCaps   []pcep.CapabilityInterface
		modify     func(sr *pcep.StateReport)
		wantReject bool
	}{
		"Negotiated": {
			peerCaps:   srpaNegotiatedPeerCaps(),
			wantReject: true,
		},
		"NegotiatedDuringSynchronization": {
			peerCaps:   srpaNegotiatedPeerCaps(),
			modify:     func(sr *pcep.StateReport) { sr.LSPObject.SFlag = true },
			wantReject: true,
		},
		"NegotiatedWithSRPathSetupType": {
			peerCaps: srpaNegotiatedPeerCaps(),
			modify: func(sr *pcep.StateReport) {
				sr.SrpObject.TLVs = []pcep.TLVInterface{&pcep.PathSetupType{PathSetupType: pcep.PathSetupTypeSRTE}}
				sr.EroObject.EroSubobjects = nil
			},
			wantReject: true,
		},
		"RSVPTEPathSetupType": {
			peerCaps: srpaNegotiatedPeerCaps(),
			modify: func(sr *pcep.StateReport) {
				sr.SrpObject.TLVs = []pcep.TLVInterface{&pcep.PathSetupType{PathSetupType: pcep.PathSetupTypeRSVPTE}}
			},
		},
		"PCEInitiatedLSP": {
			peerCaps: srpaNegotiatedPeerCaps(),
			modify:   func(sr *pcep.StateReport) { sr.LSPObject.CFlag = true },
		},
		"RemovedLSP": {
			peerCaps: srpaNegotiatedPeerCaps(),
			modify:   func(sr *pcep.StateReport) { sr.LSPObject.RFlag = true },
		},
		"PeerOmittedAssocType": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), &pcep.SRPolicyCapability{}},
		},
		"PeerOmittedSRPolicyCapability": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList},
		},
		// A legacy association type does not exempt a session that also
		// negotiated the SR Policy Association.
		"CiscoLegacyWithSRPANegotiated": {
			peerCaps: []pcep.CapabilityInterface{
				peerColorCap, srMPLSPeerPST(),
				&pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation, pcep.AssocTypeSRPolicyAssociationCisco}},
				&pcep.SRPolicyCapability{},
			},
			wantReject: true,
		},
		"JuniperLegacyWithSRPANegotiated": {
			peerCaps: []pcep.CapabilityInterface{
				peerColorCap, srMPLSPeerPST(),
				&pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation, pcep.AssocTypeSRPolicyAssociationJuniper}},
				&pcep.SRPolicyCapability{},
			},
			modify: func(sr *pcep.StateReport) {
				juniper, err := pcep.NewAssociationObject(sr.LSPObject.SrcAddr, sr.LSPObject.DstAddr, 55, 33, pcep.VendorSpecific(pcep.JuniperLegacy))
				if err != nil {
					panic(err)
				}

				sr.AssociationObjects = []*pcep.AssociationObject{juniper}
			},
			wantReject: true,
		},
		"CiscoLegacyOnly": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerCiscoList},
		},
		"JuniperLegacyOnly": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerJuniperList},
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ss, pcc := newSRPASession(t, tt.peerCaps)

			sr := newTestStateReport(t, 9, 0)
			sr.AssociationObjects = nil

			if tt.modify != nil {
				tt.modify(sr)
			}

			err := ss.handleStateReport(sr, pcep.NewPCRptMessage())
			if !tt.wantReject {
				require.NoError(t, err)
				assert.Equal(t, uint64(0), ss.Stats().PCErrSent)

				return
			}

			require.Error(t, err)
			requirePCErr(t, pcc, pcepErrorTypeMandatoryObjectMissing, pcepErrorValueMissingSRPolicyAssociation)

			_, found := ss.SearchSRPolicy(9)
			assert.False(t, found, "the report must not be registered")
		})
	}
}

// RFC 9862 §4, §4.4, §4.5: malformed SR Policy Associations are rejected.
func TestHandleStateReport_InvalidSRPolicyAssociationParameters(t *testing.T) {
	t.Parallel()

	withoutTLV := func(typ pcep.TLVType) func(sr *pcep.StateReport) {
		return func(sr *pcep.StateReport) {
			assoc := sr.AssociationObjects[0]

			var kept []pcep.TLVInterface

			for _, tlv := range assoc.TLVs {
				if tlv.Type() != typ {
					kept = append(kept, tlv)
				}
			}

			assoc.TLVs = kept
		}
	}

	cases := map[string]struct {
		modify         func(sr *pcep.StateReport)
		wantErrorType  uint8
		wantErrorValue uint8
	}{
		"AssociationIDNotOne": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].AssocID = 0 },
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"UnspecifiedAssociationSource": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].AssocSrc = netip.IPv4Unspecified() },
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		// The Association Source must be the headend reported in the
		// LSP-IDENTIFIERS TLV (RFC 9862 §4.4).
		"AssociationSourceIsNotTheHeadend": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].AssocSrc = netip.MustParseAddr("10.255.0.9") },
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"MissingExtendedAssociationID": {
			modify:         withoutTLV(pcep.TLVExtendedAssociationID),
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"ZeroColor": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].ExtendedAssociationID().Color = 0 },
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"MissingEndpoint": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].ExtendedAssociationID().Endpoint = netip.Addr{} },
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"MissingCandidatePathIdentifier": {
			modify:         withoutTLV(pcep.TLVSRPolicyCPathID),
			wantErrorType:  pcepErrorTypeMandatoryObjectMissing,
			wantErrorValue: pcepErrorValueMissingSRPolicyMandatoryTLV,
		},
		"TwoSRPolicyAssociations": {
			modify: func(sr *pcep.StateReport) {
				other, err := pcep.NewAssociationObject(sr.LSPObject.SrcAddr, netip.MustParseAddr("10.255.0.3"), testSRPAColor, 0)
				if err != nil {
					panic(err)
				}

				sr.AssociationObjects = append(sr.AssociationObjects, other)
			},
			wantErrorType:  pcepErrorTypeAssociationError,
			wantErrorValue: pcepErrorValueCannotJoinAssociationGroup,
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ss, pcc := newSRPASession(t, srpaNegotiatedPeerCaps())

			sr := newTestStateReport(t, 9, 0)
			tt.modify(sr)

			require.Error(t, ss.handleStateReport(sr, pcep.NewPCRptMessage()))
			requirePCErr(t, pcc, tt.wantErrorType, tt.wantErrorValue)

			_, found := ss.SearchSRPolicy(9)
			assert.False(t, found, "the report must not be registered")
		})
	}
}

func TestHandleStateReport_ValidSRPolicyAssociationsAreAccepted(t *testing.T) {
	t.Parallel()

	cases := map[string]func(sr *pcep.StateReport){
		"Plain": func(*pcep.StateReport) {},
		// Same association group twice is a single SRPA (RFC 9862 §4).
		"DuplicateOfSameGroup": func(sr *pcep.StateReport) {
			sr.AssociationObjects = append(sr.AssociationObjects, sr.AssociationObjects[0])
		},
		// Color-only steering uses the unspecified endpoint (RFC 9862 §4.4).
		"ColorOnlyEndpoint": func(sr *pcep.StateReport) {
			sr.AssociationObjects[0].ExtendedAssociationID().Endpoint = netip.IPv4Unspecified()
		},
		// An IPv6 headend cannot be compared with an IPv4 tunnel sender.
		"HeadendInOtherAddressFamily": func(sr *pcep.StateReport) {
			sr.AssociationObjects[0].ObjectType = pcep.ObjectTypeAssociationIPv6
			sr.AssociationObjects[0].AssocSrc = netip.MustParseAddr("2001:db8::1")
		},
		// Without the LSP-IDENTIFIERS TLV no headend is reported.
		"NoTunnelSender": func(sr *pcep.StateReport) {
			sr.LSPObject.SrcAddr = netip.Addr{}
		},
		// Only the first TLV instance is processed (RFC 9862 §4.5).
		"SecondExtendedAssociationIDIgnored": func(sr *pcep.StateReport) {
			sr.AssociationObjects[0].TLVs = append(sr.AssociationObjects[0].TLVs, pcep.NewExtendedAssociationID(0, netip.Addr{}))
		},
	}

	for name, modify := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ss, _ := newSRPASession(t, srpaNegotiatedPeerCaps())

			sr := newTestStateReport(t, 9, 0)
			modify(sr)

			require.NoError(t, ss.handleStateReport(sr, pcep.NewPCRptMessage()))
			assert.Equal(t, uint64(0), ss.Stats().PCErrSent)

			_, found := ss.SearchSRPolicy(9)
			assert.True(t, found)
		})
	}
}

// RFC 9862 §4.1, §4.2: identifiers must not change for the session lifetime.
func TestHandleStateReport_SRPolicyAssociationIdentifiersMustNotChange(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		modify         func(sr *pcep.StateReport)
		wantErrorValue uint8
	}{
		"Color": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].ExtendedAssociationID().Color++ },
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"Endpoint": {
			modify: func(sr *pcep.StateReport) {
				sr.AssociationObjects[0].ExtendedAssociationID().Endpoint = netip.MustParseAddr("10.255.0.9")
			},
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"Headend": {
			modify: func(sr *pcep.StateReport) {
				sr.LSPObject.SrcAddr = netip.MustParseAddr("10.255.0.9")
				sr.AssociationObjects[0].AssocSrc = sr.LSPObject.SrcAddr
			},
			wantErrorValue: pcepErrorValueSRPolicyIdentifierMismatch,
		},
		"Discriminator": {
			modify:         func(sr *pcep.StateReport) { sr.AssociationObjects[0].CandidatePathIdentifier().Discriminator++ },
			wantErrorValue: pcepErrorValueSRPolicyCandidatePathIDMismatch,
		},
		"Originator": {
			modify: func(sr *pcep.StateReport) {
				sr.AssociationObjects[0].CandidatePathIdentifier().OriginatorAddr = netip.MustParseAddr("192.0.2.1")
			},
			wantErrorValue: pcepErrorValueSRPolicyCandidatePathIDMismatch,
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ss, pcc := newSRPASession(t, srpaNegotiatedPeerCaps())

			require.NoError(t, ss.handleStateReport(newTestStateReport(t, 9, 0), pcep.NewPCRptMessage()))

			changed := newTestStateReport(t, 9, 0)
			changed.LSPObject.LSPID = 2
			tt.modify(changed)

			require.Error(t, ss.handleStateReport(changed, pcep.NewPCRptMessage()))
			requirePCErr(t, pcc, pcepErrorTypeAssociationError, tt.wantErrorValue)

			policy, found := ss.SearchSRPolicy(9)
			require.True(t, found)
			assert.Equal(t, uint16(0), policy.LSPID, "the rejected report must not update the policy")
		})
	}
}

// RFC 9862 §4.2: Candidate Paths of one SR Policy need distinct identifiers.
func TestHandleStateReport_DuplicateCandidatePathIdentifier(t *testing.T) {
	t.Parallel()

	ss, pcc := newSRPASession(t, srpaNegotiatedPeerCaps())

	first := newTestStateReport(t, 9, 0)
	require.NoError(t, ss.handleStateReport(first, pcep.NewPCRptMessage()))

	duplicate := newTestStateReport(t, 10, 0)
	cpathIDOf(t, duplicate.AssociationObjects[0]).Discriminator = cpathIDOf(t, first.AssociationObjects[0]).Discriminator

	require.Error(t, ss.handleStateReport(duplicate, pcep.NewPCRptMessage()))
	requirePCErr(t, pcc, pcepErrorTypeAssociationError, pcepErrorValueSRPolicyCandidatePathIDMismatch)

	_, found := ss.SearchSRPolicy(10)
	assert.False(t, found)

	// Another SR Policy may reuse the Candidate Path Identifier.
	otherPolicy := newTestStateReport(t, 11, 0)
	otherPolicy.AssociationObjects[0].ExtendedAssociationID().Color++
	cpathIDOf(t, otherPolicy.AssociationObjects[0]).Discriminator = cpathIDOf(t, first.AssociationObjects[0]).Discriminator
	require.NoError(t, ss.handleStateReport(otherPolicy, pcep.NewPCRptMessage()))

	// A removed LSP releases its identifiers.
	removal := newTestStateReport(t, 9, 0)
	removal.LSPObject.RFlag = true
	require.NoError(t, ss.handleStateReport(removal, pcep.NewPCRptMessage()))
	require.NoError(t, ss.handleStateReport(duplicate, pcep.NewPCRptMessage()))

	assert.Equal(t, uint64(1), ss.Stats().PCErrSent)
}

// The PCErr is sent over the wire for a PCRpt received from the PCC.
func TestReceivePCEPMessage_MissingSRPolicyAssociationSendsPCErr(t *testing.T) {
	t.Parallel()

	ss, pcc := newSRPASession(t, srpaNegotiatedPeerCaps())

	sr := newTestStateReport(t, 9, 0)
	sr.SrpObject.TLVs = []pcep.TLVInterface{&pcep.PathSetupType{PathSetupType: pcep.PathSetupTypeSRTE}}
	sr.AssociationObjects = nil

	writeStateReportWithAssociation(t, pcc, sr)
	writeMessage(t, pcc, pcep.NewCloseMessage(pcep.CloseReasonNoExplanationProvided))

	require.NoError(t, ss.ReceivePCEPMessage(), "the session stays up")
	requirePCErr(t, pcc, pcepErrorTypeMandatoryObjectMissing, pcepErrorValueMissingSRPolicyAssociation)

	_, found := ss.SearchSRPolicy(9)
	assert.False(t, found)
}

// The RFC 9862 SR Policy Association takes precedence over a vendor-specific
// association reported alongside it.
func TestSRPolicyAssociation_PrefersRFCAssociation(t *testing.T) {
	t.Parallel()

	sr := newTestStateReport(t, 9, 0)
	rfc := sr.AssociationObjects[0]

	juniper, err := pcep.NewAssociationObject(sr.LSPObject.SrcAddr, sr.LSPObject.DstAddr, 55, 33, pcep.VendorSpecific(pcep.JuniperLegacy))
	require.NoError(t, err)

	sr.AssociationObjects = []*pcep.AssociationObject{juniper, rfc}
	assert.Same(t, rfc, srPolicyAssociation(sr))

	sr.AssociationObjects = []*pcep.AssociationObject{juniper}
	assert.Same(t, juniper, srPolicyAssociation(sr))
}

// A negotiated SR Policy Association overrides the legacy Juniper encoding,
// including its IPv4-only endpoint restriction.
func TestValidateEndpointFamilyForPeer_SRPANegotiatedJuniper(t *testing.T) {
	t.Parallel()

	ipv6 := netip.MustParseAddr("2001:db8::2")

	legacy, _ := newSRPASession(t, []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerJuniperList})
	require.Error(t, legacy.validateEndpointFamilyForPeer(ipv6))

	negotiated, _ := newSRPASession(t, []pcep.CapabilityInterface{
		peerColorCap, srMPLSPeerPST(),
		&pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation, pcep.AssocTypeSRPolicyAssociationJuniper}},
		&pcep.SRPolicyCapability{},
	})
	require.NoError(t, negotiated.validateEndpointFamilyForPeer(ipv6))
}

func TestValidateSRPolicyAssociation_PCErrSendFailureIsReported(t *testing.T) {
	t.Parallel()

	server, client := newTCPConnPair(t)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	require.NoError(t, server.Close()) // the PCErr can no longer be written

	peerCaps := srpaNegotiatedPeerCaps()
	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
	ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.DeterminePccType(peerCaps), peerCaps)

	sr := newTestStateReport(t, 9, 0)
	sr.AssociationObjects[0].AssocID = 0

	require.ErrorContains(t, ss.validateSRPolicyAssociation(sr), "failed to send PCErr")
}

// otherEroSubobject represents a non-SR ERO subobject.
type otherEroSubobject struct{ pcep.EroSubobject }

func TestIsSRPolicyLSP(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		sr   *pcep.StateReport
		want bool
	}{
		"NoSRPAndNoERO": {
			sr: &pcep.StateReport{},
		},
		"SRPWithoutPathSetupTypeAndNoERO": {
			sr: &pcep.StateReport{SrpObject: &pcep.SrpObject{}},
		},
		"ERONonSRSubobjectsOnly": {
			sr: &pcep.StateReport{EroObject: &pcep.EroObject{EroSubobjects: []pcep.EroSubobject{otherEroSubobject{}}}},
		},
		"EROWithSRv6Subobject": {
			sr:   &pcep.StateReport{EroObject: &pcep.EroObject{EroSubobjects: []pcep.EroSubobject{&pcep.SRv6EroSubobject{}}}},
			want: true,
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, isSRPolicyLSP(tt.sr))
		})
	}
}

func TestSameAssociationGroup(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddr("10.0.0.1")
	newAssoc := func(withExt bool) *pcep.AssociationObject {
		a := &pcep.AssociationObject{AssocType: pcep.AssocTypeSRPolicyAssociation, AssocID: 1, AssocSrc: src}
		if withExt {
			a.TLVs = []pcep.TLVInterface{&pcep.ExtendedAssociationID{Color: 100, Endpoint: netip.MustParseAddr("10.0.0.2")}}
		}

		return a
	}

	other := newAssoc(true)
	other.AssocType = pcep.AssocTypeSRPolicyAssociationJuniper

	otherColor := newAssoc(true)
	otherColor.ExtendedAssociationID().Color = 200

	assert.True(t, sameAssociationGroup(newAssoc(true), newAssoc(true)))
	assert.True(t, sameAssociationGroup(newAssoc(false), newAssoc(false)), "both without the Extended Association ID TLV")
	assert.False(t, sameAssociationGroup(newAssoc(true), newAssoc(false)), "only one carries the Extended Association ID TLV")
	assert.False(t, sameAssociationGroup(newAssoc(false), newAssoc(true)))
	assert.False(t, sameAssociationGroup(newAssoc(true), other), "different Association Type")
	assert.False(t, sameAssociationGroup(newAssoc(true), otherColor), "different Extended Association ID")
}
