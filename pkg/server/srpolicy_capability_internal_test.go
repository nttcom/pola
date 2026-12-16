// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

func srMPLSPeerPST() *pcep.PathSetupTypeCapability {
	return &pcep.PathSetupTypeCapability{
		PathSetupTypes: pcep.Psts{pcep.PathSetupTypeSRTE},
		SubTLVs:        []pcep.TLVInterface{&pcep.SRPCECapability{HasUnlimitedMaxSIDDepth: true}},
	}
}

var (
	peerColorCap    = &pcep.StatefulPCECapability{LSPUpdateCapability: true, LSPInstantiationCapability: true, ColorCapability: true}
	peerNoColorCap  = &pcep.StatefulPCECapability{LSPUpdateCapability: true, LSPInstantiationCapability: true}
	peerSRPAList    = &pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation}}
	peerCiscoList   = &pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociationCisco}}
	peerJuniperList = &pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociationJuniper}}
)

func readRawPCEPMessage(t *testing.T, r io.Reader) (msgType pcep.MessageType, body []byte) {
	t.Helper()

	headerBytes := make([]byte, pcep.CommonHeaderLength)
	_, err := io.ReadFull(r, headerBytes)
	require.NoError(t, err, "failed to read common header")

	header := &pcep.CommonHeader{}
	require.NoError(t, header.DecodeFromBytes(headerBytes))

	body = make([]byte, header.MessageLength-pcep.CommonHeaderLength)
	_, err = io.ReadFull(r, body)
	require.NoError(t, err, "failed to read message body")

	return header.MessageType, body
}

type wireObject struct {
	class pcep.ObjectClass
	body  []byte
}

func splitObjects(t *testing.T, body []byte) []wireObject {
	t.Helper()

	var objects []wireObject

	for len(body) > 0 {
		require.GreaterOrEqual(t, len(body), 4, "truncated object header")

		length := int(binary.BigEndian.Uint16(body[2:4]))
		require.GreaterOrEqual(t, length, 4)
		require.LessOrEqual(t, length, len(body), "truncated object")

		objects = append(objects, wireObject{class: pcep.ObjectClass(body[0]), body: body[4:length]})
		body = body[length:]
	}

	return objects
}

func findObject(objects []wireObject, c pcep.ObjectClass) (wireObject, bool) {
	i := slices.IndexFunc(objects, func(o wireObject) bool { return o.class == c })
	if i < 0 {
		return wireObject{}, false
	}

	return objects[i], true
}

func colorTLVBytes(color uint32) []byte {
	return pcep.AppendByteSlices([]byte{0x00, 0x43, 0x00, 0x04}, pcep.Uint32ToByteSlice(color))
}

// RFC 9862 requires both ASSOC-TYPE-LIST type 6 and SRPOLICY-CAPABILITY
// for the SR Policy Association; RFC 9863 §2 requires omitting COLOR on
// SR paths when Pola advertises both color and SR Policy Association capability.
func TestSendPCInitiate_WireEncodingFollowsNegotiatedCapabilities(t *testing.T) {
	t.Parallel()

	const color = 0x0102_0304

	cases := map[string]struct {
		peerCaps      []pcep.CapabilityInterface
		wantAssocType pcep.AssocType // 0 when no ASSOCIATION object is expected
		wantVendor    bool
	}{
		"SRPANegotiated": {
			peerCaps:      []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList, &pcep.SRPolicyCapability{}},
			wantAssocType: pcep.AssocTypeSRPolicyAssociation,
			wantVendor:    true,
		},
		// Pre-RFC 9862 PCCs (e.g. Junos 25.2R1.9) list the SR Policy
		// Association type but omit SRPOLICY-CAPABILITY; Pola still sends the
		// association so that they receive the color.
		"AssocTypeListWithoutSRPolicyCapability": {
			peerCaps:      []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList},
			wantAssocType: pcep.AssocTypeSRPolicyAssociation,
			wantVendor:    true,
		},
		"SRPolicyCapabilityWithoutAssocTypeList": {
			peerCaps:   []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), &pcep.SRPolicyCapability{}},
			wantVendor: true,
		},
		"RFCPeerWithColorOnly": {
			peerCaps:   []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST()},
			wantVendor: true,
		},
		"RFCPeerWithoutColor": {
			peerCaps:   []pcep.CapabilityInterface{peerNoColorCap, srMPLSPeerPST()},
			wantVendor: true,
		},
		"CiscoLegacyWithColor": {
			peerCaps:   []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerCiscoList},
			wantVendor: true,
		},
		"JuniperLegacyWithColor": {
			peerCaps:      []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerJuniperList},
			wantAssocType: pcep.AssocTypeSRPolicyAssociationJuniper,
		},
		// RFC 9862 §4 requires the SR Policy Association for every SR Policy LSP
		// when negotiated, even if a legacy association type is also advertised.
		"CiscoLegacyWithSRPANegotiated": {
			peerCaps: []pcep.CapabilityInterface{
				peerColorCap, srMPLSPeerPST(),
				&pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation, pcep.AssocTypeSRPolicyAssociationCisco}},
				&pcep.SRPolicyCapability{},
			},
			wantAssocType: pcep.AssocTypeSRPolicyAssociation,
			wantVendor:    true,
		},
		"JuniperLegacyWithSRPANegotiated": {
			peerCaps: []pcep.CapabilityInterface{
				peerColorCap, srMPLSPeerPST(),
				&pcep.AssocTypeList{AssocTypes: []pcep.AssocType{pcep.AssocTypeSRPolicyAssociation, pcep.AssocTypeSRPolicyAssociationJuniper}},
				&pcep.SRPolicyCapability{},
			},
			wantAssocType: pcep.AssocTypeSRPolicyAssociation,
			wantVendor:    true,
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server, client := newTCPConnPair(t)
			t.Cleanup(func() {
				assertCloseIgnoringClosed(t, server)
				assert.NoError(t, client.Close())
			})

			ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
			ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.DeterminePccType(tt.peerCaps), tt.peerCaps)

			require.NoError(t, ss.RequestSRPolicyCreated(table.SRPolicy{
				Name:          "pe01-policy1",
				Headend:       netip.MustParseAddr("10.255.0.1"),
				Endpoint:      netip.MustParseAddr("10.255.0.2"),
				Color:         new(uint32(color)),
				SegmentList:   []table.Segment{table.NewSegmentSRMPLS(16002)},
				CandidatePath: table.CandidatePath{Preference: new(uint32(200))},
			}))

			msgType, body := readRawPCEPMessage(t, client)
			require.Equal(t, pcep.MessageTypeLSPInitReq, msgType)

			objects := splitObjects(t, body)

			lsp, ok := findObject(objects, pcep.ObjectClassLSP)
			require.True(t, ok, "PCInitiate must carry an LSP object")
			assert.False(t, bytes.Contains(lsp.body, colorTLVBytes(color)),
				"COLOR TLV must not be sent for SR paths by a speaker advertising color and SR Policy Association (RFC 9863 §2)")

			assoc, hasAssoc := findObject(objects, pcep.ObjectClassAssociation)
			if tt.wantAssocType == 0 {
				assert.False(t, hasAssoc, "no ASSOCIATION object expected")
			} else {
				require.True(t, hasAssoc, "ASSOCIATION object expected")
				// Reserved(2) Flags(2) Association Type(2) (RFC 8697 §6.1).
				assert.Equal(t, uint16(tt.wantAssocType), binary.BigEndian.Uint16(assoc.body[4:6]))
				assert.True(t, bytes.Contains(assoc.body, pcep.Uint32ToByteSlice(color)),
					"the color must be carried in the association's Extended Association ID")
			}

			vendor, hasVendor := findObject(objects, pcep.ObjectClassVendorInformation)
			assert.Equal(t, tt.wantVendor, hasVendor, "Cisco VENDOR-INFORMATION presence")

			if hasVendor {
				assert.Equal(t, uint32(pcep.EnterpriseNumberCisco), binary.BigEndian.Uint32(vendor.body[0:4]))
			}
		})
	}
}

func TestSendPCInitiate_DeleteCarriesNoColorTLV(t *testing.T) {
	t.Parallel()

	server, client := newTCPConnPair(t)
	t.Cleanup(func() {
		assert.NoError(t, server.Close())
		assert.NoError(t, client.Close())
	})

	peerCaps := []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST()}
	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
	ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.RFCCompliant, peerCaps)

	require.NoError(t, ss.RequestSRPolicyDeleted(table.SRPolicy{
		Name: "pe01-policy1", PlspID: 3, Color: new(uint32(100)), SegmentList: []table.Segment{table.NewSegmentSRMPLS(16002)},
	}))

	msgType, body := readRawPCEPMessage(t, client)
	require.Equal(t, pcep.MessageTypeLSPInitReq, msgType)
	assert.False(t, bytes.Contains(body, colorTLVBytes(100)))
}

func writeStateReportWithAssociation(t *testing.T, w io.Writer, sr *pcep.StateReport) {
	t.Helper()

	sr.LSPObject.TLVs = append(sr.LSPObject.TLVs, &pcep.SymbolicPathName{Name: sr.LSPObject.Name},
		pcep.NewIPv4LSPIdentifiers(sr.LSPObject.SrcAddr, sr.LSPObject.DstAddr, sr.LSPObject.LSPID, 0, 0))

	parts := make([][]byte, 0, 3+len(sr.AssociationObjects))

	for _, serialize := range []func() ([]byte, error){sr.SrpObject.Serialize, sr.LSPObject.Serialize, sr.EroObject.Serialize} {
		b, err := serialize()
		require.NoError(t, err)

		parts = append(parts, b)
	}

	for _, assoc := range sr.AssociationObjects {
		b, err := assoc.Serialize()
		require.NoError(t, err)

		parts = append(parts, b)
	}

	writeRawPCEPMessage(t, w, pcep.MessageTypeReport, slices.Concat(parts...))
}

func srpaStateReport(t *testing.T, plspID uint32) *pcep.StateReport {
	t.Helper()

	sr := newTestStateReport(t, plspID, 0)
	sr.LSPObject.TLVs = append(sr.LSPObject.TLVs, &pcep.Color{Color: 77})

	assoc, err := pcep.NewAssociationObject(sr.LSPObject.SrcAddr, sr.LSPObject.DstAddr, 55, 33)
	require.NoError(t, err)

	sr.AssociationObjects = []*pcep.AssociationObject{assoc}

	return sr
}

// RFC 9862 §5.1 requires PCErr (10, 44) and session closure when
// SRPOLICY-CAPABILITY was not exchanged in both Opens. Sessions where both
// Opens list the SR Policy Association type are tolerated (see
// TestReceivePCEPMessage_AcceptedAssociations).
func TestReceivePCEPMessage_SRPAWithoutExchangedSRPolicyCapabilityClosesSession(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		localCaps []pcep.CapabilityInterface
		peerCaps  []pcep.CapabilityInterface
	}{
		"PeerOmittedTLVAndAssocType": {
			localCaps: pcep.DefaultCapabilities(),
			peerCaps:  []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST()},
		},
		"PeerSentNoCapabilities": {
			localCaps: pcep.DefaultCapabilities(),
			peerCaps:  nil,
		},
		// Verify that the check includes Pola's advertised capabilities.
		"LocalOmittedTLVAndAssocType": {
			localCaps: slices.DeleteFunc(pcep.DefaultCapabilities(), func(c pcep.CapabilityInterface) bool {
				switch c.(type) {
				case *pcep.SRPolicyCapability, *pcep.AssocTypeList:
					return true
				default:
					return false
				}
			}),
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList, &pcep.SRPolicyCapability{}},
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server, client := newTCPConnPair(t)
			t.Cleanup(func() {
				assertCloseIgnoringClosed(t, server)
				assert.NoError(t, client.Close())
			})

			ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
			ss.advertisedCapabilities = tt.localCaps
			ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.DeterminePccType(tt.peerCaps), tt.peerCaps)
			ss.setState(SessionStateUp)

			writeStateReportWithAssociation(t, client, srpaStateReport(t, 9))
			// Prevent the test from waiting for the DeadTimer if the check is missing.
			writeMessage(t, client, pcep.NewCloseMessage(pcep.CloseReasonNoExplanationProvided))

			err := ss.ReceivePCEPMessage()
			require.ErrorContains(t, err, "SRPOLICY-CAPABILITY", "the session must terminate")

			pcerr := readPCErrMessage(t, client)
			require.Len(t, pcerr.Errors, 1)
			assert.Equal(t, uint8(10), pcerr.Errors[0].ErrorType, "Error-Type 10: Reception of an invalid object")
			assert.Equal(t, uint8(44), pcerr.Errors[0].ErrorValue, "Error-value 44: Missing SRPOLICY-CAPABILITY TLV")

			closeMessage := readCloseMessage(t, client)
			assert.Equal(t, pcep.CloseReasonNoExplanationProvided, closeMessage.CloseObject.Reason)

			_, found := ss.SearchSRPolicy(9)
			assert.False(t, found, "the report must not be registered")
		})
	}
}

// RFC 9862 SR Policy Associations require exchanged SRPOLICY-CAPABILITY.
// Vendor-specific association types do not.
func TestReceivePCEPMessage_AcceptedAssociations(t *testing.T) {
	t.Parallel()

	juniperReport := func(t *testing.T) *pcep.StateReport {
		t.Helper()

		sr := newTestStateReport(t, 9, 0)

		assoc, err := pcep.NewAssociationObject(sr.LSPObject.SrcAddr, sr.LSPObject.DstAddr, 55, 33, pcep.VendorSpecific(pcep.JuniperLegacy))
		require.NoError(t, err)

		sr.AssociationObjects = []*pcep.AssociationObject{assoc}

		return sr
	}

	cases := map[string]struct {
		localCaps []pcep.CapabilityInterface // nil means DefaultCapabilities
		peerCaps  []pcep.CapabilityInterface
		report    func(t *testing.T) *pcep.StateReport
	}{
		// Pre-RFC 9862 PCCs echo the SR Policy Association Pola sent them
		// without having advertised SRPOLICY-CAPABILITY.
		"SRPAWithAssocTypeListOnlyFromPeer": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList},
			report:   func(t *testing.T) *pcep.StateReport { t.Helper(); return srpaStateReport(t, 9) },
		},
		"SRPAWithAssocTypeListOnlyFromPola": {
			localCaps: slices.DeleteFunc(pcep.DefaultCapabilities(), func(c pcep.CapabilityInterface) bool {
				_, ok := c.(*pcep.SRPolicyCapability)
				return ok
			}),
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList, &pcep.SRPolicyCapability{}},
			report:   func(t *testing.T) *pcep.StateReport { t.Helper(); return srpaStateReport(t, 9) },
		},
		"SRPAWithExchangedCapability": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerSRPAList, &pcep.SRPolicyCapability{}},
			report:   func(t *testing.T) *pcep.StateReport { t.Helper(); return srpaStateReport(t, 9) },
		},
		"JuniperLegacyWithoutSRPolicyCapability": {
			peerCaps: []pcep.CapabilityInterface{peerColorCap, srMPLSPeerPST(), peerJuniperList},
			report:   juniperReport,
		},
	}

	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			server, client := newTCPConnPair(t)
			t.Cleanup(func() {
				assertCloseIgnoringClosed(t, server)
				assert.NoError(t, client.Close())
			})

			ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), server, logger.NewNop(), nil, 0)
			if tt.localCaps != nil {
				ss.advertisedCapabilities = tt.localCaps
			}

			ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.DeterminePccType(tt.peerCaps), tt.peerCaps)

			writeStateReportWithAssociation(t, client, tt.report(t))
			writeMessage(t, client, pcep.NewCloseMessage(pcep.CloseReasonNoExplanationProvided))

			require.NoError(t, ss.ReceivePCEPMessage())
			assert.Equal(t, uint64(0), ss.Stats().PCErrSent)

			policy, found := ss.SearchSRPolicy(9)
			require.True(t, found, "the report must be registered")
			assert.Equal(t, new(uint32(55)), policy.Color, "the association color takes precedence")
			assert.Equal(t, new(uint32(33)), policy.CandidatePath.Preference)
		})
	}
}

// A failed PCErr/Close write must not mask the rejection error.
func TestRejectSRPolicyAssociationWithoutCapability_SendFailuresStillReject(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		conn          *fakeConn
		wantPCErrLogs int
		wantCloseLogs int
	}{
		{
			name:          "PCErrWriteFails",
			conn:          &fakeConn{r: bytes.NewReader(nil), writeErr: errors.New("write: broken pipe")},
			wantPCErrLogs: 1,
			wantCloseLogs: 0,
		},
		{
			name:          "CloseWriteFails",
			conn:          &fakeConn{r: bytes.NewReader(nil), writeErr: errors.New("write: broken pipe"), failAfter: 1},
			wantPCErrLogs: 0,
			wantCloseLogs: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			lg, logs := logger.NewRecorder(logger.LevelDebug)
			ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), tt.conn, lg, nil, 0)
			ss.commitPeerOpen(OpenParams{SessionID: 1, Keepalive: 30, DeadTimer: 120}, pcep.RFCCompliant, nil)
			ss.setState(SessionStateUp)

			err := ss.rejectSRPolicyAssociationWithoutCapability(srpaStateReport(t, 7))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "SRPOLICY-CAPABILITY")
			assert.Len(t, logs.FilterByMessage("ERROR! Send PCErr Message"), tt.wantPCErrLogs)
			assert.Len(t, logs.FilterByMessage("ERROR! Send Close Message"), tt.wantCloseLogs)
		})
	}
}
