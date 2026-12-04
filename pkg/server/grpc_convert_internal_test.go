// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	pb "github.com/nttcom/pola/api/pola/v1"
	cligrpc "github.com/nttcom/pola/cmd/pola/grpc"
	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestToPBSessionState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   SessionState
		want pb.SessionState
	}{
		{"TCPPending", SessionStateTCPPending, pb.SessionState_SESSION_STATE_TCP_PENDING},
		{"OpenWait", SessionStateOpenWait, pb.SessionState_SESSION_STATE_OPEN_WAIT},
		{"KeepWait", SessionStateKeepWait, pb.SessionState_SESSION_STATE_KEEP_WAIT},
		{"Up", SessionStateUp, pb.SessionState_SESSION_STATE_UP},
		{"unrecognized value maps to unspecified", SessionState(99), pb.SessionState_SESSION_STATE_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, toPBSessionState(tt.in))
		})
	}
}

func TestToPBPccType(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   pcep.PccType
		want pb.PccType
	}{
		{"CiscoLegacy", pcep.CiscoLegacy, pb.PccType_PCC_TYPE_CISCO_LEGACY},
		{"JuniperLegacy", pcep.JuniperLegacy, pb.PccType_PCC_TYPE_JUNIPER_LEGACY},
		{"RFCCompliant", pcep.RFCCompliant, pb.PccType_PCC_TYPE_RFC_COMPLIANT},
		{"unrecognized value maps to unspecified", pcep.PccType(99), pb.PccType_PCC_TYPE_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, toPBPccType(tt.in))
		})
	}
}

func TestToPBInitiator(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   SessionInitiator
		want pb.SessionInitiator
	}{
		{"Remote", SessionInitiatorRemote, pb.SessionInitiator_SESSION_INITIATOR_REMOTE},
		{"Local", SessionInitiatorLocal, pb.SessionInitiator_SESSION_INITIATOR_LOCAL},
		{"unrecognized value maps to unspecified", SessionInitiator(99), pb.SessionInitiator_SESSION_INITIATOR_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, toPBInitiator(tt.in))
		})
	}
}

func TestToPBSyncState(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   SyncState
		want pb.LspDbSyncState
	}{
		{"Pending", SyncStatePending, pb.LspDbSyncState_LSP_DB_SYNC_STATE_PENDING},
		{"Ongoing", SyncStateOngoing, pb.LspDbSyncState_LSP_DB_SYNC_STATE_ONGOING},
		{"Finished", SyncStateFinished, pb.LspDbSyncState_LSP_DB_SYNC_STATE_FINISHED},
		{"unrecognized value maps to unspecified", SyncState(99), pb.LspDbSyncState_LSP_DB_SYNC_STATE_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, toPBSyncState(tt.in))
		})
	}
}

func TestToPBSessionStats_AlwaysZeroCountersForRolesPolaNeverPlays(t *testing.T) {
	t.Parallel()

	stats := SessionStats{
		OpenSent: 20, OpenRcvd: 21,
		KeepaliveSent: 1, KeepaliveRcvd: 2,
		CloseSent: 22, CloseRcvd: 23,
		PCErrSent: 3, PCErrRcvd: 4,
		PCNtfRcvd: 5,
		PCReqRcvd: 24, PCRepRcvd: 25,
		RptRcvd: 6, UpdSent: 7, PCInitiateSent: 8,
		UnknownRcvd: 9, CorruptRcvd: 10,
	}

	got := toPBSessionStats(stats, 11, 12)

	assert.Equal(t, uint64(20), got.GetOpen().GetSent())
	assert.Equal(t, uint64(21), got.GetOpen().GetRcvd())
	assert.Equal(t, uint64(1), got.GetKeepalive().GetSent())
	assert.Equal(t, uint64(2), got.GetKeepalive().GetRcvd())
	assert.Equal(t, uint64(22), got.GetClose().GetSent())
	assert.Equal(t, uint64(23), got.GetClose().GetRcvd())
	assert.Equal(t, uint64(3), got.GetPcerr().GetSent())
	assert.Equal(t, uint64(4), got.GetPcerr().GetRcvd())
	assert.Equal(t, uint64(0), got.GetPcntf().GetSent(), "Pola never sends PCNtf")
	assert.Equal(t, uint64(5), got.GetPcntf().GetRcvd())
	assert.Equal(t, uint64(0), got.GetPcreq().GetSent(), "Pola never sends PCReq")
	assert.Equal(t, uint64(24), got.GetPcreq().GetRcvd())
	assert.Equal(t, uint64(0), got.GetPcrep().GetSent(), "Pola never sends PCRep")
	assert.Equal(t, uint64(25), got.GetPcrep().GetRcvd())
	assert.Equal(t, uint64(0), got.GetReport().GetSent(), "Pola never sends PCRpt")
	assert.Equal(t, uint64(6), got.GetReport().GetRcvd())
	assert.Equal(t, uint64(7), got.GetUpdate().GetSent())
	assert.Equal(t, uint64(0), got.GetUpdate().GetRcvd(), "Pola never receives PCUpd")
	assert.Equal(t, uint64(8), got.GetInitiate().GetSent())
	assert.Equal(t, uint64(0), got.GetInitiate().GetRcvd(), "Pola never receives PCInitiate")
	assert.Equal(t, uint64(9), got.GetUnrecognizedRcvd())
	assert.Equal(t, uint64(10), got.GetCorruptRcvd())
	assert.Equal(t, uint64(11), got.GetSessSetupOk())
	assert.Equal(t, uint64(12), got.GetSessSetupFail())
}

func TestBuildPBSession_StatsOmittedUnlessRequested(t *testing.T) {
	t.Parallel()

	server := &Server{logger: logger.NewNop()}
	apiServer := &APIServer{pce: server, logger: logger.NewNop()}
	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), nil, logger.NewNop(), nil, 0)

	without := apiServer.buildPBSession(ss, false)
	assert.Nil(t, without.GetStats(), "Stats must be nil unless includeStats is set")

	with := apiServer.buildPBSession(ss, true)
	require.NotNil(t, with.GetStats(), "Stats must be populated when includeStats is set")
}

func TestBuildPBSession_TimestampsAndInitiatorAndSyncState(t *testing.T) {
	t.Parallel()

	apiServer := &APIServer{pce: &Server{logger: logger.NewNop()}, logger: logger.NewNop()}
	ss := NewSession(testLocalOpen(1), netip.MustParseAddr("10.0.255.1"), nil, logger.NewNop(), nil, 0)

	pbSession := apiServer.buildPBSession(ss, false)
	assert.NotZero(t, pbSession.GetCreatedAtUnixNano())
	assert.Zero(t, pbSession.GetEstablishedAtUnixNano(), "session has not reached Up yet")
	assert.Equal(t, pb.SessionInitiator_SESSION_INITIATOR_REMOTE, pbSession.GetInitiator())
	assert.Equal(t, pb.LspDbSyncState_LSP_DB_SYNC_STATE_PENDING, pbSession.GetSyncState())

	ss.setState(SessionStateUp)
	pbSession = apiServer.buildPBSession(ss, false)
	assert.NotZero(t, pbSession.GetEstablishedAtUnixNano())
}

func TestSessionListFilter(t *testing.T) {
	t.Parallel()

	addr := netip.MustParseAddr("10.0.255.1")

	got, err := sessionListFilter(&pb.GetSessionListRequest{})
	require.NoError(t, err)
	assert.False(t, got.IsValid(), "no filter address means no filter")

	got, err = sessionListFilter(&pb.GetSessionListRequest{PeerAddr: addr.AsSlice()})
	require.NoError(t, err)
	assert.Equal(t, addr, got)

	_, err = sessionListFilter(&pb.GetSessionListRequest{PeerAddr: []byte{0x01, 0x02, 0x03}})
	assert.Error(t, err, "an address that is neither 4 nor 16 bytes must be rejected")
}

func TestBuildLsLink_LinkIPs(t *testing.T) {
	t.Parallel()

	localNode := table.NewLsNode(65000, testRouterID1)
	remoteNode := table.NewLsNode(65000, testRouterID2)

	tests := []struct {
		name         string
		localIPv4    netip.Addr
		localIPv6    netip.Addr
		remoteIPv4   netip.Addr
		wantLocalV4  string
		wantLocalV6  string
		wantRemoteV4 string
	}{
		{
			name:         "valid IPs are stringified",
			localIPv4:    netip.MustParseAddr("192.0.2.1"),
			remoteIPv4:   netip.MustParseAddr("192.0.2.2"),
			wantLocalV4:  "192.0.2.1",
			wantRemoteV4: "192.0.2.2",
		},
		{
			name: "absent IPs stay empty",
		},
		{
			name:        "each family round-trips independently",
			localIPv4:   netip.MustParseAddr("192.0.2.1"),
			localIPv6:   netip.MustParseAddr("2001:db8::1"),
			wantLocalV4: "192.0.2.1",
			wantLocalV6: "2001:db8::1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			link := table.NewLsLink(localNode, remoteNode)
			link.Local.IPv4 = tt.localIPv4
			link.Local.IPv6 = tt.localIPv6
			link.Remote.IPv4 = tt.remoteIPv4

			got := buildLsLink(link)

			assert.Equal(t, tt.wantLocalV4, got.GetLocal().GetIpv4())
			assert.Equal(t, tt.wantLocalV6, got.GetLocal().GetIpv6())
			assert.Equal(t, tt.wantRemoteV4, got.GetRemote().GetIpv4())
			assert.Empty(t, got.GetRemote().GetIpv6())
		})
	}
}

func TestBuildLsLink_FlexAlgoAttributes(t *testing.T) {
	t.Parallel()

	localNode := table.NewLsNode(65000, testRouterID1)
	remoteNode := table.NewLsNode(65000, testRouterID2)

	link := table.NewLsLink(localNode, remoteNode)
	link.AdminGroup = 0b0101
	link.ExtendedAdminGroup = []uint32{0b1010, 0b0001}
	link.SRLGs = []uint32{100, 200}

	got := buildLsLink(link)
	assert.Equal(t, uint32(0b0101), got.GetAdminGroup())
	assert.Equal(t, []uint32{0b1010, 0b0001}, got.GetExtendedAdminGroup())
	assert.Equal(t, []uint32{100, 200}, got.GetSrlgs())
}

func TestConvertLsNode_FlexAlgoAttributes(t *testing.T) {
	t.Parallel()

	node := table.NewLsNode(65000, testRouterID1)
	node.SRAlgorithms = []table.Algorithm{0, 128}
	node.FlexAlgoDefs = map[table.Algorithm]*table.FlexAlgoDefinition{
		128: {
			Algorithm:       128,
			MetricType:      1,
			MetricTypeKnown: true,
			Priority:        100,
			ExcludeAny:      table.Affinity{1},
			IncludeAny:      table.Affinity{2},
			IncludeAll:      table.Affinity{3},
			Flags:           []byte{0x80},
			ExcludeSRLG:     []uint32{5},
		},
	}

	got := convertLsNode(node, logger.NewNop())
	require.NotNil(t, got)
	assert.Equal(t, []uint32{0, 128}, got.GetSrAlgorithms())
	require.Len(t, got.GetFlexAlgoDefs(), 1)

	fad := got.GetFlexAlgoDefs()[0]
	assert.Equal(t, uint32(128), fad.GetAlgorithm())
	assert.Equal(t, uint32(1), fad.GetMetricType())
	assert.True(t, fad.GetMetricTypeKnown())
	assert.Equal(t, uint32(100), fad.GetPriority())
	assert.Equal(t, []uint32{1}, fad.GetExcludeAnyAffinity())
	assert.Equal(t, []uint32{2}, fad.GetIncludeAnyAffinity())
	assert.Equal(t, []uint32{3}, fad.GetIncludeAllAffinity())
	assert.Equal(t, []byte{0x80}, fad.GetDefinitionFlags())
	assert.Equal(t, []uint32{5}, fad.GetExcludeSrlg())
}

func TestToPBMetricType_MinDelay(t *testing.T) {
	t.Parallel()

	assert.Equal(t, pb.MetricType_METRIC_TYPE_MIN_DELAY, toPBMetricType(table.MinDelayMetric))
}

func TestToPBCandidatePath_Algorithm(t *testing.T) {
	t.Parallel()

	cp := table.CandidatePath{Dynamic: &table.DynamicPath{
		Plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128},
	}}

	got := toPBCandidatePath(cp)
	require.NotNil(t, got.GetDynamic())
	assert.Equal(t, uint32(128), got.GetDynamic().GetAlgorithm())
}

func TestToPBAddressFamily(t *testing.T) {
	t.Parallel()

	assert.Equal(t, pb.AddressFamily_ADDRESS_FAMILY_IPV4, toPBAddressFamily(table.AFIPv4))
	assert.Equal(t, pb.AddressFamily_ADDRESS_FAMILY_IPV6, toPBAddressFamily(table.AFIPv6))
	assert.Equal(t, pb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED, toPBAddressFamily(table.AFUnspecified))
}

func TestToPBDataPlane(t *testing.T) {
	t.Parallel()

	assert.Equal(t, pb.DataPlane_DATA_PLANE_SR_MPLS, toPBDataPlane(table.DPSRMPLS))
	assert.Equal(t, pb.DataPlane_DATA_PLANE_SRV6, toPBDataPlane(table.DPSRv6))
	assert.Equal(t, pb.DataPlane_DATA_PLANE_UNSPECIFIED, toPBDataPlane(table.DPUnspecified))
}

func TestSetPBIfaceIDs(t *testing.T) {
	t.Parallel()

	local := uint32(1)
	remote := uint32(2)
	pbSeg := &pb.Segment{}

	setPBIfaceIDs(pbSeg, &local, &remote)

	require.NotNil(t, pbSeg.LocalIfaceId)
	require.NotNil(t, pbSeg.RemoteIfaceId)
	assert.Equal(t, local, pbSeg.GetLocalIfaceId())
	assert.Equal(t, remote, pbSeg.GetRemoteIfaceId())
}

func TestBuildLsLinkEndpoint_InterfaceID(t *testing.T) {
	t.Parallel()

	node := table.NewLsNode(65000, testRouterID1)
	ifaceID := uint32(42)
	endpoint := table.LinkEndpoint{Node: node, InterfaceID: &ifaceID}

	pbEndpoint := buildLsLinkEndpoint(endpoint)

	require.NotNil(t, pbEndpoint.InterfaceId)
	assert.Equal(t, ifaceID, pbEndpoint.GetInterfaceId())
}

type tedOnlyClient struct {
	resp *pb.GetTEDResponse
}

func (c *tedOnlyClient) GetTED(_ context.Context, _ *pb.GetTEDRequest, _ ...grpc.CallOption) (*pb.GetTEDResponse, error) {
	return c.resp, nil
}

func (c *tedOnlyClient) CreateSRPolicy(_ context.Context, _ *pb.CreateSRPolicyRequest, _ ...grpc.CallOption) (*pb.CreateSRPolicyResponse, error) {
	return nil, errors.New("unexpected call")
}

func (c *tedOnlyClient) DeleteSRPolicy(_ context.Context, _ *pb.DeleteSRPolicyRequest, _ ...grpc.CallOption) (*pb.DeleteSRPolicyResponse, error) {
	return nil, errors.New("unexpected call")
}

func (c *tedOnlyClient) GetSessionList(_ context.Context, _ *pb.GetSessionListRequest, _ ...grpc.CallOption) (*pb.GetSessionListResponse, error) {
	return nil, errors.New("unexpected call")
}

func (c *tedOnlyClient) GetSRPolicyList(_ context.Context, _ *pb.GetSRPolicyListRequest, _ ...grpc.CallOption) (*pb.GetSRPolicyListResponse, error) {
	return nil, errors.New("unexpected call")
}

func (c *tedOnlyClient) DeleteSession(_ context.Context, _ *pb.DeleteSessionRequest, _ ...grpc.CallOption) (*pb.DeleteSessionResponse, error) {
	return nil, errors.New("unexpected call")
}

func TestGetTED_LinksWithoutIPsRoundTripToCLI(t *testing.T) {
	t.Parallel()

	node := table.NewLsNode(65000, testRouterID1)
	remote := table.NewLsNode(65000, testRouterID2)
	node.Links = []*table.LsLink{table.NewLsLink(node, remote)}
	remote.Links = []*table.LsLink{table.NewLsLink(remote, node)}

	ted := &table.LsTED{Nodes: map[string]*table.LsNode{
		node.RouterID:   node,
		remote.RouterID: remote,
	}}

	resp, err := newTestAPIServer(ted).GetTED(context.Background(), &pb.GetTEDRequest{})
	require.NoError(t, err)

	for _, pbNode := range resp.GetNodes() {
		for _, pbLink := range pbNode.GetLinks() {
			assert.Empty(t, pbLink.GetLocal().GetIpv4())
			assert.Empty(t, pbLink.GetLocal().GetIpv6())
			assert.Empty(t, pbLink.GetRemote().GetIpv4())
			assert.Empty(t, pbLink.GetRemote().GetIpv6())
		}
	}

	got, err := cligrpc.GetTED(&tedOnlyClient{resp: resp})
	require.NoError(t, err)
	require.Len(t, got.Nodes, 2)

	for _, gotNode := range got.Nodes {
		require.Len(t, gotNode.Links, 1)
		assert.False(t, gotNode.Links[0].Local.IPv4.IsValid())
		assert.False(t, gotNode.Links[0].Local.IPv6.IsValid())
		assert.False(t, gotNode.Links[0].Remote.IPv4.IsValid())
		assert.False(t, gotNode.Links[0].Remote.IPv6.IsValid())
	}
}

func TestFromPBAddressFamily(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      pb.AddressFamily
		want    table.AddressFamily
		wantErr bool
	}{
		{name: "unspecified", in: pb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED, want: table.AFUnspecified},
		{name: "ipv4", in: pb.AddressFamily_ADDRESS_FAMILY_IPV4, want: table.AFIPv4},
		{name: "ipv6", in: pb.AddressFamily_ADDRESS_FAMILY_IPV6, want: table.AFIPv6},
		{name: "undeclared value", in: pb.AddressFamily(99), want: table.AFUnspecified, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := fromPBAddressFamily(tt.in)
			if tt.wantErr {
				require.ErrorContains(t, err, "unknown address family: 99")
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestFromPBDataPlane(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      pb.DataPlane
		want    table.DataPlane
		wantErr bool
	}{
		{name: "unspecified", in: pb.DataPlane_DATA_PLANE_UNSPECIFIED, want: table.DPUnspecified},
		{name: "sr-mpls", in: pb.DataPlane_DATA_PLANE_SR_MPLS, want: table.DPSRMPLS},
		{name: "srv6", in: pb.DataPlane_DATA_PLANE_SRV6, want: table.DPSRv6},
		{name: "undeclared value", in: pb.DataPlane(99), want: table.DPUnspecified, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := fromPBDataPlane(tt.in)
			if tt.wantErr {
				require.ErrorContains(t, err, "unknown data plane: 99")
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEndpointSpecFromPB_UnknownEndpointFamily(t *testing.T) {
	t.Parallel()

	_, err := endpointSpecFromPB(&pb.SRPolicy{EndpointFamily: pb.AddressFamily(99)})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.ErrorContains(t, err, "unknown address family: 99")
}

func TestWaypointsToPB(t *testing.T) {
	t.Parallel()

	assert.Nil(t, waypointsToPB(nil))

	got := waypointsToPB([]table.Waypoint{{RouterID: "r1", SID: "16001"}, {RouterID: "r2"}})
	require.Len(t, got, 2)
	assert.Equal(t, "r1", got[0].GetRouterId())
	assert.Equal(t, "16001", got[0].GetSid())
	assert.Equal(t, "r2", got[1].GetRouterId())
	assert.Empty(t, got[1].GetSid())
}

func TestBuildCapability_SRPolicyCapabilityReportedByTLVType(t *testing.T) {
	t.Parallel()

	c := buildCapability(&pcep.SRPolicyCapability{})
	assert.Equal(t, pb.CapabilityType_CAPABILITY_TYPE_UNKNOWN, c.GetType())
	require.NotNil(t, c.GetUnknown())
	assert.Equal(t, uint32(pcep.TLVSRPolicyCapability), c.GetUnknown().GetTlvType())
}

func TestBuildLsLink_ASLA(t *testing.T) {
	t.Parallel()

	te := uint32(0)
	link := table.NewLsLink(table.NewLsNode(65000, testRouterID1), table.NewLsNode(65000, testRouterID2))
	link.ASLAMalformed = true
	link.ASLA = []*table.ASLA{nil, {
		Applications: table.ApplicationMask{Standard: []byte{0x10, 0, 0, 0}, UserDefined: []byte{0x80, 0, 0, 0}},
		Attributes:   table.LinkAttributes{Affinity: table.Affinity{3}, SRLGs: []uint32{7}, TEMetric: &te},
	}}

	got := buildLsLink(link)
	assert.True(t, got.GetAslaMalformed())
	require.Len(t, got.GetAsla(), 1, "nil entries are skipped")

	a := got.GetAsla()[0]
	assert.Equal(t, []byte{0x10, 0, 0, 0}, a.GetStandardApplications())
	assert.Equal(t, []byte{0x80, 0, 0, 0}, a.GetUserDefinedApplications())
	assert.Equal(t, []uint32{3}, a.GetAffinity())
	assert.Equal(t, []uint32{7}, a.GetSrlgs())
	require.NotNil(t, a.TeMetric)
	assert.Equal(t, uint32(0), a.GetTeMetric())
	assert.Nil(t, a.Delay)
}
