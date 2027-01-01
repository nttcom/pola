// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

var (
	planeIPv4SRMPLS = table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS}
	planeIPv6SRMPLS = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRMPLS}
	planeIPv6SRv6   = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}
)

func TestLsNodeNodeSegment(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		node  *table.LsNode
		plane table.Plane
		want  string
	}{
		{
			name: "PrefixSIDIndexZero",
			node: &table.LsNode{
				RouterID:  testRouterID1,
				SrgbBegin: 16000,
				Prefixes: []*table.LsPrefix{
					{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 0}}},
				},
			},
			plane: planeIPv4SRMPLS,
			want:  "16000",
		},
		{
			name: "SRv6 Node SID is used for the SRv6 plane even when a Prefix-SID is present",
			node: &table.LsNode{
				RouterID:  testRouterID1,
				SrgbBegin: 16000,
				Prefixes: []*table.LsPrefix{
					{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 0}}},
				},
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{testSRv6SID1}},
				},
			},
			plane: planeIPv6SRv6,
			want:  testSRv6SID1,
		},
		{
			name: "SRv6 SID entries with no Sids are skipped",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{}},
					{Sids: []string{testSRv6SID2}},
				},
			},
			plane: planeIPv6SRv6,
			want:  testSRv6SID2,
		},
		{
			name: "SRv6 node segment is the End SID even when other SIDs come first",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					nil,
					{Sids: []string{"2001:db8:0:d::"}, EndpointBehavior: table.EndpointBehavior{Behavior: 0x0012}},
					{Sids: []string{"2001:db8:0:a::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorOpaque}},
					{Sids: []string{testSRv6SID1}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND}},
				},
			},
			plane: planeIPv6SRv6,
			want:  testSRv6SID1,
		},
		{
			name: "SRv6 node segment is the uN SID",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{"2001:db8:0:a::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorOpaque}},
					{Sids: []string{"fcbb:bb00:100::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorUN}},
				},
			},
			plane: planeIPv6SRv6,
			want:  "fcbb:bb00:100::",
		},
		{
			name: "SRv6 node segment is the End SID of the plane's algorithm",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{"2001:db8:0:80::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}},
					{Sids: []string{"2001:db8:0:a::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorOpaque}},
					{Sids: []string{testSRv6SID1}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND}},
				},
			},
			plane: planeIPv6SRv6,
			want:  testSRv6SID1,
		},
		{
			name: "SRv6 node without an End SID falls back to its first SID",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{"2001:db8:0:ff::3"}, EndpointBehavior: table.EndpointBehavior{Behavior: 0x0012}},
					{Sids: []string{"2001:db8:0:ff::1"}, EndpointBehavior: table.EndpointBehavior{Behavior: 0x0012}},
				},
			},
			plane: planeIPv6SRv6,
			want:  "2001:db8:0:ff::3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			seg, err := tt.node.NodeSegment(tt.plane)
			require.NoError(t, err)
			assert.Equal(t, tt.want, seg.SidString())
		})
	}
}

func TestLsNodeLookupSRv6SID(t *testing.T) {
	t.Parallel()

	const (
		explicitSID = "fc00:0:1:b::"
		loopback    = "2001:db8::1"
	)

	sid := table.SRv6SID(netip.MustParseAddr(explicitSID))
	structure := &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16}
	ifaceID := func(v uint32) *uint32 { return &v }
	nodeWith := func(sids []*table.LsSrv6SID, links ...*table.LsLink) *table.LsNode {
		return &table.LsNode{
			Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix(loopback + "/128")}},
			SRv6SIDs: sids,
			Links:    links,
		}
	}
	endX := func(behavior uint16, local, remote string, localID, remoteID *uint32) *table.LsLink {
		return &table.LsLink{
			Local:  table.LinkEndpoint{IPv6: netip.MustParseAddr(local), InterfaceID: localID},
			Remote: table.LinkEndpoint{IPv6: netip.MustParseAddr(remote), InterfaceID: remoteID},
			Srv6EndXSIDs: []*table.Srv6EndXSID{
				nil,
				{Sids: []string{explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: behavior}, Srv6SIDStructure: structure},
			},
		}
	}

	tests := []struct {
		name string
		node *table.LsNode
		want table.SegmentSRv6
		// wantAdvertised and wantAdjacency default to an unadvertised SID.
		wantAdvertised bool
		wantAlgorithm  table.Algorithm
		wantAdjacency  bool
	}{
		{
			name: "an advertised SID keeps its own attributes with the node NAI",
			node: nodeWith([]*table.LsSrv6SID{
				nil,
				{Sids: []string{}},
				{Sids: []string{testInvalidAddr}},
				{Sids: []string{testSRv6Addr}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND}},
				{Sids: []string{explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: 0x0012, Algorithm: 128}, SIDStructure: structure},
			}),
			want:           table.SegmentSRv6{Sid: sid, LocalAddr: netip.MustParseAddr(loopback), Behavior: 0x0012, Structure: structure},
			wantAdvertised: true,
			wantAlgorithm:  128,
		},
		{
			name: "a non-first SID uses its entry's attributes",
			node: nodeWith([]*table.LsSrv6SID{
				{Sids: []string{testSRv6Addr, explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorOpaque}, SIDStructure: structure},
			}),
			want:           table.SegmentSRv6{Sid: sid, LocalAddr: netip.MustParseAddr(loopback), Behavior: table.BehaviorOpaque, Structure: structure},
			wantAdvertised: true,
		},
		{
			name: "an advertised uN SID is a uSID",
			node: nodeWith([]*table.LsSrv6SID{
				{Sids: []string{explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorUN}},
			}),
			want:           table.SegmentSRv6{Sid: sid, LocalAddr: netip.MustParseAddr(loopback), Behavior: table.BehaviorUN, USid: true},
			wantAdvertised: true,
		},
		{
			name: "an End.X SID has the adjacency NAI",
			node: nodeWith(nil, nil, endX(table.BehaviorENDX, "2001:db8:12::1", "2001:db8:12::2", nil, nil)),
			want: table.SegmentSRv6{
				Sid:        sid,
				LocalAddr:  netip.MustParseAddr("2001:db8:12::1"),
				RemoteAddr: netip.MustParseAddr("2001:db8:12::2"),
				Behavior:   table.BehaviorENDX,
				Structure:  structure,
			},
			wantAdvertised: true,
			wantAdjacency:  true,
		},
		{
			name: "a link-local uA SID has the adjacency NAI scoped by interface IDs",
			node: nodeWith(nil, endX(table.BehaviorUA, "fe80::1", "fe80::2", ifaceID(1), ifaceID(2))),
			want: table.SegmentSRv6{
				Sid:           sid,
				LocalAddr:     netip.MustParseAddr("fe80::1"),
				RemoteAddr:    netip.MustParseAddr("fe80::2"),
				LocalIfaceID:  ifaceID(1),
				RemoteIfaceID: ifaceID(2),
				Behavior:      table.BehaviorUA,
				Structure:     structure,
				USid:          true,
			},
			wantAdvertised: true,
			wantAdjacency:  true,
		},
		{
			name:           "a link-local End.X SID without interface IDs has no NAI",
			node:           nodeWith(nil, endX(table.BehaviorENDX, "fe80::1", "fe80::2", nil, nil)),
			want:           table.SegmentSRv6{Sid: sid, Behavior: table.BehaviorENDX, Structure: structure},
			wantAdvertised: true,
			wantAdjacency:  true,
		},
		{
			name: "an unadvertised SID is opaque with the node NAI",
			node: nodeWith([]*table.LsSrv6SID{
				{Sids: []string{testSRv6Addr}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND}, SIDStructure: structure},
			}),
			want: table.SegmentSRv6{Sid: sid, LocalAddr: netip.MustParseAddr(loopback), Behavior: table.BehaviorOpaque},
		},
		{
			name: "a node without an IPv6 loopback has no NAI",
			node: &table.LsNode{},
			want: table.SegmentSRv6{Sid: sid, Behavior: table.BehaviorOpaque},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.node.LookupSRv6SID(sid)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.Segment)
			assert.Equal(t, tt.wantAdvertised, got.Advertised)
			assert.Equal(t, tt.wantAlgorithm, got.Algorithm)

			if tt.wantAdjacency {
				assert.Equal(t, []*table.LsLink{tt.node.Links[len(tt.node.Links)-1]}, got.Adjacencies)
			} else {
				assert.Empty(t, got.Adjacencies)
			}
		})
	}
}

func TestLsNodeLookupSRv6SID_AdjacencySets(t *testing.T) {
	t.Parallel()

	const explicitSID = "fc00:0:1:e::"

	sid := table.SRv6SID(netip.MustParseAddr(explicitSID))
	endX := func(local string, algo uint8) *table.LsLink {
		return &table.LsLink{
			Local:  table.LinkEndpoint{IPv6: netip.MustParseAddr(local)},
			Remote: table.LinkEndpoint{IPv6: netip.MustParseAddr("2001:db8::2")},
			Srv6EndXSIDs: []*table.Srv6EndXSID{
				{Sids: []string{explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorENDX, Algorithm: algo}},
			},
		}
	}

	t.Run("End.X advertisements take precedence over node-level advertisements", func(t *testing.T) {
		t.Parallel()

		first, second := endX("2001:db8:12::1", 128), endX("2001:db8:13::1", 128)
		node := &table.LsNode{
			SRv6SIDs: []*table.LsSrv6SID{
				{Sids: []string{explicitSID}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}},
			},
			Links: []*table.LsLink{first, second},
		}

		got, err := node.LookupSRv6SID(sid)
		require.NoError(t, err)
		assert.Equal(t, []*table.LsLink{first, second}, got.Adjacencies)
		assert.Equal(t, table.BehaviorENDX, got.Segment.Behavior)
		assert.Equal(t, netip.MustParseAddr("2001:db8:12::1"), got.Segment.LocalAddr)
		assert.Equal(t, table.Algorithm(128), got.Algorithm)
	})

	t.Run("advertisements for different algorithms are rejected", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{Links: []*table.LsLink{endX("2001:db8:12::1", 128), endX("2001:db8:13::1", 0)}}

		_, err := node.LookupSRv6SID(sid)
		require.EqualError(t, err, "SRv6 SID fc00:0:1:e:: is advertised for both algorithm 128 and 0")
	})
}

func TestLsNodeAdjSIDMembers(t *testing.T) {
	t.Parallel()

	link := &table.LsLink{AdjSids: []table.AdjSID{{Family: table.AFIPv4, Sid: 24001}, {Family: table.AFIPv6, Sid: 24002}}}
	parallel := &table.LsLink{AdjSids: []table.AdjSID{{Family: table.AFIPv6, Sid: 24002}}}
	node := &table.LsNode{Links: []*table.LsLink{nil, {}, link, parallel}}

	assert.Equal(t, []table.AdjSIDMember{
		{Link: link, AdjSID: table.AdjSID{Family: table.AFIPv6, Sid: 24002}},
		{Link: parallel, AdjSID: table.AdjSID{Family: table.AFIPv6, Sid: 24002}},
	}, node.AdjSIDMembers(24002))
	assert.Empty(t, node.AdjSIDMembers(24003))
}

func TestLsNodeSRGBIndex(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		node      *table.LsNode
		label     uint32
		wantIndex uint32
		wantOK    bool
	}{
		{"first label", &table.LsNode{SrgbBegin: 16000, SrgbEnd: 24000}, 16000, 0, true},
		{"last label", &table.LsNode{SrgbBegin: 16000, SrgbEnd: 24000}, 23999, 7999, true},
		{"below the SRGB", &table.LsNode{SrgbBegin: 16000, SrgbEnd: 24000}, 15999, 0, false},
		{"at the SRGB end", &table.LsNode{SrgbBegin: 16000, SrgbEnd: 24000}, 24000, 0, false},
		{"without an SRGB end", &table.LsNode{SrgbBegin: 16000}, 30000, 14000, true},
		{"without an SRGB", &table.LsNode{}, 16000, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			index, ok := tt.node.SRGBIndex(tt.label)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantIndex, index)
		})
	}
}

func TestLsNodePrefixSIDIndex(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{Prefixes: []*table.LsPrefix{
		nil,
		{Prefix: netip.MustParsePrefix("2001:db8::1/128"), SIDs: []table.PrefixSID{{Index: 1}}},
		{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{{Index: 1, Algorithm: 128}, {Index: 2}}},
	}}

	tests := []struct {
		name           string
		index          uint32
		plane          table.Plane
		wantAdvertised bool
		wantInPlane    bool
	}{
		{"matching family and algorithm", 2, planeIPv4SRMPLS, true, true},
		{"one of several advertisements matches", 1, planeIPv6SRMPLS, true, true},
		{"no advertisement matches the plane", 1, planeIPv4SRMPLS, true, false},
		{"unadvertised index", 3, planeIPv4SRMPLS, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			advertised, inPlane := node.PrefixSIDIndex(tt.index, tt.plane)
			assert.Equal(t, tt.wantAdvertised, advertised)
			assert.Equal(t, tt.wantInPlane, inPlane)
		})
	}
}

func TestLsNodeNodeSegment_DualStackIsPlaneDeterministic(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{
		RouterID:  testRouterID1,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 10}}},
			{Prefix: netip.MustParsePrefix("2001:db8::1/128"), SIDs: []table.PrefixSID{{Index: 20}}},
		},
		SRv6SIDs: []*table.LsSrv6SID{
			{Sids: []string{testSRv6SID1}},
		},
	}

	tests := []struct {
		name  string
		plane table.Plane
		want  string
	}{
		{"IPv4 SR-MPLS uses the IPv4 Prefix-SID", planeIPv4SRMPLS, "16010"},
		{"IPv6 SR-MPLS uses the IPv6 Prefix-SID", planeIPv6SRMPLS, "16020"},
		{"IPv6 SRv6 uses the SRv6 SID", planeIPv6SRv6, testSRv6SID1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			seg, err := node.NodeSegment(tt.plane)
			require.NoError(t, err)
			assert.Equal(t, tt.want, seg.SidString())
		})
	}

	t.Run("an unspecified plane is rejected", func(t *testing.T) {
		t.Parallel()

		_, err := node.NodeSegment(table.Plane{})
		assert.Error(t, err)
	})
}

func TestLsNodeNodeSegment_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		node  *table.LsNode
		plane table.Plane
	}{
		{
			name: "NoPrefixSID",
			node: &table.LsNode{
				RouterID:  testRouterID1,
				SrgbBegin: 16000,
				Prefixes: []*table.LsPrefix{
					{Prefix: netip.MustParsePrefix("10.0.0.1/32")},
				},
			},
			plane: planeIPv4SRMPLS,
		},
		{
			name: "SRv6 SID cannot be parsed as an address",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{testInvalidAddr}},
				},
			},
			plane: planeIPv6SRv6,
		},
		{
			name: "SRv6 SID is an IPv4 address",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{"192.0.2.1"}},
				},
			},
			plane: planeIPv6SRv6,
		},
		{
			name: "SRv6 SID is an IPv4-mapped IPv6 address",
			node: &table.LsNode{
				RouterID: testRouterID1,
				SRv6SIDs: []*table.LsSrv6SID{
					{Sids: []string{"::ffff:192.0.2.1"}},
				},
			},
			plane: planeIPv6SRv6,
		},
		{
			name: "Prefix-SID index without an SRGB",
			node: &table.LsNode{
				RouterID: testRouterID1,
				Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 10}}}},
			},
			plane: planeIPv4SRMPLS,
		},
		{
			name:  "no Prefix-SID and no SRv6 SIDs",
			node:  &table.LsNode{RouterID: testRouterID1},
			plane: planeIPv4SRMPLS,
		},
		{
			name:  "unspecified plane",
			node:  &table.LsNode{RouterID: testRouterID1},
			plane: table.Plane{},
		},
		{
			name:  "SRv6 over IPv4 is never valid",
			node:  &table.LsNode{RouterID: testRouterID1},
			plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRv6},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := tt.node.NodeSegment(tt.plane)
			assert.Error(t, err, "expected an error for a node without a Node SID")
		})
	}
}

func TestNodeSegment_PrefixSIDOutsideSRGB(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		node *table.LsNode
	}{
		{
			name: "label overflows the maximum MPLS label",
			node: &table.LsNode{
				RouterID:  testRouterID1,
				SrgbBegin: 0xFFFFF,
				Prefixes:  []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 10}}}},
			},
		},
		{
			name: "label reaches a bounded SRGB end",
			node: &table.LsNode{
				RouterID:  testRouterID1,
				SrgbBegin: 16000,
				SrgbEnd:   16010,
				Prefixes:  []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 100}}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := tt.node.NodeSegment(planeIPv4SRMPLS)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "out of range for SRGB")
		})
	}
}

func TestLsNode_PrefersPrefixThatIsNotShared(t *testing.T) {
	t.Parallel()

	prefix := func(addr string, index uint32, shared bool) *table.LsPrefix {
		return &table.LsPrefix{
			Prefix: netip.MustParsePrefix(addr),
			Shared: shared,
			SIDs:   []table.PrefixSID{{Algorithm: table.AlgorithmSPF, Index: index}},
		}
	}

	own := prefix("10.0.0.2/32", 2, false)
	shared1 := prefix("10.0.0.100/32", 100, true)
	shared2 := prefix("10.0.0.101/32", 101, true)
	ownIPv6 := prefix("2001:db8::2/128", 62, false)

	tests := []struct {
		name      string
		prefixes  []*table.LsPrefix
		wantLabel uint32
		wantAddr  string
	}{
		{name: "own prefix first", prefixes: []*table.LsPrefix{own, shared1}, wantLabel: 16002, wantAddr: "10.0.0.2"},
		{name: "own prefix last", prefixes: []*table.LsPrefix{shared1, shared2, own}, wantLabel: 16002, wantAddr: "10.0.0.2"},
		{name: "only shared prefixes fall back to the first", prefixes: []*table.LsPrefix{shared2, shared1}, wantLabel: 16101, wantAddr: "10.0.0.101"},
		{name: "own prefix of another family is not used", prefixes: []*table.LsPrefix{ownIPv6, shared1}, wantLabel: 16100, wantAddr: "10.0.0.100"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			node := &table.LsNode{SrgbBegin: 16000, SrgbEnd: 24000, Prefixes: tt.prefixes}

			segment, err := node.SRMPLSNodeSegment(table.AFIPv4, table.AlgorithmSPF)
			require.NoError(t, err)
			assert.Equal(t, table.NewSegmentSRMPLS(tt.wantLabel), segment)

			addr, err := node.LoopbackAddr(table.AFIPv4)
			require.NoError(t, err)
			assert.Equal(t, netip.MustParseAddr(tt.wantAddr), addr)
		})
	}
}

func TestLsNodeLoopbackAddr(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		node    *table.LsNode
		af      table.AddressFamily
		want    netip.Addr
		wantErr bool
	}{
		{
			name: "IPv4 /32 is a loopback address",
			node: &table.LsNode{Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32")}}},
			af:   table.AFIPv4,
			want: netip.MustParseAddr("10.0.0.1"),
		},
		{
			name:    "IPv4 non-/32 is not a loopback address",
			node:    &table.LsNode{Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.0/24")}}},
			af:      table.AFIPv4,
			wantErr: true,
		},
		{
			name: "IPv6 /128 is a loopback address",
			node: &table.LsNode{Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("2001:db8::1/128")}}},
			af:   table.AFIPv6,
			want: netip.MustParseAddr(testSRv6SID1),
		},
		{
			name:    "IPv6 non-/128 is not a loopback address",
			node:    &table.LsNode{Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("2001:db8::/64")}}},
			af:      table.AFIPv6,
			wantErr: true,
		},
		{
			name:    "no prefixes",
			node:    &table.LsNode{},
			af:      table.AFIPv4,
			wantErr: true,
		},
		{
			name: "nil prefix entries are skipped",
			node: &table.LsNode{Prefixes: []*table.LsPrefix{nil, {Prefix: netip.MustParsePrefix("10.0.0.1/32")}}},
			af:   table.AFIPv4,
			want: netip.MustParseAddr("10.0.0.1"),
		},
		{
			name:    "only nil prefix entries yield no loopback",
			node:    &table.LsNode{Prefixes: []*table.LsPrefix{nil}},
			af:      table.AFIPv4,
			wantErr: true,
		},
		{
			name:    "an unspecified address family is rejected",
			node:    &table.LsNode{Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32")}}},
			af:      table.AFUnspecified,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.node.LoopbackAddr(tt.af)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLsNodeLoopbackAddr_DualStackOrderIndependent(t *testing.T) {
	t.Parallel()

	v4 := &table.LsPrefix{Prefix: netip.MustParsePrefix("10.0.0.1/32")}
	v6 := &table.LsPrefix{Prefix: netip.MustParsePrefix("2001:db8::1/128")}

	forward := &table.LsNode{Prefixes: []*table.LsPrefix{v4, v6}}
	reversed := &table.LsNode{Prefixes: []*table.LsPrefix{v6, v4}}

	for _, af := range []table.AddressFamily{table.AFIPv4, table.AFIPv6} {
		gotForward, err := forward.LoopbackAddr(af)
		require.NoError(t, err)

		gotReversed, err := reversed.LoopbackAddr(af)
		require.NoError(t, err)

		assert.Equal(t, gotForward, gotReversed)
	}
}

func TestNewLsNode(t *testing.T) {
	t.Parallel()

	assert.Equal(t, &table.LsNode{ASN: 1, RouterID: testRouterID1}, table.NewLsNode(1, testRouterID1))
}

func TestLsNodeUpdateTED_ASNMismatch(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	node := &table.LsNode{ASN: 2, RouterID: "R1", Hostname: "h1"}
	node.UpdateTED(ted, 1)
	assert.Empty(t, ted.Nodes, "expected a node with a different ASN to be ignored")
}

func TestLsNodeUpdateTED_NewNode(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	node := &table.LsNode{ASN: 1, RouterID: "R1", Hostname: "h1"}
	node.UpdateTED(ted, 1)
	assert.Same(t, node, ted.Nodes["R1"], "expected a previously unknown node to be added as-is")
}

func TestLsNodeUpdateTED_ExistingNode(t *testing.T) {
	t.Parallel()

	existing := &table.LsNode{ASN: 1, RouterID: "R1", Hostname: "old", Links: []*table.LsLink{{}}}
	ted := newTestTED(existing)

	update := &table.LsNode{
		ASN: 1, RouterID: "R1", Hostname: "new", IsisAreaID: "49.0001",
		SrgbBegin: 16000, SrgbEnd: 24000,
	}
	update.UpdateTED(ted, 1)

	assert.Same(t, existing, ted.Nodes["R1"], "expected the existing node object to be updated in place")
	assert.Equal(t, "new", existing.Hostname)
	assert.Equal(t, "49.0001", existing.IsisAreaID)
	assert.Equal(t, uint32(16000), existing.SrgbBegin)
	assert.Equal(t, uint32(24000), existing.SrgbEnd)
	assert.Len(t, existing.Links, 1, "expected fields not covered by the update to be preserved")
}

func TestLsNodeAddLink(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{RouterID: "R1"}
	link := &table.LsLink{}
	node.AddLink(link)
	assert.Equal(t, []*table.LsLink{link}, node.Links)
}

func TestLsNodeDefaultPlane(t *testing.T) {
	t.Parallel()

	t.Run("no viable plane", func(t *testing.T) {
		t.Parallel()

		_, err := (&table.LsNode{RouterID: testRouterID1}).DefaultPlane()
		assert.EqualError(t, err, "node doesn't have a Node SID")
	})

	t.Run("exactly one viable plane", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{RouterID: testRouterID1, SRv6SIDs: []*table.LsSrv6SID{{Sids: []string{testSRv6SID1}}}}

		plane, err := node.DefaultPlane()
		require.NoError(t, err)
		assert.Equal(t, table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}, plane)
	})

	t.Run("multiple viable planes require an explicit choice", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID:  testRouterID1,
			SrgbBegin: 16000,
			Prefixes: []*table.LsPrefix{
				{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 0}}},
			},
			SRv6SIDs: []*table.LsSrv6SID{{Sids: []string{testSRv6SID1}}},
		}

		_, err := node.DefaultPlane()
		assert.ErrorContains(t, err, "an explicit plane is required")
	})
}

func TestLsNodeResolvePlane(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{
		RouterID:  testRouterID1,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Index: 0}}},
		},
		SRv6SIDs: []*table.LsSrv6SID{{Sids: []string{testSRv6SID1}}},
	}

	tests := []struct {
		name      string
		family    table.AddressFamily
		dataPlane table.DataPlane
		want      table.Plane
		wantErr   string
	}{
		{"family narrows to IPv4", table.AFIPv4, table.DPUnspecified, table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS}, ""},
		{"family narrows to IPv6", table.AFIPv6, table.DPUnspecified, table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}, ""},
		{"data plane narrows to SR-MPLS", table.AFUnspecified, table.DPSRMPLS, table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS}, ""},
		{"data plane narrows to SRv6", table.AFUnspecified, table.DPSRv6, table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}, ""},
		{"unspecified is ambiguous", table.AFUnspecified, table.DPUnspecified, table.Plane{}, "an explicit plane is required"},
		{"no match", table.AFIPv4, table.DPSRv6, table.Plane{}, "node doesn't have a Node SID"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := node.ResolvePlane(tt.family, tt.dataPlane, table.AlgorithmSPF)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLsNodeDefaultLoopbackFamily(t *testing.T) {
	t.Parallel()

	t.Run("no loopback address", func(t *testing.T) {
		t.Parallel()

		_, err := (&table.LsNode{RouterID: testRouterID1}).DefaultLoopbackFamily()
		assert.EqualError(t, err, "node doesn't have a loopback address")
	})

	t.Run("exactly one address family", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID: testRouterID1,
			Prefixes: []*table.LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32")}},
		}

		af, err := node.DefaultLoopbackFamily()
		require.NoError(t, err)
		assert.Equal(t, table.AFIPv4, af)
	})

	t.Run("multiple address families require an explicit choice", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID: testRouterID1,
			Prefixes: []*table.LsPrefix{
				{Prefix: netip.MustParsePrefix("10.0.0.1/32")},
				{Prefix: netip.MustParsePrefix("2001:db8::1/128")},
			},
		}

		_, err := node.DefaultLoopbackFamily()
		assert.ErrorContains(t, err, "an explicit family is required")
	})
}

func TestLinkEndpointAddr(t *testing.T) {
	t.Parallel()

	e := table.LinkEndpoint{
		IPv4: netip.MustParseAddr("192.0.2.1"),
		IPv6: netip.MustParseAddr("2001:db8::1"),
	}

	assert.Equal(t, e.IPv4, e.Addr(table.AFIPv4))
	assert.Equal(t, e.IPv6, e.Addr(table.AFIPv6))
	assert.False(t, e.Addr(table.AFUnspecified).IsValid())
}

func TestLsLinkKey_DistinguishesByAddressFamily(t *testing.T) {
	t.Parallel()

	ipv4Link := &table.LsLink{
		Local:  table.LinkEndpoint{IPv4: netip.MustParseAddr("192.0.2.1")},
		Remote: table.LinkEndpoint{IPv4: netip.MustParseAddr("192.0.2.2")},
	}
	ipv6Link := &table.LsLink{
		Local:  table.LinkEndpoint{IPv6: netip.MustParseAddr("2001:db8::1")},
		Remote: table.LinkEndpoint{IPv6: netip.MustParseAddr("2001:db8::2")},
	}
	noAddrLink := &table.LsLink{}

	assert.NotEqual(t, ipv4Link.Key(), ipv6Link.Key())
	assert.NotEqual(t, ipv4Link.Key(), noAddrLink.Key())
	assert.Equal(t, noAddrLink.Key(), (&table.LsLink{}).Key())
}

func TestNewLsLink(t *testing.T) {
	t.Parallel()

	local := &table.LsNode{RouterID: "R1"}
	remote := &table.LsNode{RouterID: "R2"}
	want := &table.LsLink{
		Local:  table.LinkEndpoint{Node: local},
		Remote: table.LinkEndpoint{Node: remote},
	}
	assert.Equal(t, want, table.NewLsLink(local, remote))
}

func TestLsLinkMetric(t *testing.T) {
	t.Parallel()

	link := &table.LsLink{Metrics: []*table.Metric{{Type: table.IGPMetric, Value: 10}}}

	t.Run("metric is defined", func(t *testing.T) {
		t.Parallel()

		got, err := link.Metric(table.IGPMetric)
		require.NoError(t, err)
		assert.Equal(t, uint32(10), got)
	})

	t.Run("metric is not defined", func(t *testing.T) {
		t.Parallel()

		_, err := link.Metric(table.TEMetric)
		assert.EqualError(t, err, "metric METRIC_TYPE_TE not defined")
	})

	t.Run("hopcount is always 1 regardless of Metrics", func(t *testing.T) {
		t.Parallel()

		got, err := link.Metric(table.HopcountMetric)
		require.NoError(t, err)
		assert.Equal(t, uint32(1), got)
	})
}

func TestLsLinkUpdateTED_ASNMismatch(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	local := &table.LsNode{ASN: 1, RouterID: "R1"}
	remote := &table.LsNode{ASN: 2, RouterID: "R2"}
	link := table.NewLsLink(local, remote)

	link.UpdateTED(ted, 1)

	assert.Empty(t, ted.Nodes, "expected mismatched ASN link to be ignored")
	assert.Empty(t, local.Links)
}

func TestLsLinkUpdateTED_CreatesNodesAndAddsLink(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	local := &table.LsNode{ASN: 1, RouterID: "R1"}
	remote := &table.LsNode{ASN: 1, RouterID: "R2"}
	link := table.NewLsLink(local, remote)

	link.UpdateTED(ted, 1)

	require.Contains(t, ted.Nodes, "R1")
	require.Contains(t, ted.Nodes, "R2")
	assert.Same(t, ted.Nodes["R1"], link.Local.Node)
	assert.Same(t, ted.Nodes["R2"], link.Remote.Node)
	assert.Equal(t, []*table.LsLink{link}, ted.Nodes["R1"].Links)
}

func TestLsLinkUpdateTED_ReusesExistingNodes(t *testing.T) {
	t.Parallel()

	existingLocal := &table.LsNode{ASN: 1, RouterID: "R1", Hostname: "local-host"}
	existingRemote := &table.LsNode{ASN: 1, RouterID: "R2", Hostname: "remote-host"}
	preexistingLink := &table.LsLink{}
	existingLocal.Links = []*table.LsLink{preexistingLink}
	ted := newTestTED(existingLocal, existingRemote)

	link := table.NewLsLink(&table.LsNode{ASN: 1, RouterID: "R1"}, &table.LsNode{ASN: 1, RouterID: "R2"})
	link.UpdateTED(ted, 1)

	assert.Same(t, existingLocal, link.Local.Node, "expected the link to reference the existing node object")
	assert.Same(t, existingRemote, link.Remote.Node)
	assert.Equal(t, []*table.LsLink{preexistingLink, link}, existingLocal.Links, "expected the link to be appended to existing links")
}

func TestNewLsPrefix(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{RouterID: "R1"}
	assert.Equal(t, &table.LsPrefix{LocalNode: node}, table.NewLsPrefix(node))
}

func TestLsPrefixUpdateTED_ASNMismatch(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	prefix := &table.LsPrefix{LocalNode: &table.LsNode{ASN: 2, RouterID: "R1"}, Prefix: netip.MustParsePrefix("10.0.0.1/32")}

	prefix.UpdateTED(ted, 1)

	assert.Empty(t, ted.Nodes, "expected mismatched ASN prefix to be ignored")
}

func TestLsPrefixUpdateTED_CreatesNodeAndAddsPrefix(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	prefix := &table.LsPrefix{LocalNode: &table.LsNode{ASN: 1, RouterID: "R1"}, Prefix: netip.MustParsePrefix("10.0.0.1/32")}

	prefix.UpdateTED(ted, 1)

	require.Contains(t, ted.Nodes, "R1")
	assert.Equal(t, []*table.LsPrefix{prefix}, ted.Nodes["R1"].Prefixes)
}

func TestLsPrefixUpdateTED_DuplicatePrefixIsIgnored(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{ASN: 1, RouterID: "R1"}
	ted := newTestTED(node)

	first := &table.LsPrefix{LocalNode: node, Prefix: netip.MustParsePrefix("10.0.0.1/32")}
	first.UpdateTED(ted, 1)

	second := &table.LsPrefix{LocalNode: node, Prefix: netip.MustParsePrefix("10.0.0.1/32")}
	second.UpdateTED(ted, 1)

	assert.Equal(t, []*table.LsPrefix{first}, ted.Nodes["R1"].Prefixes, "expected a prefix already present on the node not to be added again")
}

func TestNewLsSrv6SID(t *testing.T) {
	t.Parallel()

	node := &table.LsNode{RouterID: "R1"}
	assert.Equal(t, &table.LsSrv6SID{LocalNode: node}, table.NewLsSrv6SID(node))
}

func TestLsSrv6SIDUpdateTED_ASNMismatch(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	sid := &table.LsSrv6SID{LocalNode: &table.LsNode{ASN: 2, RouterID: "R1"}}

	sid.UpdateTED(ted, 1)

	assert.Empty(t, ted.Nodes, "expected mismatched ASN SRv6 SID to be ignored")
}

func TestLsSrv6SIDUpdateTED_CreatesNodeAndAddsSID(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	sid := &table.LsSrv6SID{LocalNode: &table.LsNode{ASN: 1, RouterID: "R1"}, Sids: []string{testSRv6SID1}}

	sid.UpdateTED(ted, 1)

	require.Contains(t, ted.Nodes, "R1")
	assert.Same(t, ted.Nodes["R1"], sid.LocalNode)
	assert.Equal(t, []*table.LsSrv6SID{sid}, ted.Nodes["R1"].SRv6SIDs)
}

func TestLsSrv6SIDUpdateTED_ReusesExistingNode(t *testing.T) {
	t.Parallel()

	existing := &table.LsNode{ASN: 1, RouterID: "R1"}
	ted := newTestTED(existing)

	first := &table.LsSrv6SID{LocalNode: &table.LsNode{ASN: 1, RouterID: "R1"}, Sids: []string{testSRv6SID1}}
	first.UpdateTED(ted, 1)

	second := &table.LsSrv6SID{LocalNode: &table.LsNode{ASN: 1, RouterID: "R1"}, Sids: []string{testSRv6SID2}}
	second.UpdateTED(ted, 1)

	assert.Same(t, existing, first.LocalNode)
	assert.Equal(t, []*table.LsSrv6SID{first, second}, existing.SRv6SIDs)
}

func TestLsNodeAddSrv6SID(t *testing.T) {
	t.Parallel()

	t.Run("re-advertisement of the same SID replaces the existing entry", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{RouterID: testRouterID1}
		first := &table.LsSrv6SID{Sids: []string{testSRv6SID1}}
		node.AddSrv6SID(first)

		second := &table.LsSrv6SID{Sids: []string{testSRv6SID1}}
		node.AddSrv6SID(second)

		assert.Equal(t, []*table.LsSrv6SID{second}, node.SRv6SIDs)
	})

	t.Run("entries with no Sids have no dedup key and are both appended", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{RouterID: testRouterID1}
		first := &table.LsSrv6SID{}
		node.AddSrv6SID(first)

		second := &table.LsSrv6SID{}
		node.AddSrv6SID(second)

		assert.Equal(t, []*table.LsSrv6SID{first, second}, node.SRv6SIDs, "entries with no Sids have no meaningful dedup key, so they must not collide")
	})
}

func TestNewMetric(t *testing.T) {
	t.Parallel()

	assert.Equal(t, &table.Metric{Type: table.IGPMetric, Value: 10}, table.NewMetric(table.IGPMetric, 10))
}

func TestMetricTypeIsValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    table.MetricType
		want bool
	}{
		{"unspecified", table.UnspecifiedMetric, true},
		{"IGP", table.IGPMetric, true},
		{"TE", table.TEMetric, true},
		{"delay", table.DelayMetric, true},
		{"hopcount", table.HopcountMetric, true},
		{"min-delay", table.MinDelayMetric, true},
		{"above the defined range", table.MetricType(99), false},
		{"negative", table.MetricType(-1), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.m.IsValid())
		})
	}
}

func TestMetricTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    table.MetricType
		want string
	}{
		{"unspecified", table.UnspecifiedMetric, "METRIC_TYPE_UNSPECIFIED"},
		{"IGP", table.IGPMetric, "METRIC_TYPE_IGP"},
		{"TE", table.TEMetric, "METRIC_TYPE_TE"},
		{"delay", table.DelayMetric, "METRIC_TYPE_DELAY"},
		{"hopcount", table.HopcountMetric, "METRIC_TYPE_HOPCOUNT"},
		{"min-delay", table.MinDelayMetric, "METRIC_TYPE_MIN_DELAY"},
		{"unknown value", table.MetricType(99), "METRIC_TYPE_UNSPECIFIED"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.m.String())
		})
	}
}

func TestMetricTypeDisplayString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    table.MetricType
		want string
	}{
		{"unspecified", table.UnspecifiedMetric, ""},
		{"IGP", table.IGPMetric, "igp"},
		{"TE", table.TEMetric, "te"},
		{"delay", table.DelayMetric, "delay"},
		{"hopcount", table.HopcountMetric, "hopcount"},
		{"min-delay", table.MinDelayMetric, "min-delay"},
		{"unknown value", table.MetricType(99), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.m.DisplayString())
		})
	}
}

func TestMetricTypeMarshalJSON(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		m    table.MetricType
		want string
	}{
		{"IGP", table.IGPMetric, `"igp"`},
		{"unspecified", table.UnspecifiedMetric, `""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := tt.m.MarshalJSON()
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(b))
		})
	}
}

func TestLsTEDUpdate(t *testing.T) {
	t.Parallel()

	ted := newTestTED()
	node := &table.LsNode{ASN: 1, RouterID: "R1"}
	link := table.NewLsLink(&table.LsNode{ASN: 1, RouterID: "R1"}, &table.LsNode{ASN: 1, RouterID: "R2"})

	ted.Update([]table.TEDElem{node, link}, 1)

	assert.Same(t, node, ted.Nodes["R1"])
	require.Contains(t, ted.Nodes, "R2")
}

func TestLsTEDRouterIDIndex(t *testing.T) {
	t.Parallel()

	ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}

	v4Node := table.NewLsNode(65000, "router-v4")
	v4Prefix := table.NewLsPrefix(v4Node)
	v4Prefix.Prefix = netip.MustParsePrefix("192.0.2.10/32")
	v4Node.Prefixes = append(v4Node.Prefixes, v4Prefix)
	ted.Nodes[v4Node.RouterID] = v4Node

	v6Node := table.NewLsNode(65000, "router-v6")
	v6Prefix := table.NewLsPrefix(v6Node)
	v6Prefix.Prefix = netip.MustParsePrefix("2001:db8::1/128")
	v6Node.Prefixes = append(v6Node.Prefixes, v6Prefix)
	ted.Nodes[v6Node.RouterID] = v6Node

	// A node without a loopback (host) prefix must not appear in the index.
	noLoopbackNode := table.NewLsNode(65000, "router-no-loopback")
	nonHostPrefix := table.NewLsPrefix(noLoopbackNode)
	nonHostPrefix.Prefix = netip.MustParsePrefix("192.0.2.0/24")
	noLoopbackNode.Prefixes = append(noLoopbackNode.Prefixes, nonHostPrefix)
	ted.Nodes[noLoopbackNode.RouterID] = noLoopbackNode
	ted.Nodes["router-nil"] = nil

	index := ted.RouterIDIndex()
	assert.Equal(t, "router-v4", index[netip.MustParseAddr("192.0.2.10")])
	assert.Equal(t, "router-v6", index[netip.MustParseAddr(testSRv6SID1)])
	assert.Empty(t, index[netip.MustParseAddr("192.0.2.0")])

	var nilTED *table.LsTED
	assert.Nil(t, nilTED.RouterIDIndex())
}

func TestLsTEDAddressRouterIDIndex(t *testing.T) {
	t.Parallel()

	ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}

	v4Node := table.NewLsNode(65000, "router-v4")
	v4Prefix := table.NewLsPrefix(v4Node)
	v4Prefix.Prefix = netip.MustParsePrefix("192.0.2.10/32")
	v4Node.Prefixes = append(v4Node.Prefixes, v4Prefix)
	ted.Nodes[v4Node.RouterID] = v4Node

	v6Node := table.NewLsNode(65000, "router-v6")
	v6Prefix := table.NewLsPrefix(v6Node)
	v6Prefix.Prefix = netip.MustParsePrefix("2001:db8::1/128")
	v6Node.Prefixes = append(v6Node.Prefixes, v6Prefix)
	ted.Nodes[v6Node.RouterID] = v6Node

	// Non-host prefixes are indexed too, by their network address.
	subnetNode := table.NewLsNode(65000, "router-subnet")
	subnetPrefix := table.NewLsPrefix(subnetNode)
	subnetPrefix.Prefix = netip.MustParsePrefix("192.0.2.0/24")
	subnetNode.Prefixes = append(subnetNode.Prefixes, subnetPrefix)
	ted.Nodes[subnetNode.RouterID] = subnetNode
	ted.Nodes["router-nil"] = nil

	index := ted.AddressRouterIDIndex()
	assert.Equal(t, "router-v4", index[netip.MustParseAddr("192.0.2.10")])
	assert.Equal(t, "router-v6", index[netip.MustParseAddr(testSRv6SID1)])
	assert.Equal(t, "router-subnet", index[netip.MustParseAddr("192.0.2.0")])

	var nilTED *table.LsTED
	assert.Nil(t, nilTED.AddressRouterIDIndex())
}

func TestLsTEDAddressRouterIDIndex_ConflictIsAmbiguous(t *testing.T) {
	t.Parallel()

	shared := netip.MustParsePrefix("192.0.2.0/30")

	for range 20 {
		ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}

		nodeX := table.NewLsNode(65000, "router-x")
		nodeX.Prefixes = append(nodeX.Prefixes, &table.LsPrefix{LocalNode: nodeX, Prefix: shared})
		ted.Nodes[nodeX.RouterID] = nodeX

		nodeY := table.NewLsNode(65000, "router-y")
		nodeY.Prefixes = append(nodeY.Prefixes, &table.LsPrefix{LocalNode: nodeY, Prefix: shared})
		ted.Nodes[nodeY.RouterID] = nodeY

		index := ted.AddressRouterIDIndex()
		assert.Empty(t, index[shared.Addr()], "conflicting owners must never resolve to whichever node was visited last")
	}
}

func TestLsPrefixUpdateTED_OwnCopyWinsOverShared(t *testing.T) {
	t.Parallel()

	const border = "border-1"

	loopback := netip.MustParsePrefix("192.0.2.10/32")
	advertise := func(routerID string, shared bool, indexes ...uint32) *table.LsPrefix {
		prefix := &table.LsPrefix{LocalNode: table.NewLsNode(65000, routerID), Prefix: loopback, Shared: shared}
		for _, index := range indexes {
			prefix.SIDs = append(prefix.SIDs, table.PrefixSID{Algorithm: table.AlgorithmSPF, Index: index})
		}

		return prefix
	}

	tests := []struct {
		name       string
		copies     []*table.LsPrefix
		wantShared bool
		wantLabel  uint32 // 0 means no Prefix-SID
	}{
		{name: "shared copy first", copies: []*table.LsPrefix{advertise(border, true, 20), advertise(border, false, 10)}, wantLabel: 16010},
		{name: "shared copy last", copies: []*table.LsPrefix{advertise(border, false, 10), advertise(border, true, 20)}, wantLabel: 16010},
		{name: "shared copies around the own one", copies: []*table.LsPrefix{advertise(border, true, 20), advertise(border, false, 10), advertise(border, true, 30)}, wantLabel: 16010},
		{name: "shared copy without a SID first", copies: []*table.LsPrefix{advertise(border, true), advertise(border, false, 10)}, wantLabel: 16010},
		{name: "own copy without a SID", copies: []*table.LsPrefix{advertise(border, true, 20), advertise(border, false)}},
		{name: "both shared keep the first", copies: []*table.LsPrefix{advertise(border, true, 20), advertise(border, true, 30)}, wantShared: true, wantLabel: 16020},
		{name: "neither shared keep the first", copies: []*table.LsPrefix{advertise(border, false, 10), advertise(border, false, 11)}, wantLabel: 16010},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ted := newTestTED()
			ted.Update([]table.TEDElem{advertise("border-2", true, 20)}, 65000)

			for _, prefix := range tt.copies {
				ted.Update([]table.TEDElem{prefix}, 65000)
			}

			node := ted.Nodes[border]
			node.SrgbBegin, node.SrgbEnd = 16000, 24000

			require.Len(t, node.Prefixes, 1)
			assert.Equal(t, tt.wantShared, node.Prefixes[0].Shared)

			segment, err := node.SRMPLSNodeSegment(table.AFIPv4, table.AlgorithmSPF)
			if tt.wantLabel == 0 {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, table.NewSegmentSRMPLS(tt.wantLabel), segment)
			}

			if tt.wantShared {
				return
			}

			// Repeated because map iteration order is random.
			for range 20 {
				assert.Equal(t, map[netip.Addr]string{loopback.Addr(): border}, ted.RouterIDIndex())
			}
		})
	}
}

func TestLsTEDRouterIDIndex_OwnerWinsOverSharedPrefix(t *testing.T) {
	t.Parallel()

	loopback := netip.MustParsePrefix("192.0.2.10/32")

	// Repeated because map iteration order is random.
	for range 20 {
		ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}

		for _, routerID := range []string{"border-1", "owner", "border-2"} {
			node := table.NewLsNode(65000, routerID)
			node.Prefixes = append(node.Prefixes, &table.LsPrefix{LocalNode: node, Prefix: loopback, Shared: routerID != "owner"})
			ted.Nodes[routerID] = node
		}

		assert.Equal(t, map[netip.Addr]string{loopback.Addr(): "owner"}, ted.RouterIDIndex())

		// Without the owner in the TED, an advertiser is still found.
		delete(ted.Nodes, "owner")
		assert.Contains(t, ted.RouterIDIndex(), loopback.Addr())
	}
}

func TestLsTEDFindRouterIDByLoopback(t *testing.T) {
	t.Parallel()

	ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}

	node := table.NewLsNode(65000, "router-v4")
	prefix := table.NewLsPrefix(node)
	prefix.Prefix = netip.MustParsePrefix("192.0.2.10/32")
	node.Prefixes = append(node.Prefixes, prefix)
	ted.Nodes[node.RouterID] = node

	routerID, ok := ted.FindRouterIDByLoopback(netip.MustParseAddr("192.0.2.10"))
	require.True(t, ok)
	assert.Equal(t, "router-v4", routerID)

	_, ok = ted.FindRouterIDByLoopback(netip.MustParseAddr("192.0.2.99"))
	assert.False(t, ok)
}

func TestLsTEDPrint(t *testing.T) {
	t.Parallel()

	t.Run("nil TED", func(t *testing.T) {
		t.Parallel()

		var (
			ted *table.LsTED
			buf bytes.Buffer
		)
		require.NoError(t, ted.Print(&buf))
		assert.Equal(t, "TED is empty\n", buf.String())
	})

	t.Run("empty TED", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: make(map[string]*table.LsNode)}

		var buf bytes.Buffer
		require.NoError(t, ted.Print(&buf))
		assert.Empty(t, buf.String())
	})

	t.Run("TED with nodes and links", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"R1": {
				RouterID: "R1",
				Hostname: "router1",
				Links: []*table.LsLink{
					{Remote: table.LinkEndpoint{Node: &table.LsNode{RouterID: "R2"}}},
				},
			},
		}}

		var buf bytes.Buffer
		require.NoError(t, ted.Print(&buf))
		assert.Contains(t, buf.String(), "R1")
		assert.Contains(t, buf.String(), "router1")
	})

	t.Run("SRv6 End.X SID structure not advertised", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"R1": {
				RouterID: "R1",
				Links: []*table.LsLink{
					{
						Remote: table.LinkEndpoint{Node: &table.LsNode{RouterID: "R2"}},
						Srv6EndXSIDs: []*table.Srv6EndXSID{{
							Sids: []string{"fcbb:bb00:0100::"},
						}},
					},
				},
			},
		}}

		var buf bytes.Buffer
		require.NoError(t, ted.Print(&buf))
		assert.Contains(t, buf.String(), "SID Structure: (not advertised)")
	})

	t.Run("Flex-Algo Definitions are printed sorted by algorithm", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"R1": {
				RouterID:     "R1",
				SRAlgorithms: []table.Algorithm{0, 129, 128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{
					129: {Algorithm: 129, MetricType: 1, CalcType: 0, Priority: 50},
					128: {Algorithm: 128, MetricType: 0, CalcType: 0, Priority: 100},
				},
			},
		}}

		var buf bytes.Buffer
		require.NoError(t, ted.Print(&buf))
		out := buf.String()
		assert.Contains(t, out, "Flex-Algo Definitions:")
		assert.Less(t,
			strings.Index(out, "Algorithm 128"), strings.Index(out, "Algorithm 129"),
			"algorithm 128 must be printed before 129")
	})

	t.Run("print returns error when writer fails", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"R1": {
				RouterID: "R1",
				Hostname: "router1",
			},
		}}

		failingWriter := &errorWriter{}
		err := ted.Print(failingWriter)
		require.Error(t, err)
	})
}

type errorWriter struct{}

func (errorWriter) Write([]byte) (int, error) {
	return 0, assert.AnError
}

func TestParseSIDStructure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    *table.SIDStructure
		wantErr bool
	}{
		{name: "empty string means not declared", in: "", want: nil},
		{name: "valid", in: "32,16,0,80", want: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalArg: 80}},
		{name: "wrong part count", in: "32,16,0", wantErr: true},
		{name: "non-numeric part", in: "32,16,0,xx", wantErr: true},
		{name: "value out of uint8 range", in: "32,16,0,256", wantErr: true},
		{name: "sum exceeds 128 bits", in: "128,128,0,0", wantErr: true},
		{name: "whitespace around parts is trimmed", in: " 32 , 16 , 0 , 80 ", want: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalArg: 80}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := table.ParseSIDStructure(tt.in)
			if tt.wantErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSIDStructure_CloneAndEqual(t *testing.T) {
	t.Parallel()

	assert.Nil(t, (*table.SIDStructure)(nil).Clone())

	st := &table.SIDStructure{LocalBlock: 32, LocalNode: 16}
	clone := st.Clone()
	require.NotNil(t, clone)
	assert.NotSame(t, st, clone)
	assert.Equal(t, st, clone)

	assert.True(t, st.Equal(clone))
	assert.False(t, st.Equal(nil))
	assert.False(t, (*table.SIDStructure)(nil).Equal(st))
	assert.True(t, (*table.SIDStructure)(nil).Equal(nil))
	assert.False(t, st.Equal(&table.SIDStructure{LocalBlock: 1}))
}

func TestLsNodeParticipatesIn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		node  *table.LsNode
		plane table.Plane
		want  bool
	}{
		{
			name:  "algorithm 0 never requires advertisement",
			node:  &table.LsNode{},
			plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: table.AlgorithmSPF},
			want:  true,
		},
		{
			name:  "SR-MPLS Flex-Algo participation via SR-Algorithm TLV",
			node:  &table.LsNode{SRAlgorithms: []table.Algorithm{0, 128}},
			plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128},
			want:  true,
		},
		{
			name:  "SR-MPLS non-participation",
			node:  &table.LsNode{SRAlgorithms: []table.Algorithm{0}},
			plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128},
			want:  false,
		},
		{
			name: "SRv6 participation is signalled by the SR-Algorithm TLV",
			node: &table.LsNode{
				SRAlgorithms: []table.Algorithm{0, 128},
				SRv6SIDs:     []*table.LsSrv6SID{{EndpointBehavior: table.EndpointBehavior{Algorithm: 128}}},
			},
			plane: table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: 128},
			want:  true,
		},
		{
			name: "SRv6 SID for the algorithm without the SR-Algorithm TLV is not participation",
			node: &table.LsNode{
				SRAlgorithms: []table.Algorithm{0},
				SRv6SIDs:     []*table.LsSrv6SID{{EndpointBehavior: table.EndpointBehavior{Algorithm: 128}}},
			},
			plane: table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: 128},
			want:  false,
		},
		{
			name: "SR-MPLS Prefix-SID for the algorithm without the SR-Algorithm TLV is not participation",
			node: &table.LsNode{
				SRAlgorithms: []table.Algorithm{0},
				Prefixes:     []*table.LsPrefix{{SIDs: []table.PrefixSID{{Algorithm: 128, Index: 1}}}},
			},
			plane: table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128},
			want:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.node.ParticipatesIn(tt.plane))
		})
	}
}

func TestNodeSegment_Algorithm(t *testing.T) {
	t.Parallel()

	t.Run("SR-MPLS resolves the Prefix-SID advertised for the requested algorithm", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID:  testRouterID1,
			SrgbBegin: 16000,
			Prefixes: []*table.LsPrefix{
				{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{
					{Algorithm: table.AlgorithmSPF, Index: 1},
					{Algorithm: 128, Index: 7},
				}},
			},
		}

		seg, err := node.NodeSegment(table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128})
		require.NoError(t, err)
		assert.Equal(t, table.NewSegmentSRMPLS(16007), seg)
	})

	t.Run("SR-MPLS returns an error when the node has no Prefix-SID for the algorithm", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID:  testRouterID1,
			SrgbBegin: 16000,
			Prefixes: []*table.LsPrefix{
				{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []table.PrefixSID{{Algorithm: table.AlgorithmSPF, Index: 1}}},
			},
		}

		_, err := node.NodeSegment(table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128})
		assert.ErrorContains(t, err, "for algorithm 128")
	})

	t.Run("SRv6 resolves the SID advertised for the requested algorithm", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID: testRouterID1,
			SRv6SIDs: []*table.LsSrv6SID{
				{Sids: []string{testSRv6SID1}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 0}},
				{Sids: []string{testSRv6SID2}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}},
			},
		}

		seg, err := node.NodeSegment(table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: 128})
		require.NoError(t, err)

		srv6Seg, ok := seg.(table.SegmentSRv6)
		require.True(t, ok)
		assert.Equal(t, testSRv6SID2, srv6Seg.Sid.String())
	})

	t.Run("SRv6 returns an error when the node has no SID for the algorithm", func(t *testing.T) {
		t.Parallel()

		node := &table.LsNode{
			RouterID: testRouterID1,
			SRv6SIDs: []*table.LsSrv6SID{
				{Sids: []string{testSRv6SID1}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 0}},
			},
		}

		_, err := node.NodeSegment(table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: 128})
		assert.ErrorContains(t, err, "for algorithm 128")
	})
}

func TestLsTED_FlexAlgoDefinition(t *testing.T) {
	t.Parallel()

	t.Run("nil TED returns not found", func(t *testing.T) {
		t.Parallel()

		var ted *table.LsTED

		_, ok := ted.FlexAlgoDefinition(128)
		assert.False(t, ok)
	})

	t.Run("non-Flex-Algo value is rejected", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{}}
		_, ok := ted.FlexAlgoDefinition(0)
		assert.False(t, ok)
	})

	t.Run("no node advertises the algorithm", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {RouterID: "A"},
		}}
		_, ok := ted.FlexAlgoDefinition(128)
		assert.False(t, ok)
	})

	t.Run("a FAD advertised only by a non-participating node is elected", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {
				RouterID:     "A",
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100}},
			},
		}}
		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok, "RFC 9350 §5.3: election ignores whether the advertiser participates")
		assert.Equal(t, uint8(100), got.Priority)
	})

	t.Run("the highest-priority FAD wins even from a non-participating node", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {
				RouterID:     "A",
				SRAlgorithms: []table.Algorithm{128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 0}},
			},
			"B": {
				RouterID:     "B",
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 200, MetricType: 1}},
			},
		}}
		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Equal(t, uint8(1), got.MetricType)
	})

	t.Run("a participating node without a FAD entry for the algorithm is ignored", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {
				RouterID:     "A",
				SRAlgorithms: []table.Algorithm{128},
			},
		}}
		_, ok := ted.FlexAlgoDefinition(128)
		assert.False(t, ok)
	})

	t.Run("highest priority wins", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {
				RouterID:     "A",
				SRAlgorithms: []table.Algorithm{128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100}},
			},
			"B": {
				RouterID:     "B",
				SRAlgorithms: []table.Algorithm{128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 200}},
			},
		}}

		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Equal(t, uint8(200), got.Priority)
	})

	t.Run("an unsupported winning FAD is elected, not bypassed by a lower-priority one", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"A": {RouterID: "A", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{
				128: {Algorithm: 128, Priority: 200, MetricTypeKnown: true, Unsupported: []string{"unknown FAD sub-TLV 1999"}},
			}},
			"B": {RouterID: "B", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{
				128: {Algorithm: 128, Priority: 100, MetricTypeKnown: true},
			}},
		}}

		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Equal(t, uint8(200), got.Priority)

		_, err := got.ResolveMetricType()
		require.Error(t, err)
	})

	t.Run("a tied priority is broken by the highest router ID", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"0000.0000.0001": {
				RouterID:     "0000.0000.0001",
				SRAlgorithms: []table.Algorithm{128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 0}},
			},
			"0000.0000.0002": {
				RouterID:     "0000.0000.0002",
				SRAlgorithms: []table.Algorithm{128},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 1}},
			},
		}}

		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Equal(t, uint8(1), got.MetricType, "the higher router ID (...0002) must win the tie")
	})

	t.Run("OSPF router IDs tie-break numerically, not lexically", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"9.0.0.1":  {RouterID: "9.0.0.1", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 0}}},
			"10.0.0.1": {RouterID: "10.0.0.1", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 1}}},
		}}

		got, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Equal(t, uint8(1), got.MetricType, "10.0.0.1 is numerically higher than 9.0.0.1")
	})

	t.Run("mixed router ID formats elect deterministically", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"0000.0000.00ff": {RouterID: "0000.0000.00ff", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 0}}},
			"0000.0000.0100": {RouterID: "0000.0000.0100", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 1}}},
			"zzz":            {RouterID: "zzz", FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100, MetricType: 2}}},
		}}

		for range 20 {
			got, ok := ted.FlexAlgoDefinition(128)
			require.True(t, ok)
			assert.Equal(t, uint8(1), got.MetricType, "IS-IS IDs compare by value and rank above unrecognised IDs")
		}
	})
}

func TestLsTEDPrint_ASLA(t *testing.T) {
	t.Parallel()

	te := uint32(0)
	ted := &table.LsTED{Nodes: map[string]*table.LsNode{
		"R1": {
			RouterID: "R1",
			Links: []*table.LsLink{{
				Remote:        table.LinkEndpoint{Node: &table.LsNode{RouterID: "R2"}},
				ASLAMalformed: true,
				ASLA: []*table.ASLA{nil, {
					Applications: table.ApplicationMask{Standard: []byte{0x10, 0, 0, 0}},
					Attributes:   table.LinkAttributes{Affinity: table.Affinity{4}, SRLGs: []uint32{9}, TEMetric: &te},
				}},
			}},
		},
	}}

	var buf bytes.Buffer
	require.NoError(t, ted.Print(&buf))
	assert.Contains(t, buf.String(), "ASLA: malformed")
	assert.Contains(t, buf.String(), "ASLA: SABM: 10000000, UDABM: ")
	assert.Contains(t, buf.String(), "Affinity: [4], SRLGs: [9]")
	assert.Contains(t, buf.String(), "TE: 0, Delay: None, MinDelay: None")
}

func TestLsTED_FlexAlgoDefinition_NilNodeAndRouterIDFormats(t *testing.T) {
	t.Parallel()

	fad := func() map[table.Algorithm]*table.FlexAlgoDefinition {
		return map[table.Algorithm]*table.FlexAlgoDefinition{128: {Algorithm: 128, Priority: 100}}
	}

	t.Run("nil node is skipped", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"nil-node": nil,
			"10.0.0.1": {RouterID: "10.0.0.1", FlexAlgoDefs: fad()},
		}}

		d, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Same(t, ted.Nodes["10.0.0.1"].FlexAlgoDefs[128], d)
	})

	t.Run("unrecognised router ID loses the tie to an IPv4 router ID", func(t *testing.T) {
		t.Parallel()

		ted := &table.LsTED{Nodes: map[string]*table.LsNode{
			"1.2.3":    {RouterID: "1.2.3", FlexAlgoDefs: fad()},
			"10.0.0.1": {RouterID: "10.0.0.1", FlexAlgoDefs: fad()},
		}}

		d, ok := ted.FlexAlgoDefinition(128)
		require.True(t, ok)
		assert.Same(t, ted.Nodes["10.0.0.1"].FlexAlgoDefs[128], d)
	})
}
