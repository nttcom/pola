// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package cspf

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/table"
)

const (
	cspfInternalTestGhostRouterID = "GHOST"
	cspfInternalTestInvalidSID    = "not-an-address"
	cspfInternalTestOverrideSID   = "2001:db8::ffff"
)

var (
	cspfInternalTestPlaneV4SRMPLS = table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS}
	cspfInternalTestPlaneV6SRMPLS = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRMPLS}
	cspfInternalTestPlaneV6SRv6   = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}
)

// testSPF computes a path using the same SPF logic as Compute, without
// the Request/profile setup.
func testSPF(ted *table.LsTED, src, dst string, plane table.Plane, metric table.MetricType) ([]table.Segment, error) {
	p, err := newProfile(ted, Request{Plane: plane, Metric: metric})
	if err != nil {
		return nil, err
	}

	return spf(src, dst, p, ted.Nodes)
}

var (
	cspfInternalTestLocalIPv4  = netip.MustParseAddr("192.0.2.101")
	cspfInternalTestRemoteIPv4 = netip.MustParseAddr("192.0.2.102")
	cspfInternalTestLocalIPv6  = netip.MustParseAddr("2001:db8:f::1")
	cspfInternalTestRemoteIPv6 = netip.MustParseAddr("2001:db8:f::2")
)

func cspfInternalTestSRMPLSNode(routerID string, sidIndex uint32) *table.LsNode {
	return &table.LsNode{
		RouterID:  routerID,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{{Index: sidIndex}}},
		},
	}
}

func cspfInternalTestMPLSSeg(sidIndex uint32) table.Segment {
	return table.NewSegmentSRMPLS(16000 + sidIndex)
}

func cspfInternalTestSRv6Node() *table.LsNode {
	return &table.LsNode{
		RouterID: "A",
		SRv6SIDs: []*table.LsSrv6SID{
			{
				Sids:             []string{"2001:db8::a"},
				EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND},
				SIDStructure:     &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16, LocalArg: 0},
			},
		},
	}
}

func cspfInternalTestSRv6DefaultSeg(sid string) table.SegmentSRv6 {
	addr := netip.MustParseAddr(sid)

	return table.SegmentSRv6{
		Sid:       table.SRv6SID(addr),
		LocalAddr: addr,
		Behavior:  table.BehaviorEND,
		Structure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
	}
}

// cspfInternalTestDualStackSRMPLSNode advertises independent IPv4 and IPv6
// Prefix-SIDs so a test can tell which family's label was resolved.
func cspfInternalTestDualStackSRMPLSNode(routerID string, v4SidIndex, v6SidIndex uint32) *table.LsNode {
	return &table.LsNode{
		RouterID:  routerID,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{{Index: v4SidIndex}}},
			{Prefix: netip.MustParsePrefix("2001:db8::1/128"), SIDs: []table.PrefixSID{{Index: v6SidIndex}}},
		},
	}
}

func cspfInternalTestNodeWithoutSID(routerID string) *table.LsNode {
	return &table.LsNode{RouterID: routerID}
}

func cspfInternalTestConnect(local, remote *table.LsNode) {
	local.Links = append(local.Links, &table.LsLink{
		Local:   table.LinkEndpoint{Node: local, IPv4: cspfInternalTestLocalIPv4},
		Remote:  table.LinkEndpoint{Node: remote, IPv4: cspfInternalTestRemoteIPv4},
		Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)},
	})
}

func cspfInternalTestBuildTED(nodes ...*table.LsNode) *table.LsTED {
	m := make(map[string]*table.LsNode, len(nodes))
	for _, n := range nodes {
		m[n.RouterID] = n
	}

	return &table.LsTED{Nodes: m}
}

func TestCSPF_Errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		buildTED func() *table.LsTED
		src, dst string
		metric   table.MetricType
		wantErr  string
	}{
		{
			name: "requested metric is not defined on a traversed link",
			buildTED: func() *table.LsTED {
				a, b := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("B", 1)
				cspfInternalTestConnect(a, b)

				return cspfInternalTestBuildTED(a, b)
			},
			src: "A", dst: "B", metric: table.TEMetric,
			wantErr: "metric METRIC_TYPE_TE not defined",
		},
		{
			name: "source node has no Node SID",
			buildTED: func() *table.LsTED {
				a, b := cspfInternalTestNodeWithoutSID("A"), cspfInternalTestSRMPLSNode("B", 0)
				cspfInternalTestConnect(a, b)

				return cspfInternalTestBuildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric,
			wantErr: "node doesn't have a ipv4 Prefix-SID for algorithm 0",
		},
		{
			name: "a newly discovered neighbor has no Node SID",
			buildTED: func() *table.LsTED {
				a, b := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestNodeWithoutSID("B")
				cspfInternalTestConnect(a, b)

				return cspfInternalTestBuildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric,
			wantErr: "node doesn't have a ipv4 Prefix-SID for algorithm 0",
		},
		{
			name: "destination router is absent from the TED",
			buildTED: func() *table.LsTED {
				return cspfInternalTestBuildTED(cspfInternalTestSRMPLSNode("A", 0))
			},
			src: "A", dst: "Z", metric: table.IGPMetric,
			wantErr: "destination router Z not found in TED",
		},
		{
			name: "destination is unreachable from the source",
			buildTED: func() *table.LsTED {
				return cspfInternalTestBuildTED(cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("B", 1))
			},
			src: "A", dst: "B", metric: table.IGPMetric,
			wantErr: errNextNodeNotFound,
		},
		{
			name: "source router is absent from the TED",
			buildTED: func() *table.LsTED {
				return cspfInternalTestBuildTED(cspfInternalTestSRMPLSNode("A", 0))
			},
			src: "Z", dst: "A", metric: table.IGPMetric,
			wantErr: "source router Z not found in TED",
		},
		{
			name: "source router check takes priority when both endpoints are absent",
			buildTED: func() *table.LsTED {
				return cspfInternalTestBuildTED(cspfInternalTestSRMPLSNode("A", 0))
			},
			src: "Y", dst: "Z", metric: table.IGPMetric,
			wantErr: "source router Y not found in TED",
		},
		{
			name: "a router registered as a nil node is treated as absent from the TED",
			buildTED: func() *table.LsTED {
				return &table.LsTED{Nodes: map[string]*table.LsNode{"A": nil}}
			},
			src: "A", dst: "A", metric: table.IGPMetric,
			wantErr: "source router A not found in TED",
		},
		{
			name: "a dangling adjacency reached during exploration does not panic",
			buildTED: func() *table.LsTED {
				// GHOST is deliberately left out of ted.Nodes while remaining on the links,
				// simulating a TED inconsistency.
				a, ghost, d := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode(cspfInternalTestGhostRouterID, 1), cspfInternalTestSRMPLSNode("D", 3)
				cspfInternalTestConnect(a, ghost)
				cspfInternalTestConnect(ghost, d)

				return cspfInternalTestBuildTED(a, d)
			},
			src: "A", dst: "D", metric: table.IGPMetric,
			wantErr: errNextNodeNotFound,
		},
		{
			name: "a link with a nil remote node is skipped instead of panicking",
			buildTED: func() *table.LsTED {
				a, d := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("D", 3)
				a.Links = append(a.Links, &table.LsLink{Local: table.LinkEndpoint{Node: a}})

				return cspfInternalTestBuildTED(a, d)
			},
			src: "A", dst: "D", metric: table.IGPMetric,
			wantErr: errNextNodeNotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ted := tt.buildTED()
			got, err := testSPF(ted, tt.src, tt.dst, cspfInternalTestPlaneV4SRMPLS, tt.metric)
			assert.Nil(t, got)
			assert.EqualError(t, err, tt.wantErr)
		})
	}
}

func TestCSPF_TopologyLimitationClassification(t *testing.T) {
	t.Parallel()

	linear := func() *table.LsTED {
		a, b := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("B", 1)
		cspfInternalTestConnect(a, b)

		return cspfInternalTestBuildTED(a, b)
	}

	tests := []struct {
		name       string
		run        func() error
		wantReason string
	}{
		{"an unreachable destination", func() error {
			_, err := testSPF(cspfInternalTestBuildTED(cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("B", 1)), "A", "B", cspfInternalTestPlaneV4SRMPLS, table.IGPMetric)
			return err
		}, reasonDestinationUnreachable},
		{"a metric absent from a traversed link", func() error {
			_, err := testSPF(linear(), "A", "B", cspfInternalTestPlaneV4SRMPLS, table.TEMetric)
			return err
		}, reasonMetricNotCarried},
		{"a node without a Node SID", func() error {
			a, b := cspfInternalTestNodeWithoutSID("A"), cspfInternalTestSRMPLSNode("B", 0)
			cspfInternalTestConnect(a, b)
			_, err := testSPF(cspfInternalTestBuildTED(a, b), "A", "B", cspfInternalTestPlaneV4SRMPLS, table.IGPMetric)

			return err
		}, reasonTEDDataIncomplete},
		{"a scope address family absent from every link", func() error {
			// Both nodes have a viable IPv6 segment; only the link is IPv4-only,
			// isolating the edge filter from node-segment resolution.
			a := cspfInternalTestDualStackSRMPLSNode("A", 0, 10)
			b := cspfInternalTestDualStackSRMPLSNode("B", 1, 11)
			cspfInternalTestConnect(a, b)
			_, err := testSPF(cspfInternalTestBuildTED(a, b), "A", "B", cspfInternalTestPlaneV6SRMPLS, table.IGPMetric)

			return err
		}, reasonDestinationUnreachable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.run()
			require.Error(t, err)

			var topoLimit *TopologyLimitationError
			require.ErrorAs(t, err, &topoLimit)
			assert.Equal(t, tt.wantReason, topoLimit.Reason)
		})
	}
}

func TestUpdateNeighborCosts_UnknownCalcNode(t *testing.T) {
	t.Parallel()

	err := updateNeighborCosts("Z", map[string]*node{}, map[string]*table.LsNode{}, profile{plane: cspfInternalTestPlaneV4SRMPLS, metric: table.IGPMetric})
	assert.EqualError(t, err, "router Z not found in TED")
}

func TestLinkUsable(t *testing.T) {
	t.Parallel()

	a, b := cspfInternalTestSRMPLSNode("A", 0), cspfInternalTestSRMPLSNode("B", 1)

	tests := []struct {
		name  string
		link  *table.LsLink
		scope table.Plane
		want  bool
	}{
		{
			name:  "IPv4-only link is usable under an IPv4 scope",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a, IPv4: cspfInternalTestLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: cspfInternalTestRemoteIPv4}},
			scope: cspfInternalTestPlaneV4SRMPLS,
			want:  true,
		},
		{
			name:  "IPv4-only link is not usable under an IPv6 scope",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a, IPv4: cspfInternalTestLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: cspfInternalTestRemoteIPv4}},
			scope: cspfInternalTestPlaneV6SRMPLS,
			want:  false,
		},
		{
			name:  "IPv6-only link is usable under an IPv6 scope",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a, IPv6: cspfInternalTestLocalIPv6}, Remote: table.LinkEndpoint{Node: b, IPv6: cspfInternalTestRemoteIPv6}},
			scope: cspfInternalTestPlaneV6SRv6,
			want:  true,
		},
		{
			name:  "IPv6-only link is not usable under an IPv4 scope",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a, IPv6: cspfInternalTestLocalIPv6}, Remote: table.LinkEndpoint{Node: b, IPv6: cspfInternalTestRemoteIPv6}},
			scope: cspfInternalTestPlaneV4SRMPLS,
			want:  false,
		},
		{
			name: "a dual-stack link is usable under either scope",
			link: &table.LsLink{
				Local:  table.LinkEndpoint{Node: a, IPv4: cspfInternalTestLocalIPv4, IPv6: cspfInternalTestLocalIPv6},
				Remote: table.LinkEndpoint{Node: b, IPv4: cspfInternalTestRemoteIPv4, IPv6: cspfInternalTestRemoteIPv6},
			},
			scope: cspfInternalTestPlaneV6SRMPLS,
			want:  true,
		},
		{
			name:  "an address advertised on only one side is not usable in that family",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a, IPv4: cspfInternalTestLocalIPv4}, Remote: table.LinkEndpoint{Node: b}},
			scope: cspfInternalTestPlaneV4SRMPLS,
			want:  false,
		},
		{
			name:  "an unnumbered link with no address in either family is usable under any scope",
			link:  &table.LsLink{Local: table.LinkEndpoint{Node: a}, Remote: table.LinkEndpoint{Node: b}},
			scope: cspfInternalTestPlaneV6SRv6,
			want:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, linkUsable(&table.LsNode{Links: []*table.LsLink{tt.link}}, tt.link, tt.scope))
		})
	}
}

func TestBuildWaypointSegment(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		node           *table.LsNode
		explicitSID    string
		scope          table.Plane
		want           table.Segment
		wantErr        string
		wantTopoReason string
	}{
		{
			name:        "empty SID falls back to the node's default SR-MPLS segment",
			node:        cspfInternalTestSRMPLSNode("A", 0),
			explicitSID: "",
			scope:       cspfInternalTestPlaneV4SRMPLS,
			want:        cspfInternalTestMPLSSeg(0),
		},
		{
			name:        "empty SID falls back to the node's default SRv6 segment",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: "",
			scope:       cspfInternalTestPlaneV6SRv6,
			want:        cspfInternalTestSRv6DefaultSeg("2001:db8::a"),
		},
		{
			name:           "empty SID returns an error when the node has no Node SID",
			node:           cspfInternalTestNodeWithoutSID("A"),
			explicitSID:    "",
			scope:          cspfInternalTestPlaneV6SRv6,
			wantErr:        "node doesn't have a Node SID",
			wantTopoReason: reasonTEDDataIncomplete,
		},
		{
			name:        "explicit SID overrides the SID but keeps the node's SID structure",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: cspfInternalTestOverrideSID,
			scope:       cspfInternalTestPlaneV6SRv6,
			want: table.SegmentSRv6{
				Sid:       table.SRv6SID(netip.MustParseAddr(cspfInternalTestOverrideSID)),
				LocalAddr: netip.MustParseAddr("2001:db8::a"),
				Behavior:  table.BehaviorEND,
				Structure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
			},
		},
		{
			// RFC 8986: BehaviorUN indicates a uSID carrier and must set USid=true.
			name: "explicit SID on a uSID node sets the uSID flag",
			node: &table.LsNode{
				RouterID: "A",
				SRv6SIDs: []*table.LsSrv6SID{
					{
						Sids:             []string{"2001:db8::a"},
						EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorUN},
						SIDStructure:     &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16, LocalArg: 0},
					},
				},
			},
			explicitSID: cspfInternalTestOverrideSID,
			scope:       cspfInternalTestPlaneV6SRv6,
			want: table.SegmentSRv6{
				Sid:       table.SRv6SID(netip.MustParseAddr(cspfInternalTestOverrideSID)),
				LocalAddr: netip.MustParseAddr("2001:db8::a"),
				Behavior:  table.BehaviorUN,
				Structure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
				USid:      true,
			},
		},
		{
			name:        "invalid explicit SID returns a parse error under SRv6 scope",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: cspfInternalTestInvalidSID,
			scope:       cspfInternalTestPlaneV6SRv6,
			wantErr:     `invalid explicit SID "not-an-address": ParseAddr("not-an-address"): unable to parse IP`,
		},
		{
			name:        "explicit SID under SR-MPLS scope overrides the node's default label",
			node:        cspfInternalTestSRMPLSNode("A", 0),
			explicitSID: "20000",
			scope:       cspfInternalTestPlaneV4SRMPLS,
			want:        table.NewSegmentSRMPLS(20000),
		},
		{
			name:        "non-numeric explicit SID under SR-MPLS scope returns a parse error",
			node:        cspfInternalTestSRMPLSNode("A", 0),
			explicitSID: cspfInternalTestInvalidSID,
			scope:       cspfInternalTestPlaneV4SRMPLS,
			wantErr:     `invalid explicit SID "not-an-address": strconv.ParseUint: parsing "not-an-address": invalid syntax`,
		},
		{
			name:        "explicit SID exceeding the maximum SR-MPLS label is rejected",
			node:        cspfInternalTestSRMPLSNode("A", 0),
			explicitSID: "1048576",
			scope:       cspfInternalTestPlaneV4SRMPLS,
			wantErr:     `explicit SID "1048576" exceeds the maximum SR-MPLS label 1048575`,
		},
		{
			name:        "IPv4 explicit SID is rejected",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: "10.0.0.1",
			scope:       cspfInternalTestPlaneV6SRv6,
			wantErr:     `explicit SID "10.0.0.1" must be an IPv6 SRv6 SID`,
		},
		{
			name:        "IPv4-mapped explicit SID is rejected",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: "::ffff:10.0.0.1",
			scope:       cspfInternalTestPlaneV6SRv6,
			wantErr:     `explicit SID "::ffff:10.0.0.1" must be an IPv6 SRv6 SID`,
		},
		{
			name:        "explicit SID with an unspecified data plane is rejected",
			node:        cspfInternalTestSRv6Node(),
			explicitSID: cspfInternalTestOverrideSID,
			scope:       table.Plane{Family: table.AFIPv6},
			wantErr:     "data plane must be specified to build a waypoint segment",
		},
		{
			name:           "explicit SRv6 SID on a node without SRv6 SIDs is a topology limitation",
			node:           &table.LsNode{RouterID: "1.1.1.1"},
			explicitSID:    cspfInternalTestOverrideSID,
			scope:          cspfInternalTestPlaneV6SRv6,
			wantErr:        "no SRv6 SIDs available",
			wantTopoReason: reasonTEDDataIncomplete,
		},
		{
			name:        "empty SID on a non-participating Flex-Algo waypoint is rejected",
			node:        cspfInternalTestSRMPLSNode("A", 0),
			explicitSID: "",
			scope:       table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: 128},
			wantErr:     "waypoint router A does not participate in algorithm 128",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := buildWaypointSegment(tt.node, tt.explicitSID, tt.scope)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)

				if tt.wantTopoReason != "" {
					var topoErr *TopologyLimitationError
					require.ErrorAs(t, err, &topoErr)
					assert.Equal(t, tt.wantTopoReason, topoErr.Reason)
				} else {
					var inputErr *InvalidInputError
					require.ErrorAs(t, err, &inputErr)
				}

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestRemoveDuplicateFirst(t *testing.T) {
	t.Parallel()

	segX := table.NewSegmentSRMPLS(100)
	segY := table.NewSegmentSRMPLS(200)

	tests := []struct {
		name     string
		fullList []table.Segment
		section  []table.Segment
		want     []table.Segment
	}{
		{
			name:     "empty fullList leaves the section unchanged",
			fullList: nil,
			section:  []table.Segment{segX, segY},
			want:     []table.Segment{segX, segY},
		},
		{
			name:     "empty section stays empty",
			fullList: []table.Segment{segX},
			section:  []table.Segment{},
			want:     []table.Segment{},
		},
		{
			name:     "section's first segment duplicating fullList's last is dropped",
			fullList: []table.Segment{segX},
			section:  []table.Segment{table.NewSegmentSRMPLS(100), segY},
			want:     []table.Segment{segY},
		},
		{
			name:     "section's first segment differing from fullList's last is kept",
			fullList: []table.Segment{segX},
			section:  []table.Segment{segY},
			want:     []table.Segment{segY},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, removeDuplicateFirst(tt.fullList, tt.section))
		})
	}
}

func TestAppendIfNotDuplicate(t *testing.T) {
	t.Parallel()

	segX := table.NewSegmentSRMPLS(100)
	segY := table.NewSegmentSRMPLS(200)

	tests := []struct {
		name string
		list []table.Segment
		seg  table.Segment
		want []table.Segment
	}{
		{
			name: "appends to an empty list",
			list: nil,
			seg:  segX,
			want: []table.Segment{segX},
		},
		{
			name: "appends when different from the last segment",
			list: []table.Segment{segX},
			seg:  segY,
			want: []table.Segment{segX, segY},
		},
		{
			name: "skips when equal to the last segment",
			list: []table.Segment{segX},
			seg:  table.NewSegmentSRMPLS(100),
			want: []table.Segment{segX},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, appendIfNotDuplicate(tt.list, tt.seg))
		})
	}
}
