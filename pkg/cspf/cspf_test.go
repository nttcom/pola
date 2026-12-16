// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package cspf_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/cspf"
	"github.com/nttcom/pola/pkg/table"
)

const (
	testGhostRouterID = "GHOST"
	testInvalidSID    = "not-an-address"
	testOverrideSID   = "2001:db8::ffff"
)

var (
	scopeV4SRMPLS = table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS}
	scopeV6SRMPLS = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRMPLS}
	scopeV6SRv6   = table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6}
)

var (
	testLinkLocalIPv4  = netip.MustParseAddr("192.0.2.101")
	testLinkRemoteIPv4 = netip.MustParseAddr("192.0.2.102")
	testLinkLocalIPv6  = netip.MustParseAddr("2001:db8:f::1")
	testLinkRemoteIPv6 = netip.MustParseAddr("2001:db8:f::2")
)

func srMPLSNode(routerID string, sidIndex uint32) *table.LsNode {
	return &table.LsNode{
		RouterID:  routerID,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{{Index: sidIndex}}},
		},
	}
}

func srMPLSNodeV6(routerID string, sidIndex uint32) *table.LsNode {
	return &table.LsNode{
		RouterID:  routerID,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("2001:db8::1/128"), SIDs: []table.PrefixSID{{Index: sidIndex}}},
		},
	}
}

const dualStackLoopbackV6 = "2001:db8::1"

func dualStackNode(routerID string, v4SidIndex, v6SidIndex uint32, srv6Sid string) *table.LsNode {
	return &table.LsNode{
		RouterID:  routerID,
		SrgbBegin: 16000,
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{{Index: v4SidIndex}}},
			{Prefix: netip.MustParsePrefix(dualStackLoopbackV6 + "/128"), SIDs: []table.PrefixSID{{Index: v6SidIndex}}},
		},
		SRv6SIDs: []*table.LsSrv6SID{
			{
				Sids:             []string{srv6Sid},
				EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND},
				SIDStructure:     &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16, LocalArg: 0},
			},
		},
	}
}

func mplsSeg(sidIndex uint32) table.Segment {
	return table.NewSegmentSRMPLS(16000 + sidIndex)
}

func srv6Node(routerID, sid string) *table.LsNode {
	return &table.LsNode{
		RouterID: routerID,
		SRv6SIDs: []*table.LsSrv6SID{
			{
				Sids:             []string{sid},
				EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND},
				SIDStructure:     &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16, LocalArg: 0},
			},
		},
	}
}

func srv6DefaultSeg(sid string) table.SegmentSRv6 {
	return table.SegmentSRv6{
		Sid:       table.SRv6SID(netip.MustParseAddr(sid)),
		Behavior:  table.BehaviorEND,
		Structure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
	}
}

func dualStackSRv6Seg(sid string) table.SegmentSRv6 {
	seg := srv6DefaultSeg(sid)
	seg.LocalAddr = netip.MustParseAddr(dualStackLoopbackV6)

	return seg
}

func nodeWithoutSID(routerID string) *table.LsNode {
	return &table.LsNode{RouterID: routerID}
}

// connect is a single-cost alias for connectV4 where the address family
// and cost are irrelevant to the test.
func connect(local, remote *table.LsNode) {
	connectV4(local, remote, 1)
}

func connectV4(local, remote *table.LsNode, igpCost uint32) {
	local.Links = append(local.Links, &table.LsLink{
		Local:   table.LinkEndpoint{Node: local, IPv4: testLinkLocalIPv4},
		Remote:  table.LinkEndpoint{Node: remote, IPv4: testLinkRemoteIPv4},
		Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, igpCost)},
	})
}

func connectV6(local, remote *table.LsNode, igpCost uint32) {
	local.Links = append(local.Links, &table.LsLink{
		Local:   table.LinkEndpoint{Node: local, IPv6: testLinkLocalIPv6},
		Remote:  table.LinkEndpoint{Node: remote, IPv6: testLinkRemoteIPv6},
		Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, igpCost)},
	})
}

// connectMultiTopo creates an IPv4/IPv6 dual-stack LsLink for a single multi-topology ID.
func connectMultiTopo(local, remote *table.LsNode, mtID uint16, igpCost uint32) {
	local.Links = append(local.Links, &table.LsLink{
		Local:        table.LinkEndpoint{Node: local, IPv4: testLinkLocalIPv4, IPv6: testLinkLocalIPv6},
		Remote:       table.LinkEndpoint{Node: remote, IPv4: testLinkRemoteIPv4, IPv6: testLinkRemoteIPv6},
		Metrics:      []*table.Metric{table.NewMetric(table.IGPMetric, igpCost)},
		MultiTopoIDs: map[uint16]struct{}{mtID: {}},
	})
}

func buildTED(nodes ...*table.LsNode) *table.LsTED {
	m := make(map[string]*table.LsNode, len(nodes))
	for _, n := range nodes {
		m[n.RouterID] = n
	}

	return &table.LsTED{Nodes: m}
}

func TestCSPF_PathSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		buildTED func() *table.LsTED
		src, dst string
		metric   table.MetricType
		scope    table.Plane
		want     []table.Segment
	}{
		{
			name: "source equal to destination returns an empty segment list",
			buildTED: func() *table.LsTED {
				return buildTED(srMPLSNode("A", 0))
			},
			src: "A", dst: "A", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{},
		},
		{
			name: "IGP metric selects the lowest cumulative cost path over a longer detour",
			buildTED: func() *table.LsTED {
				a, b, c, d := srMPLSNode("A", 0), srMPLSNode("B", 1), srMPLSNode("C", 2), srMPLSNode("D", 3)
				connectV4(a, b, 1)
				connectV4(b, d, 1)
				connectV4(a, c, 3)
				connectV4(c, d, 1)

				return buildTED(a, b, c, d)
			},
			src: "A", dst: "D", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(1), mplsSeg(3)},
		},
		{
			name: "IGP metric prefers the cheaper multi-hop path over a costly shortcut",
			buildTED: func() *table.LsTED {
				a, b, e, f, d := srMPLSNode("A", 0), srMPLSNode("B", 1), srMPLSNode("E", 4), srMPLSNode("F", 5), srMPLSNode("D", 3)
				connectV4(a, b, 100)
				connectV4(b, d, 100)
				connectV4(a, e, 1)
				connectV4(e, f, 1)
				connectV4(f, d, 1)

				return buildTED(a, b, e, f, d)
			},
			src: "A", dst: "D", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(4), mplsSeg(5), mplsSeg(3)},
		},
		{
			name: "hopcount metric ignores link weights and picks the fewest hops",
			buildTED: func() *table.LsTED {
				a, b, e, f, d := srMPLSNode("A", 0), srMPLSNode("B", 1), srMPLSNode("E", 4), srMPLSNode("F", 5), srMPLSNode("D", 3)
				connectV4(a, b, 100)
				connectV4(b, d, 100)
				connectV4(a, e, 1)
				connectV4(e, f, 1)
				connectV4(f, d, 1)

				return buildTED(a, b, e, f, d)
			},
			src: "A", dst: "D", metric: table.HopcountMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(1), mplsSeg(3)},
		},
		{
			name: "a cheaper path to an already-discovered node replaces the recorded cost",
			buildTED: func() *table.LsTED {
				a, b, c, d := srMPLSNode("A", 0), srMPLSNode("B", 1), srMPLSNode("C", 2), srMPLSNode("D", 3)
				connectV4(a, b, 1)
				connectV4(a, c, 2)
				connectV4(b, d, 10)
				connectV4(c, d, 1)

				return buildTED(a, b, c, d)
			},
			src: "A", dst: "D", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(2), mplsSeg(3)},
		},
		{
			name: "a costlier path to an already-discovered node keeps the recorded cost",
			buildTED: func() *table.LsTED {
				a, b, c, d, e := srMPLSNode("A", 0), srMPLSNode("B", 1), srMPLSNode("C", 2), srMPLSNode("D", 3), srMPLSNode("E", 4)
				connectV4(a, b, 1)
				connectV4(a, c, 3)
				connectV4(b, d, 1)
				connectV4(c, d, 1)
				connectV4(d, e, 5)

				return buildTED(a, b, c, d, e)
			},
			src: "A", dst: "E", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(1), mplsSeg(3), mplsSeg(4)},
		},
		{
			name: "IPv6 SR-MPLS node segments are used end-to-end",
			buildTED: func() *table.LsTED {
				a, b := srMPLSNodeV6("A", 0), srMPLSNodeV6("B", 1)
				connectV6(a, b, 1)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRMPLS,
			want: []table.Segment{mplsSeg(1)},
		},
		{
			name: "SRv6 node segments are used end-to-end",
			buildTED: func() *table.LsTED {
				a, b := srv6Node("A", "2001:db8::a"), srv6Node("B", "2001:db8::b")
				connectV6(a, b, 1)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRv6,
			want: []table.Segment{srv6DefaultSeg("2001:db8::b")},
		},
		{
			name: "mixed SR-MPLS/SRv6 TED resolves SR-MPLS labels under an SR-MPLS scope",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				connectV6(a, b, 1)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRMPLS,
			want: []table.Segment{mplsSeg(11)},
		},
		{
			name: "mixed SR-MPLS/SRv6 TED resolves SRv6 SIDs under an SRv6 scope",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				connectV6(a, b, 1)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRv6,
			want: []table.Segment{dualStackSRv6Seg("2001:db8::b")},
		},
		{
			name: "dual-stack routers with per-family parallel links use the IPv4 label under an IPv4 scope",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				connectV4(a, b, 10)
				connectV6(a, b, 100)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(1)},
		},
		{
			name: "dual-stack routers with per-family parallel links use the IPv6 label under an IPv6 scope",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				connectV4(a, b, 10)
				connectV6(a, b, 100)

				return buildTED(a, b)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRMPLS,
			want: []table.Segment{mplsSeg(11)},
		},
		{
			name: "multi-topology per-family metrics are not conflated across parallel transit paths",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				p1 := dualStackNode("P1", 2, 12, "2001:db8::c") // true IPv4 cost 10
				p2 := dualStackNode("P2", 3, 13, "2001:db8::d") // true IPv4 cost 200, IPv6 cost 1

				connectMultiTopo(a, p1, 0, 10)
				connectMultiTopo(a, p1, 2, 500)
				connectMultiTopo(p1, b, 0, 10)
				connectMultiTopo(p1, b, 2, 500)

				connectMultiTopo(a, p2, 0, 200)
				connectMultiTopo(a, p2, 2, 1)
				connectMultiTopo(p2, b, 0, 200)
				connectMultiTopo(p2, b, 2, 1)

				return buildTED(a, b, p1, p2)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(2), mplsSeg(1)},
		},
		{
			name: "multi-topology per-family metrics are not conflated across parallel transit paths (IPv6)",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				p1 := dualStackNode("P1", 2, 12, "2001:db8::c") // true IPv4 cost 1, IPv6 cost 500
				p2 := dualStackNode("P2", 3, 13, "2001:db8::d") // true IPv6 cost 10

				connectMultiTopo(a, p1, 0, 1)
				connectMultiTopo(a, p1, 2, 500)
				connectMultiTopo(p1, b, 0, 1)
				connectMultiTopo(p1, b, 2, 500)

				connectMultiTopo(a, p2, 0, 500)
				connectMultiTopo(a, p2, 2, 10)
				connectMultiTopo(p2, b, 0, 500)
				connectMultiTopo(p2, b, 2, 10)

				return buildTED(a, b, p1, p2)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRMPLS,
			want: []table.Segment{mplsSeg(13), mplsSeg(11)},
		},
		{
			name: "an IPv6 scope never selects a cheaper IPv4-only edge",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				c := srMPLSNodeV6("C", 12)

				connectV4(a, b, 1)
				connectV6(a, c, 5)
				connectV6(c, b, 5)

				return buildTED(a, b, c)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV6SRMPLS,
			want: []table.Segment{mplsSeg(12), mplsSeg(11)},
		},
		{
			name: "an IPv4 scope on the same mixed topology takes the direct IPv4 edge",
			buildTED: func() *table.LsTED {
				a := dualStackNode("A", 0, 10, "2001:db8::a")
				b := dualStackNode("B", 1, 11, "2001:db8::b")
				c := srMPLSNodeV6("C", 12)

				connectV4(a, b, 1)
				connectV6(a, c, 5)
				connectV6(c, b, 5)

				return buildTED(a, b, c)
			},
			src: "A", dst: "B", metric: table.IGPMetric, scope: scopeV4SRMPLS,
			want: []table.Segment{mplsSeg(1)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ted := tt.buildTED()
			got, err := cspf.Compute(ted, cspf.Request{Src: tt.src, Dst: tt.dst, Plane: tt.scope, Metric: tt.metric})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCSPF_PlaneScopingUnreachable(t *testing.T) {
	t.Parallel()

	a := dualStackNode("A", 0, 10, "2001:db8::a")
	b := srMPLSNode("B", 1) // IPv4-only node
	connectV4(a, b, 1)
	ted := buildTED(a, b)

	got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: scopeV6SRMPLS, Metric: table.IGPMetric})
	assert.Nil(t, got)
	require.Error(t, err)

	var topoErr *cspf.TopologyLimitationError
	require.ErrorAs(t, err, &topoErr)
	assert.Equal(t, "DESTINATION_UNREACHABLE", topoErr.Reason)
}

func TestCSPF_EndpointFamilyIndependentOfUnderlay(t *testing.T) {
	t.Parallel()

	dualStackLinked := func() (*table.LsNode, *table.LsTED) {
		a := dualStackNode("A", 0, 10, "2001:db8::a")
		b := dualStackNode("B", 1, 11, "2001:db8::b")
		connectV4(a, b, 1)
		connectV6(a, b, 1)

		return b, buildTED(a, b)
	}

	t.Run("I8: IPv4 endpoint over an IPv6 SR-MPLS underlay", func(t *testing.T) {
		t.Parallel()

		b, ted := dualStackLinked()
		segs, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: scopeV6SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(11)}, segs)

		endpoint, err := b.LoopbackAddr(table.AFIPv4)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("192.0.2.1"), endpoint)
	})

	t.Run("I9: IPv6 endpoint over an IPv4 SR-MPLS underlay", func(t *testing.T) {
		t.Parallel()

		b, ted := dualStackLinked()
		segs, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(1)}, segs)

		endpoint, err := b.LoopbackAddr(table.AFIPv6)
		require.NoError(t, err)
		assert.Equal(t, netip.MustParseAddr("2001:db8::1"), endpoint)
	})
}

func TestCSPF_MetricValidation(t *testing.T) {
	t.Parallel()

	linked := func() *table.LsTED {
		a, b := srMPLSNode("A", 0), srMPLSNode("B", 1)
		connect(a, b)

		return buildTED(a, b)
	}

	t.Run("an unrecognized metric type is rejected", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.MetricType(99)})
		assert.EqualError(t, err, "unsupported metric type 99")
	})

	t.Run("the unspecified metric is rejected", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.UnspecifiedMetric})
		assert.EqualError(t, err, "metric type must be specified for path computation")
	})

	t.Run("an unrecognized metric is rejected even when source equals destination", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "A", Plane: scopeV4SRMPLS, Metric: table.MetricType(99)})
		assert.EqualError(t, err, "unsupported metric type 99")
	})

	t.Run("loose source routing rejects the metric before checking waypoints", func(t *testing.T) {
		t.Parallel()

		waypoints := []table.Waypoint{{RouterID: testGhostRouterID}}
		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.MetricType(99)})
		assert.EqualError(t, err, "unsupported metric type 99")
	})

	t.Run("a nil TED is reported before the metric", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(nil, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.MetricType(99)})
		assert.EqualError(t, err, "ted is nil")
	})
}

func TestCSPF_ScopeValidation(t *testing.T) {
	t.Parallel()

	linked := func() *table.LsTED {
		a, b := srMPLSNode("A", 0), srMPLSNode("B", 1)
		connect(a, b)

		return buildTED(a, b)
	}

	t.Run("an unspecified plane is rejected by CSPF", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Plane: table.Plane{}, Metric: table.IGPMetric})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid plane")

		var invalidInput *cspf.InvalidInputError
		require.ErrorAs(t, err, &invalidInput)
	})

	t.Run("an unspecified plane is rejected by WithLooseSourceRouting", func(t *testing.T) {
		t.Parallel()

		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Plane: table.Plane{}, Metric: table.IGPMetric})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid plane")
	})

	t.Run("SRv6 over IPv4 is rejected", func(t *testing.T) {
		t.Parallel()

		invalidScope := table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRv6}
		_, err := cspf.Compute(linked(), cspf.Request{Src: "A", Dst: "B", Plane: invalidScope, Metric: table.IGPMetric})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid plane")
	})
}

func TestCSPF_InvalidInputClassification(t *testing.T) {
	t.Parallel()

	linear := func() *table.LsTED {
		a, b := srMPLSNode("A", 0), srMPLSNode("B", 1)
		connect(a, b)

		return buildTED(a, b)
	}

	tests := []struct {
		name        string
		run         func() error
		wantInvalid bool
	}{
		{"unknown source router is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "Z", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, true},
		{"unknown destination router is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "Z", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, true},
		{"unknown waypoint is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "B", Waypoints: []table.Waypoint{{RouterID: "Z"}}, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, true},
		{"malformed explicit waypoint SID is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "B", Waypoints: []table.Waypoint{{RouterID: "B", SID: testInvalidSID}}, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, true},
		{"unusable metric is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.UnspecifiedMetric})
			return err
		}, true},
		{"an invalid scope is caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "B", Plane: table.Plane{}, Metric: table.IGPMetric})
			return err
		}, true},
		{"an unreachable destination is not caller input", func() error {
			_, err := cspf.Compute(buildTED(srMPLSNode("A", 0), srMPLSNode("B", 1)), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, false},
		{"a metric absent from a traversed link is not caller input", func() error {
			_, err := cspf.Compute(linear(), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.TEMetric})
			return err
		}, false},
		{"a node without a Node SID is not caller input", func() error {
			a, b := nodeWithoutSID("A"), srMPLSNode("B", 0)
			connect(a, b)
			_, err := cspf.Compute(buildTED(a, b), cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})

			return err
		}, false},
		{"a nil TED is not classified as caller input", func() error {
			_, err := cspf.Compute(nil, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
			return err
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.run()
			require.Error(t, err)

			var invalidInput *cspf.InvalidInputError
			assert.Equal(t, tt.wantInvalid, errors.As(err, &invalidInput))
		})
	}
}

func TestCSPF_NilTED(t *testing.T) {
	t.Parallel()

	_, err := cspf.Compute(nil, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
	require.EqualError(t, err, "ted is nil")

	_, err = cspf.Compute(nil, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
	assert.EqualError(t, err, "ted is nil")
}

func TestInvalidInputError_Unwrap(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("sentinel")
	err := &cspf.InvalidInputError{Err: sentinel}

	assert.Same(t, sentinel, errors.Unwrap(err))
	assert.ErrorIs(t, err, sentinel)
}

func TestTopologyLimitationError_Unwrap(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("sentinel")
	err := &cspf.TopologyLimitationError{Err: sentinel}

	assert.Same(t, sentinel, errors.Unwrap(err))
	assert.ErrorIs(t, err, sentinel)
}

func TestWithLooseSourceRouting(t *testing.T) {
	t.Parallel()

	linearChain := func() *table.LsTED {
		s, w1, m, w2, d := srMPLSNode("S", 0), srMPLSNode("W1", 1), srMPLSNode("M", 2), srMPLSNode("W2", 3), srMPLSNode("D", 4)
		connect(s, w1)
		connect(w1, m)
		connect(m, w2)
		connect(w2, d)

		return buildTED(s, w1, m, w2, d)
	}
	fullChainSegs := []table.Segment{mplsSeg(1), mplsSeg(2), mplsSeg(3), mplsSeg(4)}

	t.Run("no waypoints behaves like a direct CSPF call", func(t *testing.T) {
		t.Parallel()

		got, err := cspf.Compute(linearChain(), cspf.Request{Src: "S", Dst: "D", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, fullChainSegs, got)
	})

	t.Run("a waypoint already on the shortest path does not duplicate its segment", func(t *testing.T) {
		t.Parallel()

		waypoints := []table.Waypoint{{RouterID: "W1"}}
		got, err := cspf.Compute(linearChain(), cspf.Request{Src: "S", Dst: "D", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, fullChainSegs, got)
	})

	t.Run("multiple ordered waypoints route through each waypoint in sequence", func(t *testing.T) {
		t.Parallel()

		waypoints := []table.Waypoint{{RouterID: "W1"}, {RouterID: "W2"}}
		got, err := cspf.Compute(linearChain(), cspf.Request{Src: "S", Dst: "D", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, fullChainSegs, got)
	})

	t.Run("an explicit SRv6 waypoint SID replaces the waypoint's node segment", func(t *testing.T) {
		t.Parallel()

		s2, w, d2 := srv6Node("S2", "2001:db8::1"), srv6Node("W", "2001:db8::2"), srv6Node("D2", "2001:db8::3")
		w.Prefixes = []*table.LsPrefix{{Prefix: netip.MustParsePrefix("2001:db8:ff::2/128")}}
		connectV6(s2, w, 1)
		connectV6(w, d2, 1)
		ted := buildTED(s2, w, d2)

		waypoints := []table.Waypoint{{RouterID: "W", SID: "2001:db8::2ff"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S2", Dst: "D2", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
		require.NoError(t, err)

		want := []table.Segment{
			table.SegmentSRv6{
				Sid:       table.SRv6SID(netip.MustParseAddr("2001:db8::2ff")),
				LocalAddr: netip.MustParseAddr("2001:db8:ff::2"),
				Behavior:  table.BehaviorOpaque,
			},
			srv6DefaultSeg("2001:db8::3"),
		}
		assert.Equal(t, want, got)
	})

	t.Run("an End.X waypoint SID continues the path from the adjacency's neighbor", func(t *testing.T) {
		t.Parallel()

		s4, w4, n4, d4 := srv6Node("S4", "2001:db8:1::"), srv6Node("W4", "2001:db8:2::"), srv6Node("N4", "2001:db8:3::"), srv6Node("D4", "2001:db8:4::")
		connectV6(s4, w4, 1)
		connectV6(w4, n4, 1)
		connectV6(n4, d4, 1)

		w4.Links[0].Srv6EndXSIDs = []*table.Srv6EndXSID{
			{Sids: []string{"2001:db8:2:e::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorENDX}},
		}
		ted := buildTED(s4, w4, n4, d4)

		waypoints := []table.Waypoint{{RouterID: "W4", SID: "2001:db8:2:e::"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S4", Dst: "D4", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{
			table.SegmentSRv6{
				Sid:        table.SRv6SID(netip.MustParseAddr("2001:db8:2:e::")),
				LocalAddr:  testLinkLocalIPv6,
				RemoteAddr: testLinkRemoteIPv6,
				Behavior:   table.BehaviorENDX,
			},
			srv6DefaultSeg("2001:db8:4::"),
		}, got)
	})

	t.Run("an SRv6 node segment is the End SID whatever the advertisement order", func(t *testing.T) {
		t.Parallel()

		s3, w3, d3 := srv6Node("S3", "2001:db8:1::"), srv6Node("W3", "2001:db8:2::"), srv6Node("D3", "2001:db8:3::")
		service := func(sid string) *table.LsSrv6SID {
			return &table.LsSrv6SID{
				Sids:             []string{sid},
				EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorOpaque},
				SIDStructure:     &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
			}
		}
		w3.SRv6SIDs = append([]*table.LsSrv6SID{service("2001:db8:2:d::"), service("2001:db8:2:b::")}, w3.SRv6SIDs...)
		connectV6(s3, w3, 1)
		connectV6(w3, d3, 1)
		ted := buildTED(s3, w3, d3)

		got, err := cspf.Compute(ted, cspf.Request{Src: "S3", Dst: "D3", Plane: scopeV6SRv6, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{srv6DefaultSeg("2001:db8:2::"), srv6DefaultSeg("2001:db8:3::")}, got)

		waypoints := []table.Waypoint{{RouterID: "W3", SID: "2001:db8:2:b::"}}
		got, err = cspf.Compute(ted, cspf.Request{Src: "S3", Dst: "D3", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{
			table.SegmentSRv6{
				Sid:       table.SRv6SID(netip.MustParseAddr("2001:db8:2:b::")),
				Behavior:  table.BehaviorOpaque,
				Structure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16},
			},
			srv6DefaultSeg("2001:db8:3::"),
		}, got)
	})

	t.Run("an explicit SR-MPLS waypoint SID that differs from the node's default is kept as a separate segment", func(t *testing.T) {
		t.Parallel()

		s5, w5, d5 := srMPLSNode("S5", 0), srMPLSNode("W5", 1), srMPLSNode("D5", 2)
		connect(s5, w5)
		connect(w5, d5)
		ted := buildTED(s5, w5, d5)

		waypoints := []table.Waypoint{{RouterID: "W5", SID: "20000"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S5", Dst: "D5", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)

		want := []table.Segment{
			mplsSeg(1),
			table.NewSegmentSRMPLS(20000),
			mplsSeg(2),
		}
		assert.Equal(t, want, got)
	})

	t.Run("an Adj-SID waypoint label continues the path from the adjacency's neighbor", func(t *testing.T) {
		t.Parallel()

		s6, w6, n6, d6 := srMPLSNode("S6", 0), srMPLSNode("W6", 1), srMPLSNode("N6", 2), srMPLSNode("D6", 3)
		connect(s6, w6)
		connect(w6, n6)
		connect(n6, d6)

		w6.Links[0].AdjSids = []table.AdjSID{{Family: table.AFIPv4, Sid: 24001}}
		ted := buildTED(s6, w6, n6, d6)

		waypoints := []table.Waypoint{{RouterID: "W6", SID: "24001"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S6", Dst: "D6", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(1), table.NewSegmentSRMPLS(24001), mplsSeg(3)}, got)
	})

	t.Run("a node segment sharing its label with the preceding Adj-SID is kept", func(t *testing.T) {
		t.Parallel()

		// D's Prefix-SID shares W's Adj-SID label (24001), but its node segment
		// is still required to reach D from N.
		s7, w7, n7, d7 := srMPLSNode("S7", 0), srMPLSNode("W7", 1), srMPLSNode("N7", 2), srMPLSNode("D7", 8001)
		connect(s7, w7)
		connect(w7, n7)
		connect(n7, d7)

		w7.Links[0].AdjSids = []table.AdjSID{{Family: table.AFIPv4, Sid: 24001}}
		ted := buildTED(s7, w7, n7, d7)

		waypoints := []table.Waypoint{{RouterID: "W7", SID: "24001"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S7", Dst: "D7", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(1), table.NewSegmentSRMPLS(24001), table.NewSegmentSRMPLS(24001)}, got)
	})

	t.Run("a default-algorithm Prefix-SID waypoint rejects a non-IGP metric", func(t *testing.T) {
		t.Parallel()

		s9, o9, d9 := srMPLSNode("S9", 0), srMPLSNode("O9", 1), srMPLSNode("D9", 2)
		connect(s9, o9)
		connect(o9, d9)
		ted := buildTED(s9, o9, d9)

		waypoints := []table.Waypoint{{RouterID: "O9", SID: "16002"}}
		_, err := cspf.Compute(ted, cspf.Request{Src: "S9", Dst: "D9", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.HopcountMetric})
		require.ErrorContains(t, err, "explicit Prefix-SID label 16002 follows the IGP metric")
	})

	t.Run("a repeated waypoint keeps its SRv6 End.X SID for every visit", func(t *testing.T) {
		t.Parallel()

		const endX = "2001:db8:1:e::"

		s8, w8, n8 := srv6Node("S8", "2001:db8:8::"), srv6Node("W8", "2001:db8:1::"), srv6Node("N8", "2001:db8:2::")
		connectV6(s8, w8, 1)
		connectV6(w8, n8, 1)
		connectV6(n8, w8, 1)

		w8.Links[0].Srv6EndXSIDs = []*table.Srv6EndXSID{
			{Sids: []string{endX}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorENDX}},
		}
		ted := buildTED(s8, w8, n8)

		waypoints := []table.Waypoint{{RouterID: "W8", SID: endX}, {RouterID: "W8", SID: endX}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S8", Dst: "N8", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, got[0], got[1])
		assert.NotEqual(t, got[1], got[2])
	})

	t.Run("a leg computation failure is wrapped with the router pair", func(t *testing.T) {
		t.Parallel()

		ted := buildTED(srMPLSNode("S3", 0))
		got, err := cspf.Compute(ted, cspf.Request{Src: "S3", Dst: "D3", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "CSPF failed between S3 and D3")
	})

	t.Run("an unreachable waypoint fails its section with the router pair", func(t *testing.T) {
		t.Parallel()

		s6, d6, w6 := srMPLSNode("S6", 0), srMPLSNode("D6", 1), srMPLSNode("W6", 2)
		connect(s6, d6)
		ted := buildTED(s6, d6, w6)

		waypoints := []table.Waypoint{{RouterID: "W6"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S6", Dst: "D6", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "CSPF failed between S6 and W6")
	})

	t.Run("a waypoint absent from the TED node map is rejected before any section is computed", func(t *testing.T) {
		t.Parallel()
		// Intentionally leaves GHOST out of ted.Nodes while keeping it on the link.
		s4 := srMPLSNode("S4", 0)
		ghost := srMPLSNode(testGhostRouterID, 1)
		connect(s4, ghost)
		ted := buildTED(s4)

		waypoints := []table.Waypoint{{RouterID: testGhostRouterID}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S4", Dst: testGhostRouterID, Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "waypoint router GHOST not found in TED")
	})

	t.Run("an unknown waypoint is rejected even when the destination is reachable", func(t *testing.T) {
		t.Parallel()

		waypoints := []table.Waypoint{{RouterID: testGhostRouterID}}
		got, err := cspf.Compute(linearChain(), cspf.Request{Src: "S", Dst: "D", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "waypoint router GHOST not found in TED")
	})

	t.Run("an invalid explicit waypoint SID is wrapped with the router", func(t *testing.T) {
		t.Parallel()

		waypoints := []table.Waypoint{{RouterID: "W1", SID: testInvalidSID}}
		got, err := cspf.Compute(linearChain(), cspf.Request{Src: "S", Dst: "D", Waypoints: waypoints, Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to build segment for waypoint W1")
	})

	t.Run("a pinned End.X waypoint that lands on a destination without an SRv6 SID fails", func(t *testing.T) {
		t.Parallel()

		// W's End.X SID reaches D directly, but D has no End SID to terminate the path.
		s, w, d := srv6Node("S", "2001:db8:1::"), srv6Node("W", "2001:db8:2::"), nodeWithoutSID("D")
		connectV6(s, w, 1)
		connectV6(w, d, 1)
		w.Links[0].Srv6EndXSIDs = []*table.Srv6EndXSID{
			{Sids: []string{"2001:db8:2:e::"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorENDX}},
		}
		ted := buildTED(s, w, d)

		waypoints := []table.Waypoint{{RouterID: "W", SID: "2001:db8:2:e::"}}
		got, err := cspf.Compute(ted, cspf.Request{Src: "S", Dst: "D", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
		assert.Nil(t, got)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "CSPF failed between D and D")
		assert.Contains(t, err.Error(), "node doesn't have a Node SID")
	})
}

func TestWithLooseSourceRouting_PlaneScoping(t *testing.T) {
	t.Parallel()

	a := dualStackNode("A", 0, 10, "2001:db8::a")
	b := dualStackNode("B", 1, 11, "2001:db8::b")
	w := srv6Node("W", "2001:db8::9")

	connectV4(a, b, 1)
	connectV6(a, w, 5)
	connectV6(w, b, 5)
	ted := buildTED(a, b, w)

	waypoints := []table.Waypoint{{RouterID: "W"}}
	got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Waypoints: waypoints, Plane: scopeV6SRv6, Metric: table.IGPMetric})
	require.NoError(t, err)

	want := []table.Segment{
		srv6DefaultSeg("2001:db8::9"),
		dualStackSRv6Seg("2001:db8::b"),
	}
	assert.Equal(t, want, got)
}

func flexAlgoFAD(metricType uint8) *table.FlexAlgoDefinition {
	return &table.FlexAlgoDefinition{Algorithm: flexAlgo128, MetricType: metricType, MetricTypeKnown: true, Priority: 100}
}

// flexAlgoSRMPLSNode advertises algorithm 0 and Flex-Algo Prefix-SIDs.
func flexAlgoSRMPLSNode(routerID string, algo0Index, flexIndex uint32, fad *table.FlexAlgoDefinition) *table.LsNode {
	node := &table.LsNode{
		RouterID:     routerID,
		SrgbBegin:    16000,
		SRAlgorithms: []table.Algorithm{table.AlgorithmSPF, flexAlgo128},
		Prefixes: []*table.LsPrefix{
			{Prefix: netip.MustParsePrefix("192.0.2.1/32"), SIDs: []table.PrefixSID{
				{Algorithm: table.AlgorithmSPF, Index: algo0Index},
				{Algorithm: flexAlgo128, Index: flexIndex},
			}},
		},
	}
	if fad != nil {
		node.FlexAlgoDefs = map[table.Algorithm]*table.FlexAlgoDefinition{flexAlgo128: fad}
	}

	return node
}

func nonParticipatingSRMPLSNode(routerID string, sidIndex uint32) *table.LsNode {
	return srMPLSNode(routerID, sidIndex)
}

const flexAlgo128 = table.Algorithm(128)

func TestCompute_FlexAlgo(t *testing.T) {
	t.Parallel()

	planeFlexAlgo := table.Plane{Family: table.AFIPv4, DataPlane: table.DPSRMPLS, Algorithm: flexAlgo128}

	t.Run("FAD not found is a topology limitation", func(t *testing.T) {
		t.Parallel()

		a := flexAlgoSRMPLSNode("A", 0, 10, nil)
		b := flexAlgoSRMPLSNode("B", 1, 11, nil)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_DEFINITION_NOT_FOUND", topoErr.Reason)
	})

	t.Run("an unsupported FAD calculation type is a topology limitation", func(t *testing.T) {
		t.Parallel()

		fad := &table.FlexAlgoDefinition{Algorithm: flexAlgo128, CalcType: 1, MetricTypeKnown: true, Priority: 100}
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_UNSUPPORTED", topoErr.Reason)
	})

	t.Run("a participating destination without a Node SID for the algorithm is a topology limitation", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := &table.LsNode{
			RouterID:     "B",
			SrgbBegin:    16000,
			SRAlgorithms: []table.Algorithm{flexAlgo128},
			Prefixes: []*table.LsPrefix{
				{Prefix: netip.MustParsePrefix("192.0.2.2/32"), SIDs: []table.PrefixSID{{Algorithm: table.AlgorithmSPF, Index: 1}}},
			},
			FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{flexAlgo128: fad},
		}
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "TED_DATA_INCOMPLETE", topoErr.Reason, "B participates in the algorithm but advertises no Prefix-SID for it")
	})

	t.Run("specifying a metric together with a Flex-Algo is rejected", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo, Metric: table.IGPMetric})
		require.Error(t, err)

		var invalidInput *cspf.InvalidInputError
		require.ErrorAs(t, err, &invalidInput)
	})

	t.Run("FAD Metric-Type 1 uses the minimum link delay", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(1)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		c := flexAlgoSRMPLSNode("C", 2, 12, nil)
		a.Links = append(a.Links,
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(table.LinkAttributes{MinDelay: new(uint32(100))}),
			},
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: c, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 100)}, ASLA: flexASLA(table.LinkAttributes{MinDelay: new(uint32(1))}),
			},
		)
		c.Links = append(c.Links, &table.LsLink{
			Local: table.LinkEndpoint{Node: c, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
			Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 100)}, ASLA: flexASLA(table.LinkAttributes{MinDelay: new(uint32(1))}),
		})
		ted := buildTED(a, b, c)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(12), mplsSeg(11)}, got, "min-delay metric must prefer the lower-delay detour via C")
	})

	t.Run("exclude-any affinity reroutes around a tagged link", func(t *testing.T) {
		t.Parallel()

		fad := &table.FlexAlgoDefinition{Algorithm: flexAlgo128, MetricTypeKnown: true, Priority: 100, ExcludeAny: table.Affinity{0b0001}}
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		c := flexAlgoSRMPLSNode("C", 2, 12, nil)

		a.Links = append(a.Links,
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(table.LinkAttributes{Affinity: table.Affinity{0b0001}}),
			},
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: c, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)},
			},
		)
		c.Links = append(c.Links, &table.LsLink{
			Local: table.LinkEndpoint{Node: c, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
			Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)},
		})
		ted := buildTED(a, b, c)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(12), mplsSeg(11)}, got, "the tagged direct link must be excluded")
	})

	t.Run("exclude-SRLG reroutes around a tagged link", func(t *testing.T) {
		t.Parallel()

		fad := &table.FlexAlgoDefinition{Algorithm: flexAlgo128, MetricTypeKnown: true, Priority: 100, ExcludeSRLG: []uint32{5}}
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		c := flexAlgoSRMPLSNode("C", 2, 12, nil)

		a.Links = append(a.Links,
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(table.LinkAttributes{SRLGs: []uint32{5}}),
			},
			&table.LsLink{
				Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: c, IPv4: testLinkRemoteIPv4},
				Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)},
			},
		)
		c.Links = append(c.Links, &table.LsLink{
			Local: table.LinkEndpoint{Node: c, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
			Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)},
		})
		ted := buildTED(a, b, c)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(12), mplsSeg(11)}, got, "the SRLG-tagged direct link must be excluded")
	})

	t.Run("legacy top-level attributes do not constrain Flex-Algo", func(t *testing.T) {
		t.Parallel()

		fad := &table.FlexAlgoDefinition{Algorithm: flexAlgo128, MetricTypeKnown: true, Priority: 100, ExcludeAny: table.Affinity{0b0001}, ExcludeSRLG: []uint32{5}}
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		a.Links = append(a.Links, &table.LsLink{
			Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
			Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, AdminGroup: 0b0001, SRLGs: []uint32{5},
		})
		ted := buildTED(a, b)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(11)}, got)
	})

	t.Run("a link with a malformed ASLA is pruned", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		a.Links = append(a.Links, &table.LsLink{
			Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
			Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLAMalformed: true,
		})
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)
	})

	t.Run("a link missing the FAD metric is pruned and no path is a topology limitation", func(t *testing.T) {
		t.Parallel()

		for name, tc := range map[string]struct {
			metricType uint8
			attrs      table.LinkAttributes
			metrics    []*table.Metric
		}{
			"min-delay":  {metricType: 1, metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1), table.NewMetric(table.MinDelayMetric, 1)}},
			"TE metric":  {metricType: 2, attrs: table.LinkAttributes{MinDelay: new(uint32(1))}, metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1), table.NewMetric(table.TEMetric, 1)}},
			"IGP metric": {metricType: 0, metrics: nil},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				fad := flexAlgoFAD(tc.metricType)
				a := flexAlgoSRMPLSNode("A", 0, 10, fad)
				b := flexAlgoSRMPLSNode("B", 1, 11, fad)
				a.Links = append(a.Links, &table.LsLink{
					Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
					Metrics: tc.metrics, ASLA: flexASLA(tc.attrs),
				})
				ted := buildTED(a, b)

				_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
				require.Error(t, err)

				var topoErr *cspf.TopologyLimitationError
				require.ErrorAs(t, err, &topoErr)
				assert.Equal(t, "DESTINATION_UNREACHABLE", topoErr.Reason)
			})
		}
	})

	t.Run("a link missing the FAD metric is pruned and an alternate path is used", func(t *testing.T) {
		t.Parallel()

		for name, tc := range map[string]struct {
			metricType uint8
			with       table.LinkAttributes
		}{
			"min-delay": {metricType: 1, with: table.LinkAttributes{MinDelay: new(uint32(50))}},
			"TE metric": {metricType: 2, with: table.LinkAttributes{TEMetric: new(uint32(50))}},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				fad := flexAlgoFAD(tc.metricType)
				a := flexAlgoSRMPLSNode("A", 0, 10, fad)
				b := flexAlgoSRMPLSNode("B", 1, 11, fad)
				c := flexAlgoSRMPLSNode("C", 2, 12, fad)
				// The direct link has no ASLA metric for the FAD's Metric-Type, so it
				// is excluded despite having the lowest IGP metric.
				a.Links = append(a.Links,
					&table.LsLink{
						Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
						Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(table.LinkAttributes{}),
					},
					&table.LsLink{
						Local: table.LinkEndpoint{Node: a, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: c, IPv4: testLinkRemoteIPv4},
						Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(tc.with),
					},
				)
				c.Links = append(c.Links, &table.LsLink{
					Local: table.LinkEndpoint{Node: c, IPv4: testLinkLocalIPv4}, Remote: table.LinkEndpoint{Node: b, IPv4: testLinkRemoteIPv4},
					Metrics: []*table.Metric{table.NewMetric(table.IGPMetric, 1)}, ASLA: flexASLA(tc.with),
				})
				ted := buildTED(a, b, c)

				got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
				require.NoError(t, err)
				assert.Equal(t, []table.Segment{mplsSeg(12), mplsSeg(11)}, got)
			})
		}
	})

	t.Run("a non-participating transit node is silently pruned", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		mid := nonParticipatingSRMPLSNode("MID", 2) // does not advertise algorithm 128
		connectV4(a, mid, 1)
		connectV4(mid, b, 1)
		ted := buildTED(a, b, mid)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "DESTINATION_UNREACHABLE", topoErr.Reason, "the only path runs through a pruned node")
	})

	t.Run("a participating transit node without a SID for the algorithm is pruned", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		// MID advertises SR-Algorithm 128 but has no Prefix-SID for it.
		mid := srMPLSNode("MID", 2)
		mid.SRAlgorithms = []table.Algorithm{table.AlgorithmSPF, flexAlgo128}
		alt := flexAlgoSRMPLSNode("ALT", 3, 13, fad)

		t.Run("an alternate path is selected", func(t *testing.T) {
			t.Parallel()

			aa, bb, m, al := cloneNode(a), cloneNode(b), cloneNode(mid), cloneNode(alt)
			connectV4(aa, m, 1)
			connectV4(m, bb, 1)
			connectV4(aa, al, 10)
			connectV4(al, bb, 10)

			got, err := cspf.Compute(buildTED(aa, bb, m, al), cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
			require.NoError(t, err)
			assert.Equal(t, []table.Segment{mplsSeg(13), mplsSeg(11)}, got, "the cheaper path through MID must be pruned")
		})

		t.Run("the destination is unreachable without one", func(t *testing.T) {
			t.Parallel()

			aa, bb, m := cloneNode(a), cloneNode(b), cloneNode(mid)
			connectV4(aa, m, 1)
			connectV4(m, bb, 1)

			_, err := cspf.Compute(buildTED(aa, bb, m), cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})

			var topoErr *cspf.TopologyLimitationError
			require.ErrorAs(t, err, &topoErr)
			assert.Equal(t, "DESTINATION_UNREACHABLE", topoErr.Reason)
		})
	})

	t.Run("a FAD with unsupported content is a topology limitation", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		fad.Unsupported = []string{"unknown FAD sub-TLV 1999"}
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)

		_, err := cspf.Compute(buildTED(a, b), cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_UNSUPPORTED", topoErr.Reason)
		assert.Contains(t, err.Error(), "unknown FAD sub-TLV 1999")
	})

	t.Run("an unsupported winning FAD is rejected without falling back to a lower-priority FAD", func(t *testing.T) {
		t.Parallel()

		winner := flexAlgoFAD(0)
		winner.Priority = 200
		winner.Unsupported = []string{"2 FAD TLVs for the algorithm; the definition cannot be reconstructed from BGP-LS"}

		fallback := flexAlgoFAD(0)
		fallback.Priority = 100

		a := flexAlgoSRMPLSNode("A", 0, 10, winner)
		b := flexAlgoSRMPLSNode("B", 1, 11, fallback)
		connectV4(a, b, 1)

		_, err := cspf.Compute(buildTED(a, b), cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_UNSUPPORTED", topoErr.Reason)
		assert.Contains(t, err.Error(), "2 FAD TLVs")
	})

	t.Run("a non-participating source is a topology limitation", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := nonParticipatingSRMPLSNode("A", 0)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_NOT_PARTICIPATING", topoErr.Reason)
	})

	t.Run("a non-participating destination is a topology limitation", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := nonParticipatingSRMPLSNode("B", 1)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "FLEX_ALGO_NOT_PARTICIPATING", topoErr.Reason)
	})

	t.Run("SR-MPLS resolves the algorithm-specific Prefix-SID label", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: planeFlexAlgo})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(11)}, got)
	})

	t.Run("SRv6 resolves the algorithm-specific SID", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := &table.LsNode{
			RouterID:     "A",
			SRAlgorithms: []table.Algorithm{flexAlgo128},
			SRv6SIDs:     []*table.LsSrv6SID{{Sids: []string{"2001:db8::a"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}, SIDStructure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16}}},
			FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{flexAlgo128: fad},
		}
		b := &table.LsNode{
			RouterID:     "B",
			SRAlgorithms: []table.Algorithm{flexAlgo128},
			SRv6SIDs:     []*table.LsSrv6SID{{Sids: []string{"2001:db8::b"}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}, SIDStructure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16}}},
			FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{flexAlgo128: fad},
		}
		connectV6(a, b, 1)
		ted := buildTED(a, b)

		plane := table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: flexAlgo128}
		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: plane})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{srv6DefaultSeg("2001:db8::b")}, got)
	})

	t.Run("SRv6 node with a SID for the algorithm but no SR-Algorithm TLV is pruned", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		srv6Node := func(id, sid string, algos []table.Algorithm) *table.LsNode {
			return &table.LsNode{
				RouterID:     id,
				SRAlgorithms: algos,
				SRv6SIDs:     []*table.LsSrv6SID{{Sids: []string{sid}, EndpointBehavior: table.EndpointBehavior{Behavior: table.BehaviorEND, Algorithm: 128}, SIDStructure: &table.SIDStructure{LocalBlock: 32, LocalNode: 16, LocalFunc: 16}}},
				FlexAlgoDefs: map[table.Algorithm]*table.FlexAlgoDefinition{flexAlgo128: fad},
			}
		}
		a := srv6Node("A", "2001:db8::a", []table.Algorithm{flexAlgo128})
		mid := srv6Node("MID", "2001:db8::c", []table.Algorithm{table.AlgorithmSPF}) // Has a Prefix-SID but does not advertise SR-Algorithm 128.
		b := srv6Node("B", "2001:db8::b", []table.Algorithm{flexAlgo128})

		connectV6(a, mid, 1)
		connectV6(mid, b, 1)

		ted := buildTED(a, b, mid)

		plane := table.Plane{Family: table.AFIPv6, DataPlane: table.DPSRv6, Algorithm: flexAlgo128}
		_, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: plane})
		require.Error(t, err)

		var topoErr *cspf.TopologyLimitationError
		require.ErrorAs(t, err, &topoErr)
		assert.Equal(t, "DESTINATION_UNREACHABLE", topoErr.Reason)
	})

	t.Run("algorithm 0 computation is unaffected by Flex-Algo participation data", func(t *testing.T) {
		t.Parallel()

		fad := flexAlgoFAD(0)
		a := flexAlgoSRMPLSNode("A", 0, 10, fad)
		b := flexAlgoSRMPLSNode("B", 1, 11, fad)
		connectV4(a, b, 1)
		ted := buildTED(a, b)

		got, err := cspf.Compute(ted, cspf.Request{Src: "A", Dst: "B", Plane: scopeV4SRMPLS, Metric: table.IGPMetric})
		require.NoError(t, err)
		assert.Equal(t, []table.Segment{mplsSeg(1)}, got)
	})
}

func flexASLA(attrs table.LinkAttributes) []*table.ASLA {
	return []*table.ASLA{{
		Applications: table.ApplicationMask{Standard: []byte{0x10, 0, 0, 0}},
		Attributes:   attrs,
	}}
}

func cloneNode(n *table.LsNode) *table.LsNode {
	c := *n
	c.Links = nil

	return &c
}

func TestCompute_UnreachableWaypoint(t *testing.T) {
	t.Parallel()

	s, d, w := srMPLSNode("S", 0), srMPLSNode("D", 2), srMPLSNode("W", 1)
	connect(s, d)

	_, err := cspf.Compute(buildTED(s, d, w), cspf.Request{
		Src: "S", Dst: "D", Waypoints: []table.Waypoint{{RouterID: "W"}},
		Plane: scopeV4SRMPLS, Metric: table.IGPMetric,
	})
	require.ErrorContains(t, err, "CSPF failed between S and W")

	var topoLimit *cspf.TopologyLimitationError
	require.ErrorAs(t, err, &topoLimit)
	assert.Equal(t, "DESTINATION_UNREACHABLE", topoLimit.Reason)
}
