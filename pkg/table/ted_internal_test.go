// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const tedInternalTestSRv6SID1 = "2001:db8::1"

func TestPrintLink(t *testing.T) {
	t.Parallel()

	t.Run("missing IPs and RemoteNode fall back to None", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, &LsLink{})

		assert.Contains(t, buf.String(), "Local: None Remote: None")
		assert.Contains(t, buf.String(), "RemoteNode: None")
	})

	t.Run("populated IPs and RemoteNode are printed", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{
			Local:  LinkEndpoint{IPv4: netip.MustParseAddr("192.0.2.1")},
			Remote: LinkEndpoint{IPv4: netip.MustParseAddr("192.0.2.2"), Node: &LsNode{RouterID: "R2"}},
		}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), "Local: 192.0.2.1 Remote: 192.0.2.2")
		assert.Contains(t, buf.String(), "RemoteNode: R2")
	})

	t.Run("IPv6-only endpoints are printed", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{
			Local:  LinkEndpoint{IPv6: netip.MustParseAddr("2001:db8::1")},
			Remote: LinkEndpoint{IPv6: netip.MustParseAddr("2001:db8::2")},
		}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), "Local: 2001:db8::1 Remote: 2001:db8::2")
	})

	t.Run("Adj-SID is printed", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{AdjSids: []AdjSID{{Sid: 24001}}}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), "Adj-SID: 24001")
	})

	t.Run("a nil SRv6 End.X SID entry is skipped", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{Srv6EndXSIDs: []*Srv6EndXSID{nil, {Sids: []string{tedInternalTestSRv6SID1}}}}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), fmt.Sprintf("SIDs: [%s]", tedInternalTestSRv6SID1))
	})

	t.Run("metrics are printed", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{Metrics: []*Metric{nil, {Type: IGPMetric, Value: 10}}}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), "igp: 10")
	})

	t.Run("SRv6 End.X SID is printed", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{
			Srv6EndXSIDs: []*Srv6EndXSID{{
				EndpointBehavior: EndpointBehavior{Behavior: 5, Flags: 0xC0, Algorithm: 128},
				Weight:           7,
				Sids:             []string{tedInternalTestSRv6SID1},
				Srv6SIDStructure: &SIDStructure{LocalBlock: 1, LocalNode: 2, LocalFunc: 3, LocalArg: 4},
			}},
		}

		var buf bytes.Buffer
		printLink(&errWriter{w: &buf}, link)

		assert.Contains(t, buf.String(), "SRv6 End.X SID:")
		assert.Contains(t, buf.String(),
			"EndpointBehavior: "+BehaviorToString(5)+", Flags: 192, Algorithm: 128, Weight: 7")
		assert.Contains(t, buf.String(), fmt.Sprintf("SIDs: [%s]", tedInternalTestSRv6SID1))
		assert.Contains(t, buf.String(), "Block: 1, Node: 2, Func: 3, Arg: 4")
	})
}

func TestPrintNodeLinks(t *testing.T) {
	t.Parallel()

	t.Run("node with links", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{Links: []*LsLink{nil, {Remote: LinkEndpoint{Node: &LsNode{RouterID: "R2"}}}}}

		var buf bytes.Buffer
		printNodeLinks(&errWriter{w: &buf}, node)

		assert.Contains(t, buf.String(), "RemoteNode: R2")
	})

	t.Run("node with no links", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{}

		var buf bytes.Buffer
		printNodeLinks(&errWriter{w: &buf}, node)

		assert.Contains(t, buf.String(), "Links:")
	})
}

func TestPrintNodePrefixes(t *testing.T) {
	t.Parallel()

	t.Run("no prefixes", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer
		printNodePrefixes(&errWriter{w: &buf}, &LsNode{})
		assert.Contains(t, buf.String(), "Prefixes:")
	})

	t.Run("prefix without SID", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{Prefixes: []*LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32")}}}

		var buf bytes.Buffer
		printNodePrefixes(&errWriter{w: &buf}, node)
		assert.Contains(t, buf.String(), "10.0.0.1/32")
	})

	t.Run("prefix with SID", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{Prefixes: []*LsPrefix{{Prefix: netip.MustParsePrefix("10.0.0.1/32"), SIDs: []PrefixSID{{Index: 10}}}}}

		var buf bytes.Buffer
		printNodePrefixes(&errWriter{w: &buf}, node)
		assert.Contains(t, buf.String(), "10.0.0.1/32")
		assert.Contains(t, buf.String(), "index: 10")
	})

	t.Run("nil prefixes are skipped", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{Prefixes: []*LsPrefix{nil, {Prefix: netip.MustParsePrefix("10.0.0.1/32")}}}

		var buf bytes.Buffer
		printNodePrefixes(&errWriter{w: &buf}, node)
		assert.Contains(t, buf.String(), "10.0.0.1/32")
	})
}

func TestPrintNodeSRv6SIDs(t *testing.T) {
	t.Parallel()

	t.Run("no SRv6 SIDs", func(t *testing.T) {
		t.Parallel()

		var buf bytes.Buffer
		printNodeSRv6SIDs(&errWriter{w: &buf}, &LsNode{})
		assert.Contains(t, buf.String(), "SRv6 SIDs:")
	})

	t.Run("SRv6 SID with structure and endpoint behavior", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{
			SRv6SIDs: []*LsSrv6SID{
				{
					Sids:             []string{tedInternalTestSRv6SID1},
					SIDStructure:     &SIDStructure{LocalBlock: 1, LocalNode: 2, LocalFunc: 3, LocalArg: 4},
					EndpointBehavior: EndpointBehavior{Behavior: 5, Flags: 6, Algorithm: 7},
					MultiTopoIDs:     []uint32{0, 1},
				},
			},
		}

		var buf bytes.Buffer
		printNodeSRv6SIDs(&errWriter{w: &buf}, node)
		assert.Contains(t, buf.String(), fmt.Sprintf("SIDs: [%s]", tedInternalTestSRv6SID1))
		assert.Contains(t, buf.String(), "Block: 1, Node: 2, Func: 3, Arg: 4")
		assert.Contains(t, buf.String(), "EndpointBehavior: "+BehaviorToString(5))
		assert.Contains(t, buf.String(), "Flags: 6, Algorithm: 7")
		assert.Contains(t, buf.String(), "MultiTopoIDs: [0 1]")
	})

	t.Run("nil SRv6 SIDs are skipped", func(t *testing.T) {
		t.Parallel()

		node := &LsNode{
			SRv6SIDs: []*LsSrv6SID{
				nil,
				{Sids: []string{tedInternalTestSRv6SID1}},
			},
		}

		var buf bytes.Buffer
		printNodeSRv6SIDs(&errWriter{w: &buf}, node)
		assert.Contains(t, buf.String(), fmt.Sprintf("SIDs: [%s]", tedInternalTestSRv6SID1))
	})
}

func TestPrintNodes(t *testing.T) {
	t.Parallel()

	node := &LsNode{
		RouterID: "R1",
		Hostname: "router1",
		Links: []*LsLink{
			{Remote: LinkEndpoint{Node: &LsNode{RouterID: "R2"}}},
		},
	}
	nodes := map[string]*LsNode{"R1": node}

	var buf bytes.Buffer
	printNodes(&errWriter{w: &buf}, nodes)
	assert.Contains(t, buf.String(), "R1")
	assert.Contains(t, buf.String(), "router1")
}

func TestPrintNodes_WithNilNode(t *testing.T) {
	t.Parallel()

	nodes := map[string]*LsNode{"R1": nil}

	var buf bytes.Buffer
	printNodes(&errWriter{w: &buf}, nodes)
	assert.Empty(t, buf.String())
}

func TestLsLink_Families(t *testing.T) {
	t.Parallel()

	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")

	tests := []struct {
		name string
		link *LsLink
		want AddressFamilySet
	}{
		{
			name: "v4-only",
			link: &LsLink{Local: LinkEndpoint{IPv4: v4}, Remote: LinkEndpoint{IPv4: v4}},
			want: AddressFamilySetIPv4,
		},
		{
			name: "v6-only",
			link: &LsLink{Local: LinkEndpoint{IPv6: v6}, Remote: LinkEndpoint{IPv6: v6}},
			want: AddressFamilySetIPv6,
		},
		{
			name: "dual-stack",
			link: &LsLink{
				Local:  LinkEndpoint{IPv4: v4, IPv6: v6},
				Remote: LinkEndpoint{IPv4: v4, IPv6: v6},
			},
			want: AddressFamilySetIPv4 | AddressFamilySetIPv6,
		},
		{
			name: "one side missing the address excludes that family",
			link: &LsLink{
				Local:  LinkEndpoint{IPv4: v4, IPv6: v6},
				Remote: LinkEndpoint{IPv4: v4},
			},
			want: AddressFamilySetIPv4,
		},
		{
			name: "neither side has an address",
			link: &LsLink{},
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.link.Families())
		})
	}
}

func TestLsLink_KeyAndUpdateTED(t *testing.T) {
	t.Parallel()

	t.Run("re-advertising the same (nodes, interface IDs) merges into one link", func(t *testing.T) {
		t.Parallel()

		ted := &LsTED{Nodes: map[string]*LsNode{}}
		ifaceID := uint32(5)

		link1 := &LsLink{
			Local:   LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID},
			Remote:  LinkEndpoint{Node: NewLsNode(1, "B")},
			Metrics: []*Metric{NewMetric(IGPMetric, 10)},
		}
		link1.UpdateTED(ted, 1)

		link2 := &LsLink{
			Local:   LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID},
			Remote:  LinkEndpoint{Node: NewLsNode(1, "B")},
			Metrics: []*Metric{NewMetric(IGPMetric, 20)},
		}
		link2.UpdateTED(ted, 1)

		require.Len(t, ted.Nodes["A"].Links, 1)
		metric, err := ted.Nodes["A"].Links[0].Metric(IGPMetric)
		require.NoError(t, err)
		assert.Equal(t, uint32(20), metric, "the later advertisement should replace the earlier one")
	})

	t.Run("a different interface ID produces a distinct parallel link", func(t *testing.T) {
		t.Parallel()

		ted := &LsTED{Nodes: map[string]*LsNode{}}
		ifaceID1, ifaceID2 := uint32(5), uint32(6)

		link1 := &LsLink{
			Local:  LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID1},
			Remote: LinkEndpoint{Node: NewLsNode(1, "B")},
		}
		link1.UpdateTED(ted, 1)

		link2 := &LsLink{
			Local:  LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID2},
			Remote: LinkEndpoint{Node: NewLsNode(1, "B")},
		}
		link2.UpdateTED(ted, 1)

		assert.Len(t, ted.Nodes["A"].Links, 2)
	})

	t.Run("same interface ID but different Multi-Topology IDs produce distinct parallel links", func(t *testing.T) {
		t.Parallel()

		ted := &LsTED{Nodes: map[string]*LsNode{}}
		ifaceID := uint32(5)
		v4 := netip.MustParseAddr("192.0.2.1")
		v6 := netip.MustParseAddr("2001:db8::1")

		ipv4Topo := &LsLink{
			Local:        LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID, IPv4: v4, IPv6: v6},
			Remote:       LinkEndpoint{Node: NewLsNode(1, "B"), IPv4: v4, IPv6: v6},
			Metrics:      []*Metric{NewMetric(IGPMetric, 10)},
			MultiTopoIDs: map[uint16]struct{}{0: {}},
		}
		ipv4Topo.UpdateTED(ted, 1)

		ipv6Topo := &LsLink{
			Local:        LinkEndpoint{Node: NewLsNode(1, "A"), InterfaceID: &ifaceID, IPv4: v4, IPv6: v6},
			Remote:       LinkEndpoint{Node: NewLsNode(1, "B"), IPv4: v4, IPv6: v6},
			Metrics:      []*Metric{NewMetric(IGPMetric, 100)},
			MultiTopoIDs: map[uint16]struct{}{2: {}},
		}
		ipv6Topo.UpdateTED(ted, 1)

		require.Len(t, ted.Nodes["A"].Links, 2)

		var v4Metric, v6Metric uint32

		for _, link := range ted.Nodes["A"].Links {
			metric, err := link.Metric(IGPMetric)
			require.NoError(t, err)

			switch {
			case link.UsableForFamily(AFIPv4):
				v4Metric = metric
			case link.UsableForFamily(AFIPv6):
				v6Metric = metric
			}
		}

		assert.Equal(t, uint32(10), v4Metric, "the IPv4-topology metric must survive independently of the IPv6-topology one")
		assert.Equal(t, uint32(100), v6Metric, "the IPv6-topology metric must survive independently of the IPv4-topology one")
	})
}

func TestLsLink_UsableForFamily(t *testing.T) {
	t.Parallel()

	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")

	tests := []struct {
		name     string
		link     *LsLink
		wantIPv4 bool
		wantIPv6 bool
	}{
		{
			name:     "no Multi-Topology ID: usable per address presence",
			link:     &LsLink{Local: LinkEndpoint{IPv4: v4, IPv6: v6}, Remote: LinkEndpoint{IPv4: v4, IPv6: v6}},
			wantIPv4: true,
			wantIPv6: true,
		},
		{
			name: "Multi-Topology ID 0 (standard): carries both families when no IPv6 topology is advertised",
			link: &LsLink{
				Local:        LinkEndpoint{IPv4: v4, IPv6: v6},
				Remote:       LinkEndpoint{IPv4: v4, IPv6: v6},
				MultiTopoIDs: map[uint16]struct{}{0: {}},
			},
			wantIPv4: true,
			wantIPv6: true,
		},
		{
			name: "Multi-Topology ID 0 with IPv6 addresses only: unusable for IPv4",
			link: &LsLink{
				Local:        LinkEndpoint{IPv6: v6},
				Remote:       LinkEndpoint{IPv6: v6},
				MultiTopoIDs: map[uint16]struct{}{0: {}},
			},
			wantIPv4: false,
			wantIPv6: true,
		},
		{
			name: "Multi-Topology ID 2 (IPv6 routing topology): IPv6 only, despite dual-stack addressing",
			link: &LsLink{
				Local:        LinkEndpoint{IPv4: v4, IPv6: v6},
				Remote:       LinkEndpoint{IPv4: v4, IPv6: v6},
				MultiTopoIDs: map[uint16]struct{}{2: {}},
			},
			wantIPv4: false,
			wantIPv6: true,
		},
		{
			name: "Multi-Topology ID unrecognized (not standard or IPv6 topology): unusable for any family",
			link: &LsLink{
				Local:        LinkEndpoint{IPv4: v4, IPv6: v6},
				Remote:       LinkEndpoint{IPv4: v4, IPv6: v6},
				MultiTopoIDs: map[uint16]struct{}{1: {}},
			},
			wantIPv4: false,
			wantIPv6: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.wantIPv4, tt.link.UsableForFamily(AFIPv4))
			assert.Equal(t, tt.wantIPv6, tt.link.UsableForFamily(AFIPv6))
		})
	}

	t.Run("unspecified family is never usable under Multi-Topology", func(t *testing.T) {
		t.Parallel()

		link := &LsLink{
			Local:        LinkEndpoint{IPv4: v4, IPv6: v6},
			Remote:       LinkEndpoint{IPv4: v4, IPv6: v6},
			MultiTopoIDs: map[uint16]struct{}{0: {}},
		}
		assert.False(t, link.UsableForFamily(AFUnspecified))
	})
}

func TestLsNode_LinkUsableForFamily(t *testing.T) {
	t.Parallel()

	v4a, v4b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	v6a, v6b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")

	local := NewLsNode(65000, "10.0.0.1")
	peer := NewLsNode(65000, "10.0.0.2")
	otherPeer := NewLsNode(65000, "10.0.0.3")

	newLink := func(remote *LsNode, ids ...uint16) *LsLink {
		l := NewLsLink(local, remote)
		l.Local.IPv4, l.Remote.IPv4 = v4a, v4b
		l.Local.IPv6, l.Remote.IPv6 = v6a, v6b

		if len(ids) > 0 {
			l.MultiTopoIDs = map[uint16]struct{}{}
			for _, id := range ids {
				l.MultiTopoIDs[id] = struct{}{}
			}
		}

		return l
	}

	t.Run("link unusable for the family is rejected", func(t *testing.T) {
		t.Parallel()

		l := newLink(peer, 1)
		assert.False(t, local.LinkUsableForFamily(l, AFIPv6))
	})

	t.Run("IPv4 skips the IPv6 topology check", func(t *testing.T) {
		t.Parallel()

		std, v6topo := newLink(peer, 0), newLink(peer, 2)
		n := &LsNode{Links: []*LsLink{std, v6topo}}
		assert.True(t, n.LinkUsableForFamily(std, AFIPv4))
	})

	t.Run("IPv6 topology link and links without MT-ID are always usable", func(t *testing.T) {
		t.Parallel()

		v6topo, plain := newLink(peer, 2), newLink(peer)
		n := &LsNode{Links: []*LsLink{v6topo, plain}}
		assert.True(t, n.LinkUsableForFamily(v6topo, AFIPv6))
		assert.True(t, n.LinkUsableForFamily(plain, AFIPv6))
	})

	t.Run("standard link is excluded when a dedicated IPv6 topology link exists to the same neighbor", func(t *testing.T) {
		t.Parallel()

		std, v6topo := newLink(peer, 0), newLink(peer, 2)
		n := &LsNode{Links: []*LsLink{std, v6topo}}
		assert.False(t, n.LinkUsableForFamily(std, AFIPv6))
	})

	t.Run("standard link stays usable when no IPv6 topology link reaches the same neighbor", func(t *testing.T) {
		t.Parallel()

		std := newLink(peer, 0)
		otherV6 := newLink(otherPeer, 2)
		noMT := newLink(peer, 0)
		nilRemote := newLink(peer, 2)
		nilRemote.Remote.Node = nil
		n := &LsNode{Links: []*LsLink{nil, std, otherV6, noMT, nilRemote}}
		assert.True(t, n.LinkUsableForFamily(std, AFIPv6))
	})
}

func TestLsLink_Validate(t *testing.T) {
	t.Parallel()

	linkLocal := netip.MustParseAddr("fe80::1")
	global := netip.MustParseAddr("2001:db8::1")
	ifaceID := uint32(3)

	tests := []struct {
		name    string
		link    *LsLink
		wantErr bool
	}{
		{
			name:    "local link-local IPv6 without an interface ID is rejected",
			link:    &LsLink{Local: LinkEndpoint{IPv6: linkLocal}},
			wantErr: true,
		},
		{
			name:    "local link-local IPv6 with an interface ID is accepted",
			link:    &LsLink{Local: LinkEndpoint{IPv6: linkLocal, InterfaceID: &ifaceID}},
			wantErr: false,
		},
		{
			name:    "remote link-local IPv6 without an interface ID is rejected",
			link:    &LsLink{Remote: LinkEndpoint{IPv6: linkLocal}},
			wantErr: true,
		},
		{
			name:    "a global IPv6 address needs no interface ID",
			link:    &LsLink{Local: LinkEndpoint{IPv6: global}},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := tt.link.Validate()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestWithAdjacencyNAI_MissingOrMismatchedIPv6LeavesNAIAbsent(t *testing.T) {
	t.Parallel()

	global := netip.MustParseAddr("2001:db8:f::1")
	globalPeer := netip.MustParseAddr("2001:db8:f::2")
	linkLocal := netip.MustParseAddr("fe80::1")

	tests := []struct {
		name string
		link *LsLink
	}{
		{"local IPv6 missing", &LsLink{Remote: LinkEndpoint{IPv6: globalPeer}}},
		{"remote IPv6 missing", &LsLink{Local: LinkEndpoint{IPv6: global}}},
		{"link-local local with global remote", &LsLink{
			Local:  LinkEndpoint{IPv6: linkLocal},
			Remote: LinkEndpoint{IPv6: globalPeer},
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			base := SegmentSRv6{Behavior: BehaviorEND}
			got := withAdjacencyNAI(base, tt.link)

			assert.Equal(t, base, got)
			assert.False(t, got.LocalAddr.IsValid())
			assert.False(t, got.RemoteAddr.IsValid())
		})
	}
}
