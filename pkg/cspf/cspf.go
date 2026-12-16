// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Package cspf computes constrained shortest paths over the TED for dynamic SR Policies.
package cspf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/nttcom/pola/pkg/table"
)

// InvalidInputError indicates that path computation failed due to invalid input.
type InvalidInputError struct {
	Err error
}

func (e *InvalidInputError) Error() string { return e.Err.Error() }
func (e *InvalidInputError) Unwrap() error { return e.Err }

func invalidInputf(format string, a ...any) error {
	return &InvalidInputError{Err: fmt.Errorf(format, a...)}
}

// TopologyLimitationError indicates that path computation failed due to the current TED.
type TopologyLimitationError struct {
	Err    error
	Reason string
}

func (e *TopologyLimitationError) Error() string { return e.Err.Error() }
func (e *TopologyLimitationError) Unwrap() error { return e.Err }

func topologyLimitationf(reason, format string, a ...any) error {
	return &TopologyLimitationError{Err: fmt.Errorf(format, a...), Reason: reason}
}

const (
	reasonTEDDataIncomplete          = "TED_DATA_INCOMPLETE"
	reasonMetricNotCarried           = "METRIC_NOT_CARRIED"
	reasonDestinationUnreachable     = "DESTINATION_UNREACHABLE"
	reasonFlexAlgoDefinitionNotFound = "FLEX_ALGO_DEFINITION_NOT_FOUND"
	reasonFlexAlgoUnsupported        = "FLEX_ALGO_UNSUPPORTED"
	reasonFlexAlgoNotParticipating   = "FLEX_ALGO_NOT_PARTICIPATING"
)

const errNextNodeNotFound = "next node not found"

// Request describes one constrained path computation.
type Request struct {
	Src, Dst string
	// Waypoints are loose hops traversed in order; may be empty.
	Waypoints []table.Waypoint
	// Plane specifies the underlay address family, data plane, and IGP algorithm.
	Plane table.Plane
	// Metric is required for default SPF and must be unset for Flexible
	// Algorithms, which use the FAD metric (RFC 9350 §5.1).
	Metric table.MetricType
}

// Compute returns the segment list for req, computing each waypoint section
// in order. Flex-Algo prunes ineligible nodes and links (RFC 9350 §13).
func Compute(ted *table.LsTED, req Request) ([]table.Segment, error) {
	if ted == nil {
		return nil, errors.New("ted is nil")
	}

	profile, err := newProfile(ted, req)
	if err != nil {
		return nil, err
	}

	// Validate all waypoints before computing any section.
	for _, wp := range req.Waypoints {
		if _, ok := nodeInTED(ted.Nodes, wp.RouterID); !ok {
			return nil, invalidInputf("waypoint router %s not found in TED", wp.RouterID)
		}
	}

	path := segmentPath{segs: make([]table.Segment, 0, len(req.Waypoints))}
	prev := req.Src

	for _, wp := range req.Waypoints {
		prev, err = path.appendWaypointSection(prev, wp, profile, ted)
		if err != nil {
			return nil, err
		}
	}

	finalSegs, err := spf(prev, req.Dst, profile, ted.Nodes)
	if err != nil {
		return nil, fmt.Errorf("CSPF failed between %s and %s: %w", prev, req.Dst, err)
	}

	// End.X does not execute with Segments Left zero, so the destination SID is required.
	if profile.plane.DataPlane == table.DPSRv6 && path.tailPinned && prev == req.Dst {
		dst, _ := nodeInTED(ted.Nodes, req.Dst)

		seg, _, err := buildWaypointSegment(dst, "", profile, ted.Nodes)
		if err != nil {
			return nil, fmt.Errorf("failed to build destination segment for %s: %w", req.Dst, err)
		}

		finalSegs = []table.Segment{seg}
	}

	path.appendNodeSegments(finalSegs)

	return path.segs, nil
}

// profile holds the effective metric and eligibility rules for a computation.
type profile struct {
	plane  table.Plane
	metric table.MetricType
	// fad is nil unless the plane uses a Flexible Algorithm.
	fad *table.FlexAlgoDefinition
}

func newProfile(ted *table.LsTED, req Request) (profile, error) {
	if err := req.Plane.Validate(); err != nil {
		return profile{}, invalidInputf("invalid plane: %w", err)
	}

	if !req.Plane.Algorithm.IsFlexAlgo() {
		if err := validateMetricType(req.Metric); err != nil {
			return profile{}, err
		}

		return profile{plane: req.Plane, metric: req.Metric}, nil
	}

	if req.Metric != table.UnspecifiedMetric {
		return profile{}, invalidInputf(
			"metric must not be set for Flex-Algo %s; the metric comes from the Flex-Algo definition",
			req.Plane.Algorithm)
	}

	fad, ok := ted.FlexAlgoDefinition(req.Plane.Algorithm)
	if !ok {
		return profile{}, topologyLimitationf(reasonFlexAlgoDefinitionNotFound,
			"no Flex-Algo definition for algorithm %s in the TED", req.Plane.Algorithm)
	}

	metric, err := fad.ResolveMetricType()
	if err != nil {
		return profile{}, topologyLimitationf(reasonFlexAlgoUnsupported, "%w", err)
	}

	return profile{plane: req.Plane, metric: metric, fad: fad}, nil
}

// nodeEligible reports whether a node participates in the Flex-Algo and
// has a valid node segment. Non-participating nodes are pruned, not treated
// as TED errors (RFC 9350 §5).
func (p profile) nodeEligible(n *table.LsNode) bool {
	if p.fad == nil {
		return true
	}

	if !n.ParticipatesIn(p.plane) {
		return false
	}

	_, err := n.NodeSegment(p.plane)

	return err == nil
}

func (p profile) linkEligible(local *table.LsNode, l *table.LsLink) bool {
	if !linkUsable(local, l, p.plane) {
		return false
	}

	if p.fad == nil {
		return true
	}

	if !p.fad.PermitsLink(l) {
		return false
	}

	// Links lacking the FAD's metric are pruned (RFC 9350 §13).
	_, err := l.FlexAlgoMetric(p.metric)

	return err == nil
}

func validateMetricType(metric table.MetricType) error {
	if !metric.IsValid() {
		return invalidInputf("unsupported metric type %d", int(metric))
	}

	if metric == table.UnspecifiedMetric {
		return invalidInputf("metric type must be specified for path computation")
	}

	return nil
}

type node struct {
	id         string
	calculated bool
	cost       uint32
	prevNode   string
	// ecmpPrevNodes holds additional equal-cost predecessors.
	ecmpPrevNodes []string
	nodeSegment   table.Segment
}

func newNode(id string, cost uint32, nodeSeg table.Segment) *node {
	return &node{
		id:          id,
		cost:        cost,
		nodeSegment: nodeSeg,
	}
}

type segmentPath struct {
	segs []table.Segment
	// tailPinned preserves an explicit SID that forwards beyond its waypoint.
	tailPinned bool
}

// appendNodeSegments appends node segments, skipping a duplicate at the boundary.
func (sp *segmentPath) appendNodeSegments(segs []table.Segment) {
	if len(segs) == 0 {
		return
	}

	if !sp.tailPinned && len(sp.segs) > 0 && table.SegmentsEqual(sp.segs[len(sp.segs)-1], segs[0]) {
		segs = segs[1:]
	}

	sp.segs = append(sp.segs, segs...)
	sp.tailPinned = false
}

func (sp *segmentPath) appendWaypointSection(
	prev string,
	wp table.Waypoint,
	p profile,
	ted *table.LsTED,
) (string, error) {
	sectionSegs, err := spf(prev, wp.RouterID, p, ted.Nodes)
	if err != nil {
		return "", fmt.Errorf("CSPF failed between %s and %s: %w", prev, wp.RouterID, err)
	}

	// An explicit SRv6 SID replaces the waypoint's node segment.
	if wp.SID != "" && p.plane.DataPlane == table.DPSRv6 && len(sectionSegs) > 0 {
		sectionSegs = sectionSegs[:len(sectionSegs)-1]
	}

	node, _ := nodeInTED(ted.Nodes, wp.RouterID)

	seg, egress, err := buildWaypointSegment(node, wp.SID, p, ted.Nodes)
	if err != nil {
		return "", fmt.Errorf("failed to build segment for waypoint %s: %w", wp.RouterID, err)
	}

	sp.appendNodeSegments(sectionSegs)

	if wp.SID != "" && (isAdjacencySegment(node, seg) || egress.RouterID != node.RouterID) {
		sp.segs = append(sp.segs, seg)
		sp.tailPinned = true
	} else {
		sp.appendNodeSegments([]table.Segment{seg})
	}

	return egress.RouterID, nil
}

func isAdjacencySegment(node *table.LsNode, seg table.Segment) bool {
	switch s := seg.(type) {
	case table.SegmentSRMPLS:
		return len(node.AdjSIDMembers(s.Sid)) > 0
	case table.SegmentSRv6:
		local, err := node.LookupSRv6SID(s.Sid)

		return err == nil && len(local.Adjacencies) > 0
	default:
		return false
	}
}

// buildWaypointSegment also returns the node where the next section starts.
func buildWaypointSegment(
	node *table.LsNode,
	explicitSID string,
	p profile,
	network map[string]*table.LsNode,
) (table.Segment, *table.LsNode, error) {
	if explicitSID != "" {
		return buildExplicitWaypointSegment(node, explicitSID, p, network)
	}

	plane := p.plane
	if plane.Algorithm.IsFlexAlgo() && !node.ParticipatesIn(plane) {
		return nil, nil, invalidInputf("waypoint router %s does not participate in algorithm %s", node.RouterID, plane.Algorithm)
	}

	seg, err := node.NodeSegment(plane)
	if err != nil {
		return nil, nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
	}

	return seg, node, nil
}

// buildExplicitWaypointSegment parses and resolves an explicit waypoint SID.
func buildExplicitWaypointSegment(
	node *table.LsNode,
	explicitSID string,
	p profile,
	network map[string]*table.LsNode,
) (table.Segment, *table.LsNode, error) {
	switch p.plane.DataPlane {
	case table.DPSRv6:
		addr, err := netip.ParseAddr(explicitSID)
		if err != nil {
			return nil, nil, invalidInputf("invalid explicit SID %q: %w", explicitSID, err)
		}

		sid, err := table.ParseSRv6SID(addr.Unmap().String())
		if err != nil {
			return nil, nil, invalidInputf("explicit SID %q must be an IPv6 SRv6 SID: %w", explicitSID, err)
		}

		return resolveExplicitSRv6SID(node, sid, p, network)
	case table.DPSRMPLS:
		label, err := strconv.ParseUint(explicitSID, 10, 32)
		if err != nil {
			return nil, nil, invalidInputf("invalid explicit SID %q: %w", explicitSID, err)
		}

		if label > uint64(table.MPLSLabelMax) {
			return nil, nil, invalidInputf("explicit SID %q exceeds the maximum SR-MPLS label %d", explicitSID, table.MPLSLabelMax)
		}

		return resolveExplicitSRMPLSLabel(node, uint32(label), p, network)
	default:
		return nil, nil, invalidInputf("data plane must be specified to build a waypoint segment")
	}
}

// The SID's algorithm selects the topology (RFC 9352), and End.X forces
// its link and neighbor into the path (RFC 9350 §11.1, §13).
// Unadvertised SIDs are used as is.
func resolveExplicitSRv6SID(
	node *table.LsNode,
	sid table.SRv6SID,
	p profile,
	network map[string]*table.LsNode,
) (table.Segment, *table.LsNode, error) {
	local, err := node.LookupSRv6SID(sid)
	if err != nil {
		return nil, nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
	}

	if !local.Advertised {
		return local.Segment, node, nil
	}

	if local.Algorithm != p.plane.Algorithm {
		return nil, nil, invalidInputf("explicit SID %s is advertised for algorithm %s, not %s", sid, local.Algorithm, p.plane.Algorithm)
	}

	if len(local.Adjacencies) == 0 {
		if table.IsAdjacencyBehavior(local.Segment.Behavior) {
			return nil, nil, topologyLimitationf(reasonTEDDataIncomplete, "explicit SID %s is an adjacency SID but its link is not in the TED", sid)
		}

		return local.Segment, node, nil
	}

	neighbor, err := adjacencySetNeighbor(node, local.Adjacencies, "End.X SID "+sid.String(), p, network)
	if err != nil {
		return nil, nil, err
	}

	return local.Segment, neighbor, nil
}

// Adj-SIDs force their link and neighbor into the path; Prefix-SIDs steer to
// their advertising node. Adj-SIDs have no algorithm in BGP-LS, so only their
// address family is checked. Unadvertised labels are used as is.
func resolveExplicitSRMPLSLabel(
	node *table.LsNode,
	label uint32,
	p profile,
	network map[string]*table.LsNode,
) (table.Segment, *table.LsNode, error) {
	seg := table.NewSegmentSRMPLS(label)

	if members := node.AdjSIDMembers(label); len(members) > 0 {
		desc := fmt.Sprintf("Adj-SID %d", label)
		links := make([]*table.LsLink, 0, len(members))

		for _, m := range members {
			if m.AdjSID.Family != table.AFUnspecified && m.AdjSID.Family != p.plane.Family {
				return nil, nil, invalidInputf("explicit %s is advertised for %s, not %s", desc, m.AdjSID.Family, p.plane.Family)
			}

			links = append(links, m.Link)
		}

		neighbor, err := adjacencySetNeighbor(node, links, desc, p, network)
		if err != nil {
			return nil, nil, err
		}

		return seg, neighbor, nil
	}

	index, ok := node.SRGBIndex(label)
	if !ok {
		return seg, node, nil
	}

	owner, err := prefixSIDOwner(network, index, label, p.plane)
	if err != nil {
		return nil, nil, err
	}

	if owner == nil {
		return seg, node, nil
	}

	if owner.RouterID != node.RouterID {
		if p.plane.Algorithm == table.AlgorithmSPF && p.metric != table.IGPMetric {
			return nil, nil, invalidInputf("explicit Prefix-SID label %d follows the IGP metric and cannot realize a %s-metric path", label, p.metric)
		}

		calculated, err := spfECMPNodes(node.RouterID, owner.RouterID, p, network)
		if err != nil {
			return nil, nil, fmt.Errorf("CSPF failed between %s and %s: %w", node.RouterID, owner.RouterID, err)
		}

		if err := checkPrefixSIDTransit(calculated, node.RouterID, owner.RouterID, index, label, network); err != nil {
			return nil, nil, err
		}
	}

	return seg, owner, nil
}

// checkPrefixSIDTransit validates SRGB coverage across all equal-cost paths.
func checkPrefixSIDTransit(calculated map[string]*node, src, dst string, index, label uint32, network map[string]*table.LsNode) error {
	visited := map[string]bool{src: true, dst: true}
	stack := []string{dst}
	push := func(id string) {
		if !visited[id] {
			visited[id] = true
			stack = append(stack, id)
		}
	}

	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		n, ok := nodeInTED(network, id)
		if !ok {
			return topologyLimitationf(reasonTEDDataIncomplete, "router %s not found in TED", id)
		}

		if n.SrgbBegin == 0 ||
			uint64(n.SrgbBegin)+uint64(index) > uint64(table.MPLSLabelMax) ||
			(n.SrgbEnd > n.SrgbBegin && index >= n.SrgbEnd-n.SrgbBegin) {
			return topologyLimitationf(reasonTEDDataIncomplete,
				"explicit label %d (Prefix-SID index %d) cannot be represented in the SRGB of %s", label, index, id)
		}

		c, ok := calculated[id]
		if !ok {
			return topologyLimitationf(reasonTEDDataIncomplete, "router %s is not on the computed path", id)
		}

		push(c.prevNode)

		for _, prev := range c.ecmpPrevNodes {
			push(prev)
		}
	}

	return nil
}

// prefixSIDOwner returns the node advertising index, or nil if none does.
func prefixSIDOwner(network map[string]*table.LsNode, index, label uint32, plane table.Plane) (*table.LsNode, error) {
	var owner *table.LsNode

	inPlane := false

	for _, n := range network {
		if n == nil {
			continue
		}

		advertised, nodeInPlane := n.PrefixSIDIndex(index, plane)
		if !advertised {
			continue
		}

		if owner != nil {
			a, b := min(owner.RouterID, n.RouterID), max(owner.RouterID, n.RouterID)
			return nil, topologyLimitationf(reasonTEDDataIncomplete, "explicit label %d is the Prefix-SID of both %s and %s", label, a, b)
		}

		owner, inPlane = n, nodeInPlane
	}

	if owner == nil {
		return nil, nil
	}

	if !inPlane {
		return nil, invalidInputf("explicit label %d is a Prefix-SID of %s outside algorithm %s for %s",
			label, owner.RouterID, plane.Algorithm, plane.Family)
	}

	if !owner.ParticipatesIn(plane) {
		return nil, invalidInputf("owner %s of explicit label %d does not participate in algorithm %s",
			owner.RouterID, label, plane.Algorithm)
	}

	return owner, nil
}

// Every adjacency-set member must belong to the plane's topology and reach
// the same neighbor, since forwarding may use any member.
func adjacencySetNeighbor(
	node *table.LsNode,
	links []*table.LsLink,
	desc string,
	p profile,
	network map[string]*table.LsNode,
) (*table.LsNode, error) {
	if len(links) == 0 {
		return nil, fmt.Errorf("explicit %s has no adjacency", desc)
	}

	var neighbor *table.LsNode

	for _, link := range links {
		n, err := adjacencyNeighbor(node, link, desc, p, network)
		if err != nil {
			return nil, err
		}

		if neighbor != nil && n.RouterID != neighbor.RouterID {
			a, b := min(neighbor.RouterID, n.RouterID), max(neighbor.RouterID, n.RouterID)
			return nil, invalidInputf("explicit %s is an adjacency set to both %s and %s", desc, a, b)
		}

		neighbor = n
	}

	return neighbor, nil
}

// adjacencyNeighbor returns the neighbor forced into the path by an adjacency
// SID, after checking that the link and neighbor belong to the plane's topology
// (RFC 9350 §11.1, §13).
func adjacencyNeighbor(
	node *table.LsNode,
	link *table.LsLink,
	desc string,
	p profile,
	network map[string]*table.LsNode,
) (*table.LsNode, error) {
	if !p.linkEligible(node, link) {
		return nil, invalidInputf("explicit %s uses a link outside the plane's topology", desc)
	}

	if link.Remote.Node == nil {
		return nil, topologyLimitationf(reasonTEDDataIncomplete, "neighbor of explicit %s is unknown", desc)
	}

	neighbor, ok := nodeInTED(network, link.Remote.Node.RouterID)
	if !ok {
		return nil, topologyLimitationf(reasonTEDDataIncomplete, "neighbor %s of explicit %s not found in TED", link.Remote.Node.RouterID, desc)
	}

	if !neighbor.ParticipatesIn(p.plane) {
		return nil, invalidInputf("neighbor %s of explicit %s does not participate in algorithm %s", neighbor.RouterID, desc, p.plane.Algorithm)
	}

	return neighbor, nil
}

func spf(srcRouterID, dstRouterID string, p profile, network map[string]*table.LsNode) ([]table.Segment, error) {
	calculatingNodes, err := spfNodes(srcRouterID, dstRouterID, p, network)
	if err != nil {
		return nil, err
	}

	return buildSegmentListFromPath(srcRouterID, dstRouterID, calculatingNodes), nil
}

func spfNodes(srcRouterID, dstRouterID string, p profile, network map[string]*table.LsNode) (map[string]*node, error) {
	calculatingNodes, err := initNodeMap(srcRouterID, p, network)
	if err != nil {
		return nil, err
	}

	dstNode, ok := nodeInTED(network, dstRouterID)
	if !ok {
		return nil, invalidInputf("destination router %s not found in TED", dstRouterID)
	}

	if p.plane.Algorithm.IsFlexAlgo() {
		if !dstNode.ParticipatesIn(p.plane) {
			return nil, topologyLimitationf(reasonFlexAlgoNotParticipating,
				"destination router %s does not participate in algorithm %s", dstRouterID, p.plane.Algorithm)
		}

		if _, err := dstNode.NodeSegment(p.plane); err != nil {
			return nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
		}
	}

	for {
		calcNodeID, err := nextNode(calculatingNodes)
		if err != nil {
			return nil, err
		}

		if calcNodeID == dstRouterID {
			break
		}

		if err := updateNeighborCosts(calcNodeID, calculatingNodes, network, p); err != nil {
			return nil, err
		}

		calculatingNodes[calcNodeID].calculated = true
	}

	return calculatingNodes, nil
}

// spfECMPNodes continues SPF through the destination cost to find all equal-cost paths.
func spfECMPNodes(srcRouterID, dstRouterID string, p profile, network map[string]*table.LsNode) (map[string]*node, error) {
	calculatingNodes, err := spfNodes(srcRouterID, dstRouterID, p, network)
	if err != nil {
		return nil, err
	}

	dst := calculatingNodes[dstRouterID]
	dst.calculated = true

	for {
		calcNodeID, ok := minCostUncalculated(calculatingNodes)
		if !ok || calculatingNodes[calcNodeID].cost > dst.cost {
			return calculatingNodes, nil
		}

		if err := updateNeighborCosts(calcNodeID, calculatingNodes, network, p); err != nil {
			return nil, err
		}

		calculatingNodes[calcNodeID].calculated = true
	}
}

func nodeInTED(network map[string]*table.LsNode, routerID string) (*table.LsNode, bool) {
	node, ok := network[routerID]
	if !ok || node == nil {
		return nil, false
	}

	return node, true
}

func initNodeMap(srcRouterID string, p profile, network map[string]*table.LsNode) (map[string]*node, error) {
	srcNode, ok := nodeInTED(network, srcRouterID)
	if !ok {
		return nil, invalidInputf("source router %s not found in TED", srcRouterID)
	}

	if p.plane.Algorithm.IsFlexAlgo() && !srcNode.ParticipatesIn(p.plane) {
		return nil, topologyLimitationf(reasonFlexAlgoNotParticipating,
			"source router %s does not participate in algorithm %s", srcRouterID, p.plane.Algorithm)
	}

	startNodeSeg, err := srcNode.NodeSegment(p.plane)
	if err != nil {
		return nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
	}

	startNode := newNode(srcRouterID, 0, startNodeSeg)
	startNode.calculated = false

	return map[string]*node{srcRouterID: startNode}, nil
}

// linkUsable is the sole edge filter for path computation.
// Unnumbered links without topology metadata are considered usable.
func linkUsable(node *table.LsNode, link *table.LsLink, plane table.Plane) bool {
	if node.LinkUsableForFamily(link, plane.Family) {
		return true
	}

	return len(link.MultiTopoIDs) == 0 && linkUnnumbered(link)
}

func linkUnnumbered(link *table.LsLink) bool {
	return !link.Local.IPv4.IsValid() && !link.Local.IPv6.IsValid() &&
		!link.Remote.IPv4.IsValid() && !link.Remote.IPv6.IsValid()
}

func updateNeighborCosts(calcNodeID string, calculatingNodes map[string]*node, network map[string]*table.LsNode, p profile) error {
	calcNode, ok := nodeInTED(network, calcNodeID)
	if !ok {
		return topologyLimitationf(reasonTEDDataIncomplete, "router %s not found in TED", calcNodeID)
	}

	for _, link := range calcNode.Links {
		if link == nil || link.Remote.Node == nil || !p.linkEligible(calcNode, link) {
			continue
		}

		remoteNode, ok := nodeInTED(network, link.Remote.Node.RouterID)
		if !ok || !p.nodeEligible(remoteNode) {
			continue
		}

		if err := relaxNeighborCost(calcNodeID, remoteNode, link, calculatingNodes, p); err != nil {
			return err
		}
	}

	return nil
}

func relaxNeighborCost(calcNodeID string, remoteNode *table.LsNode, link *table.LsLink, calculatingNodes map[string]*node, p profile) error {
	var (
		metric uint32
		err    error
	)

	if p.fad == nil {
		metric, err = link.Metric(p.metric)
	} else {
		metric, err = link.FlexAlgoMetric(p.metric)
	}

	if err != nil {
		return topologyLimitationf(reasonMetricNotCarried, "%w", err)
	}

	remoteRouterID := remoteNode.RouterID
	newCost := calculatingNodes[calcNodeID].cost + metric

	if existing, exists := calculatingNodes[remoteRouterID]; exists {
		switch {
		case newCost < existing.cost:
			existing.cost = newCost
			existing.prevNode = calcNodeID
			existing.ecmpPrevNodes = nil
		case newCost == existing.cost && calcNodeID != existing.prevNode && !slices.Contains(existing.ecmpPrevNodes, calcNodeID):
			existing.ecmpPrevNodes = append(existing.ecmpPrevNodes, calcNodeID)
		}

		return nil
	}

	remoteNodeSeg, err := remoteNode.NodeSegment(p.plane)
	if err != nil {
		return topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
	}

	newRemoteNode := newNode(remoteRouterID, newCost, remoteNodeSeg)
	newRemoteNode.prevNode = calcNodeID
	calculatingNodes[remoteRouterID] = newRemoteNode

	return nil
}

func buildSegmentListFromPath(srcRouterID, dstRouterID string, calculatingNodes map[string]*node) []table.Segment {
	segmentList := []table.Segment{}
	for pathNode := calculatingNodes[dstRouterID]; pathNode.id != srcRouterID; pathNode = calculatingNodes[pathNode.prevNode] {
		segmentList = append(segmentList, pathNode.nodeSegment)
	}

	for i, j := 0, len(segmentList)-1; i < j; i, j = i+1, j-1 {
		segmentList[i], segmentList[j] = segmentList[j], segmentList[i]
	}

	return segmentList
}

func nextNode(calculatingNodes map[string]*node) (string, error) {
	nextNodeID, ok := minCostUncalculated(calculatingNodes)
	if !ok {
		return "", topologyLimitationf(reasonDestinationUnreachable, errNextNodeNotFound)
	}

	return nextNodeID, nil
}

func minCostUncalculated(calculatingNodes map[string]*node) (string, bool) {
	nextNodeID := ""

	for nodeID, node := range calculatingNodes {
		if node.calculated {
			continue
		}

		if nextNodeID == "" || calculatingNodes[nextNodeID].cost > node.cost {
			nextNodeID = nodeID
		}
	}

	return nextNodeID, nextNodeID != ""
}
