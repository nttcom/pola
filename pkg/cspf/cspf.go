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

	fullList := []table.Segment{}
	prev := req.Src

	for _, wp := range req.Waypoints {
		sectionSegs, seg, err := buildSectionSegments(prev, wp, profile, ted, fullList)
		if err != nil {
			return nil, err
		}

		fullList = append(fullList, sectionSegs...)
		fullList = appendIfNotDuplicate(fullList, seg)
		prev = wp.RouterID
	}

	// spf includes the destination SID when present. Do not append another one;
	// buildWaypointSegment would also add one for a zero-hop path.
	finalSegs, err := spf(prev, req.Dst, profile, ted.Nodes)
	if err != nil {
		return nil, fmt.Errorf("CSPF failed between %s and %s: %w", prev, req.Dst, err)
	}

	fullList = append(fullList, removeDuplicateFirst(fullList, finalSegs)...)

	return fullList, nil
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
	id          string
	calculated  bool
	cost        uint32
	prevNode    string
	nodeSegment table.Segment
}

func newNode(id string, cost uint32, nodeSeg table.Segment) *node {
	return &node{
		id:          id,
		cost:        cost,
		nodeSegment: nodeSeg,
	}
}

func buildSectionSegments(
	prev string,
	wp table.Waypoint,
	p profile,
	ted *table.LsTED,
	fullList []table.Segment,
) (sectionSegs []table.Segment, waypointSeg table.Segment, err error) {
	sectionSegs, err = spf(prev, wp.RouterID, p, ted.Nodes)
	if err != nil {
		return nil, nil, fmt.Errorf("CSPF failed between %s and %s: %w", prev, wp.RouterID, err)
	}

	sectionSegs = removeDuplicateFirst(fullList, sectionSegs)

	// Remove the waypoint's node segment when an explicit SRv6 SID is specified.
	if wp.SID != "" && p.plane.DataPlane == table.DPSRv6 && len(sectionSegs) > 0 {
		sectionSegs = sectionSegs[:len(sectionSegs)-1]
	}

	// The spf call above guarantees the node exists in the TED.
	node, _ := nodeInTED(ted.Nodes, wp.RouterID)

	waypointSeg, err = buildWaypointSegment(node, wp.SID, p.plane)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build segment for waypoint %s: %w", wp.RouterID, err)
	}

	return sectionSegs, waypointSeg, nil
}

func buildWaypointSegment(node *table.LsNode, explicitSID string, plane table.Plane) (table.Segment, error) {
	if explicitSID != "" {
		return buildExplicitWaypointSegment(node, explicitSID, plane)
	}

	if plane.Algorithm.IsFlexAlgo() && !node.ParticipatesIn(plane) {
		return nil, invalidInputf("waypoint router %s does not participate in algorithm %s", node.RouterID, plane.Algorithm)
	}

	seg, err := node.NodeSegment(plane)
	if err != nil {
		return nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
	}

	return seg, nil
}

// buildExplicitWaypointSegment parses and validates a waypoint SID.
func buildExplicitWaypointSegment(node *table.LsNode, explicitSID string, plane table.Plane) (table.Segment, error) {
	switch plane.DataPlane {
	case table.DPSRv6:
		addr, err := netip.ParseAddr(explicitSID)
		if err != nil {
			return nil, invalidInputf("invalid explicit SID %q: %w", explicitSID, err)
		}

		sid, err := table.ParseSRv6SID(addr.Unmap().String())
		if err != nil {
			return nil, invalidInputf("explicit SID %q must be an IPv6 SRv6 SID: %w", explicitSID, err)
		}

		seg, err := table.NewSegmentSRv6FromTED(sid, node, plane.Algorithm)
		if err != nil {
			return nil, topologyLimitationf(reasonTEDDataIncomplete, "%w", err)
		}

		// The NAI identifies the node, so retain the node segment's address.
		if ns, err := node.NodeSegment(plane); err == nil {
			if nodeSeg, ok := ns.(table.SegmentSRv6); ok {
				seg.LocalAddr = nodeSeg.LocalAddr
			}
		}

		return seg, nil
	case table.DPSRMPLS:
		label, err := strconv.ParseUint(explicitSID, 10, 32)
		if err != nil {
			return nil, invalidInputf("invalid explicit SID %q: %w", explicitSID, err)
		}

		if label > uint64(table.MPLSLabelMax) {
			return nil, invalidInputf("explicit SID %q exceeds the maximum SR-MPLS label %d", explicitSID, table.MPLSLabelMax)
		}

		return table.NewSegmentSRMPLS(uint32(label)), nil
	default:
		return nil, invalidInputf("data plane must be specified to build a waypoint segment")
	}
}

func removeDuplicateFirst(fullList, section []table.Segment) []table.Segment {
	if len(fullList) > 0 && len(section) > 0 && table.SegmentsEqual(fullList[len(fullList)-1], section[0]) {
		return section[1:]
	}

	return section
}

func appendIfNotDuplicate(list []table.Segment, seg table.Segment) []table.Segment {
	if len(list) == 0 || !table.SegmentsEqual(list[len(list)-1], seg) {
		list = append(list, seg)
	}

	return list
}

func spf(srcRouterID, dstRouterID string, p profile, network map[string]*table.LsNode) ([]table.Segment, error) {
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

	return buildSegmentListFromPath(srcRouterID, dstRouterID, calculatingNodes), nil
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
		if newCost < existing.cost {
			existing.cost = newCost
			existing.prevNode = calcNodeID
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
	nextNodeID := ""

	for nodeID, node := range calculatingNodes {
		if node.calculated {
			continue
		}

		if nextNodeID == "" || calculatingNodes[nextNodeID].cost > node.cost {
			nextNodeID = nodeID
		}
	}

	if nextNodeID == "" {
		return "", topologyLimitationf(reasonDestinationUnreachable, errNextNodeNotFound)
	}

	return nextNodeID, nil
}
