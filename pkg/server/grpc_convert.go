// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package server

import (
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	pb "github.com/nttcom/pola/api/pola/v1"
	"github.com/nttcom/pola/pkg/logger"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

func dedupCapabilities(lg *logger.Logger, kind string, caps []pcep.CapabilityInterface) []*pb.Capability {
	var pbCaps []*pb.Capability

	seen := make(map[string]struct{})

	for _, capability := range caps {
		b, err := capability.Serialize()
		if err != nil {
			lg.Warn(fmt.Sprintf("failed to serialize %s capability", kind), logger.Error(err))
			continue
		}

		key := fmt.Sprintf("%d:%s", capability.Type(), b)
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}

		pbCaps = append(pbCaps, buildCapability(capability))
	}

	return pbCaps
}

func toPBSessionState(state SessionState) pb.SessionState {
	switch state {
	case SessionStateTCPPending:
		return pb.SessionState_SESSION_STATE_TCP_PENDING
	case SessionStateOpenWait:
		return pb.SessionState_SESSION_STATE_OPEN_WAIT
	case SessionStateKeepWait:
		return pb.SessionState_SESSION_STATE_KEEP_WAIT
	case SessionStateUp:
		return pb.SessionState_SESSION_STATE_UP
	default:
		return pb.SessionState_SESSION_STATE_UNSPECIFIED
	}
}

func toPBTransportAuth(tcpMD5 bool) pb.TransportAuth {
	if tcpMD5 {
		return pb.TransportAuth_TRANSPORT_AUTH_TCP_MD5
	}

	return pb.TransportAuth_TRANSPORT_AUTH_NONE
}

func toPBInitiator(initiator SessionInitiator) pb.SessionInitiator {
	switch initiator {
	case SessionInitiatorLocal:
		return pb.SessionInitiator_SESSION_INITIATOR_LOCAL
	case SessionInitiatorRemote:
		return pb.SessionInitiator_SESSION_INITIATOR_REMOTE
	default:
		return pb.SessionInitiator_SESSION_INITIATOR_UNSPECIFIED
	}
}

func toPBSyncState(state SyncState) pb.LspDbSyncState {
	switch state {
	case SyncStatePending:
		return pb.LspDbSyncState_LSP_DB_SYNC_STATE_PENDING
	case SyncStateOngoing:
		return pb.LspDbSyncState_LSP_DB_SYNC_STATE_ONGOING
	case SyncStateFinished:
		return pb.LspDbSyncState_LSP_DB_SYNC_STATE_FINISHED
	default:
		return pb.LspDbSyncState_LSP_DB_SYNC_STATE_UNSPECIFIED
	}
}

// Counters not applicable to Pola's PCE role are reported as 0.
func toPBSessionStats(stats SessionStats, setupOK, setupFail uint64) *pb.SessionStats {
	return &pb.SessionStats{
		Open:             &pb.MessageCounter{Sent: stats.OpenSent, Rcvd: stats.OpenRcvd},
		Keepalive:        &pb.MessageCounter{Sent: stats.KeepaliveSent, Rcvd: stats.KeepaliveRcvd},
		Close:            &pb.MessageCounter{Sent: stats.CloseSent, Rcvd: stats.CloseRcvd},
		Pcerr:            &pb.MessageCounter{Sent: stats.PCErrSent, Rcvd: stats.PCErrRcvd},
		Pcntf:            &pb.MessageCounter{Sent: 0, Rcvd: stats.PCNtfRcvd},
		Pcreq:            &pb.MessageCounter{Sent: 0, Rcvd: stats.PCReqRcvd},
		Pcrep:            &pb.MessageCounter{Sent: 0, Rcvd: stats.PCRepRcvd},
		Report:           &pb.MessageCounter{Sent: 0, Rcvd: stats.RptRcvd},
		Update:           &pb.MessageCounter{Sent: stats.UpdSent, Rcvd: 0},
		Initiate:         &pb.MessageCounter{Sent: stats.PCInitiateSent, Rcvd: 0},
		UnrecognizedRcvd: stats.UnknownRcvd,
		CorruptRcvd:      stats.CorruptRcvd,
		SessSetupOk:      setupOK,
		SessSetupFail:    setupFail,
	}
}

func toPBPccType(pccType pcep.PccType) pb.PccType {
	switch pccType {
	case pcep.CiscoLegacy:
		return pb.PccType_PCC_TYPE_CISCO_LEGACY
	case pcep.JuniperLegacy:
		return pb.PccType_PCC_TYPE_JUNIPER_LEGACY
	case pcep.RFCCompliant:
		return pb.PccType_PCC_TYPE_RFC_COMPLIANT
	default:
		return pb.PccType_PCC_TYPE_UNSPECIFIED
	}
}

func buildCapability(capability pcep.CapabilityInterface) *pb.Capability {
	c := &pb.Capability{Type: capabilityType(capability.Type())}
	switch tlv := capability.(type) {
	case *pcep.StatefulPCECapability:
		c.Detail = &pb.Capability_Stateful{Stateful: &pb.StatefulCapability{
			LspUpdate:            tlv.LSPUpdateCapability,
			IncludeDbVersion:     tlv.IncludeDBVersion,
			LspInstantiation:     tlv.LSPInstantiationCapability,
			TriggeredResync:      tlv.TriggeredResync,
			DeltaLspSync:         tlv.DeltaLSPSyncCapability,
			TriggeredInitialSync: tlv.TriggeredInitialSync,
			Color:                tlv.ColorCapability,
		}}
	case *pcep.SRPCECapability:
		sr := &pb.SrCapability{
			UnlimitedMsd: tlv.HasUnlimitedMaxSIDDepth,
			NaiSupported: tlv.IsNAISupported,
		}
		if !tlv.HasUnlimitedMaxSIDDepth {
			sr.Msd = new(uint32(tlv.MaximumSidDepth))
		}

		c.Detail = &pb.Capability_Sr{Sr: sr}
	case *pcep.SRv6PCECapability:
		srv6 := &pb.Srv6Capability{NaiSupported: tlv.IsNAISupported}
		for _, msd := range tlv.MSDs {
			srv6.Msds = append(srv6.Msds, &pb.Msd{Type: uint32(msd.Type), Value: uint32(msd.Value)})
		}

		c.Detail = &pb.Capability_Srv6{Srv6: srv6}
	case *pcep.PathSetupTypeCapability:
		psts := make([]uint32, len(tlv.PathSetupTypes))
		for i, pst := range tlv.PathSetupTypes {
			psts[i] = uint32(pst)
		}

		pstCap := &pb.PathSetupTypeCapability{PathSetupTypes: psts}
		for _, subCap := range tlv.SubCapabilities() {
			pstCap.SubCapabilities = append(pstCap.SubCapabilities, buildCapability(subCap))
		}

		c.Detail = &pb.Capability_PathSetupType{PathSetupType: pstCap}
	case *pcep.AssocTypeList:
		assocTypes := make([]uint32, len(tlv.AssocTypes))
		for i, at := range tlv.AssocTypes {
			assocTypes[i] = uint32(at)
		}

		c.Detail = &pb.Capability_AssocTypeList{AssocTypeList: &pb.AssocTypeListCapability{
			AssocTypes: assocTypes,
		}}
	case *pcep.LSPDBVersion:
		c.Detail = &pb.Capability_LspDbVersion{LspDbVersion: &pb.LspDbVersionCapability{
			VersionNumber: tlv.VersionNumber,
		}}
	case *pcep.MultipathCapability:
		c.Detail = &pb.Capability_Multipath{Multipath: &pb.MultipathCapability{
			MaxMultipaths: uint32(tlv.MaxMultipaths),
			Weighted:      tlv.IsWeightedSupported,
			OppositeDir:   tlv.IsOppositeDirSupported,
			ForwardClass:  tlv.IsForwardClassSupported,
			CompositePath: tlv.IsCompositePathSupported,
		}}
	case *pcep.VendorInformation:
		c.Detail = &pb.Capability_VendorInformation{VendorInformation: &pb.VendorInformationCapability{
			EnterpriseNumber: uint32(tlv.EnterpriseNumber),
		}}
	case *pcep.UnknownTLV, *pcep.SRPolicyCapability:
		// SRPOLICY-CAPABILITY carries only a Flags field with no defined bits
		// (RFC 9862 §5.1), so presence is all the API needs to report.
		// Negotiation is handled internally by pcep.SRPolicyCapabilityExchanged.
		c.Detail = &pb.Capability_Unknown{Unknown: &pb.UnknownCapability{
			TlvType: uint32(tlv.Type()),
		}}
	}

	return c
}

func capabilityType(t pcep.TLVType) pb.CapabilityType {
	switch t {
	case pcep.TLVStatefulPCECapability:
		return pb.CapabilityType_CAPABILITY_TYPE_STATEFUL
	case pcep.TLVSRPCECapability:
		return pb.CapabilityType_CAPABILITY_TYPE_SR
	case pcep.TLVSRv6PCECapability:
		return pb.CapabilityType_CAPABILITY_TYPE_SRV6
	case pcep.TLVPathSetupTypeCapability:
		return pb.CapabilityType_CAPABILITY_TYPE_PATH_SETUP_TYPE
	case pcep.TLVAssocTypeList:
		return pb.CapabilityType_CAPABILITY_TYPE_ASSOC_TYPE_LIST
	case pcep.TLVLSPDBVersion:
		return pb.CapabilityType_CAPABILITY_TYPE_LSP_DB_VERSION
	case pcep.TLVMultipathCap:
		return pb.CapabilityType_CAPABILITY_TYPE_MULTIPATH
	case pcep.TLVVendorInformation:
		return pb.CapabilityType_CAPABILITY_TYPE_VENDOR_INFORMATION
	default:
		return pb.CapabilityType_CAPABILITY_TYPE_UNKNOWN
	}
}

// Stats is included only when requested.
func (s *APIServer) buildPBSession(pcepSession *Session, includeStats bool) *pb.Session {
	snap := pcepSession.snapshot()

	pbPccType := pb.PccType_PCC_TYPE_UNSPECIFIED
	if snap.pccOpen != nil {
		pbPccType = toPBPccType(snap.pccType)
	}

	pbSession := &pb.Session{
		PeerAddr:          pcepSession.peerAddr.AsSlice(),
		State:             toPBSessionState(snap.state),
		PccType:           pbPccType,
		LocalCapabilities: dedupCapabilities(s.logger, "advertised", snap.advertisedCapabilities),
		PeerCapabilities:  dedupCapabilities(s.logger, "received", snap.receivedPccCapabilities),
		Initiator:         toPBInitiator(snap.initiator),
		SyncState:         toPBSyncState(snap.syncState),
		TransportAuth:     toPBTransportAuth(pcepSession.tcpMD5),
	}

	if snap.localOpen != nil {
		pbSession.LocalSessionId = new(uint32(snap.localOpen.SessionID))
		pbSession.LocalTimers = &pb.SessionTimers{
			Keepalive: uint32(snap.localOpen.Keepalive),
			DeadTimer: uint32(snap.localOpen.DeadTimer),
		}
	}

	if snap.pccOpen != nil {
		pbSession.PeerSessionId = new(uint32(snap.pccOpen.SessionID))
		pbSession.PeerTimers = &pb.SessionTimers{
			Keepalive: uint32(snap.pccOpen.Keepalive),
			DeadTimer: uint32(snap.pccOpen.DeadTimer),
		}
	}

	if snap.state == SessionStateUp {
		deadTimer := snap.readDeadline() / time.Second
		if deadTimer > math.MaxUint32 {
			deadTimer = 0
		}

		pbSession.EffectiveTimers = &pb.EffectiveTimers{
			Keepalive: uint32(snap.keepaliveInterval()),
			DeadTimer: uint32(deadTimer),
		}
	}

	if !snap.createdAt.IsZero() {
		pbSession.CreatedAtUnixNano = snap.createdAt.UnixNano()
	}

	if !snap.establishedAt.IsZero() {
		pbSession.EstablishedAtUnixNano = snap.establishedAt.UnixNano()
		pbSession.UptimeNanos = time.Since(snap.establishedAt).Nanoseconds()
	}

	if includeStats {
		setupOK, setupFail := s.pce.PeerSetupStats(pcepSession.peerAddr)
		pbSession.Stats = toPBSessionStats(pcepSession.Stats(), setupOK, setupFail)
	}

	return pbSession
}

func (s *APIServer) buildPBSRPolicy(pcepSession *Session, policy *table.SRPolicy, routerIDIndex map[netip.Addr]string) *pb.SRPolicy {
	srPolicy := &pb.SRPolicy{
		PeerAddr:         pcepSession.peerAddr.AsSlice(),
		SegmentList:      make([]*pb.Segment, 0, len(policy.SegmentList)),
		Color:            policy.Color,
		PolicyName:       policy.Name,
		Headend:          policy.Headend.AsSlice(),
		Endpoint:         policy.Endpoint.AsSlice(),
		PlspId:           policy.PlspID,
		LspId:            uint32(policy.LSPID),
		State:            toPBPolicyState(policy.State),
		CandidatePath:    toPBCandidatePath(policy.CandidatePath),
		HeadendRouterId:  routerIDIndex[policy.Headend],
		EndpointRouterId: routerIDIndex[policy.Endpoint],
	}

	for _, segment := range policy.SegmentList {
		srPolicy.SegmentList = append(srPolicy.SegmentList, convertSegment(segment))
	}

	return srPolicy
}

func toPBCandidatePath(cp table.CandidatePath) *pb.CandidatePath {
	pbCP := &pb.CandidatePath{Preference: cp.Preference}

	switch {
	case cp.Dynamic != nil:
		pbCP.Path = &pb.CandidatePath_Dynamic{Dynamic: &pb.DynamicPath{
			Metric:         toPBMetricType(cp.Dynamic.Metric),
			DataPlane:      toPBDataPlane(cp.Dynamic.Plane.DataPlane),
			UnderlayFamily: toPBAddressFamily(cp.Dynamic.Plane.Family),
			Waypoints:      waypointsToPB(cp.Dynamic.Waypoints),
			Algorithm:      uint32(cp.Dynamic.Plane.Algorithm),
		}}
	case cp.Explicit != nil:
		pbCP.Path = &pb.CandidatePath_Explicit{Explicit: &pb.ExplicitPath{
			SegmentList: convertSegmentList(cp.Explicit.SegmentList),
		}}
	}

	return pbCP
}

func waypointsToPB(waypoints []table.Waypoint) []*pb.Waypoint {
	if len(waypoints) == 0 {
		return nil
	}

	pbWaypoints := make([]*pb.Waypoint, 0, len(waypoints))
	for _, w := range waypoints {
		pbWaypoints = append(pbWaypoints, &pb.Waypoint{RouterId: w.RouterID, Sid: w.SID})
	}

	return pbWaypoints
}

func convertSegmentList(segmentList []table.Segment) []*pb.Segment {
	pbSegments := make([]*pb.Segment, 0, len(segmentList))
	for _, segment := range segmentList {
		pbSegments = append(pbSegments, convertSegment(segment))
	}

	return pbSegments
}

func buildPBSRPolicySession(pcepSession *Session, policies []*pb.SRPolicy) *pb.SRPolicySession {
	snap := pcepSession.snapshot()

	return &pb.SRPolicySession{
		PeerAddr:   pcepSession.peerAddr.AsSlice(),
		State:      toPBSessionState(snap.state),
		SyncState:  toPBSyncState(snap.syncState),
		SrPolicies: policies,
	}
}

func toPBAddressFamily(af table.AddressFamily) pb.AddressFamily {
	switch af {
	case table.AFIPv4:
		return pb.AddressFamily_ADDRESS_FAMILY_IPV4
	case table.AFIPv6:
		return pb.AddressFamily_ADDRESS_FAMILY_IPV6
	default:
		return pb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED
	}
}

// fromPBAddressFamily rejects enum values not declared in the protobuf schema.
func fromPBAddressFamily(af pb.AddressFamily) (table.AddressFamily, error) {
	switch af {
	case pb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED:
		return table.AFUnspecified, nil
	case pb.AddressFamily_ADDRESS_FAMILY_IPV4:
		return table.AFIPv4, nil
	case pb.AddressFamily_ADDRESS_FAMILY_IPV6:
		return table.AFIPv6, nil
	default:
		return table.AFUnspecified, fmt.Errorf("unknown address family: %d", int32(af))
	}
}

func toPBDataPlane(dp table.DataPlane) pb.DataPlane {
	switch dp {
	case table.DPSRMPLS:
		return pb.DataPlane_DATA_PLANE_SR_MPLS
	case table.DPSRv6:
		return pb.DataPlane_DATA_PLANE_SRV6
	default:
		return pb.DataPlane_DATA_PLANE_UNSPECIFIED
	}
}

// fromPBDataPlane rejects enum values not declared in the protobuf schema.
func fromPBDataPlane(dp pb.DataPlane) (table.DataPlane, error) {
	switch dp {
	case pb.DataPlane_DATA_PLANE_UNSPECIFIED:
		return table.DPUnspecified, nil
	case pb.DataPlane_DATA_PLANE_SR_MPLS:
		return table.DPSRMPLS, nil
	case pb.DataPlane_DATA_PLANE_SRV6:
		return table.DPSRv6, nil
	default:
		return table.DPUnspecified, fmt.Errorf("unknown data plane: %d", int32(dp))
	}
}

func toPBMetricType(metricType table.MetricType) pb.MetricType {
	switch metricType {
	case table.IGPMetric:
		return pb.MetricType_METRIC_TYPE_IGP
	case table.TEMetric:
		return pb.MetricType_METRIC_TYPE_TE
	case table.DelayMetric:
		return pb.MetricType_METRIC_TYPE_DELAY
	case table.HopcountMetric:
		return pb.MetricType_METRIC_TYPE_HOPCOUNT
	case table.MinDelayMetric:
		return pb.MetricType_METRIC_TYPE_MIN_DELAY
	default:
		return pb.MetricType_METRIC_TYPE_UNSPECIFIED
	}
}

func toPBPolicyState(state table.PolicyState) pb.SRPolicyState {
	switch state {
	case table.PolicyDown:
		return pb.SRPolicyState_SR_POLICY_STATE_DOWN
	case table.PolicyUp:
		return pb.SRPolicyState_SR_POLICY_STATE_UP
	case table.PolicyActive:
		return pb.SRPolicyState_SR_POLICY_STATE_ACTIVE
	case table.PolicyUnknown:
		return pb.SRPolicyState_SR_POLICY_STATE_UNKNOWN
	default:
		return pb.SRPolicyState_SR_POLICY_STATE_UNSPECIFIED
	}
}

func convertSegment(seg table.Segment) *pb.Segment {
	pbSeg := &pb.Segment{Sid: seg.SidString(), DataPlane: dataPlaneToPB(seg)}
	switch v := seg.(type) {
	case table.SegmentSRv6:
		if v.SidAbsent {
			pbSeg.Sid = ""
			pbSeg.SidAbsent = true
		}

		if v.LocalAddr.IsValid() {
			pbSeg.LocalAddr = v.LocalAddr.String()
		}

		if v.RemoteAddr.IsValid() {
			pbSeg.RemoteAddr = v.RemoteAddr.String()
		}

		if s := v.Structure; s != nil {
			pbSeg.SidStructure = fmt.Sprintf("%d,%d,%d,%d", s.LocalBlock, s.LocalNode, s.LocalFunc, s.LocalArg)
		}

		pbSeg.Behavior = uint32(v.Behavior)
		setPBIfaceIDs(pbSeg, v.LocalIfaceID, v.RemoteIfaceID)
	case table.SegmentSRMPLS:
		if v.LocalAddr.IsValid() {
			pbSeg.LocalAddr = v.LocalAddr.String()
		}

		if v.RemoteAddr.IsValid() {
			pbSeg.RemoteAddr = v.RemoteAddr.String()
		}

		if v.SidAbsent {
			// Legacy v1 clients parse SID before checking sid_absent.
			pbSeg.Sid = "0"
			pbSeg.SidAbsent = true
		}

		setPBIfaceIDs(pbSeg, v.LocalIfaceID, v.RemoteIfaceID)
	}

	return pbSeg
}

func setPBIfaceIDs(pbSeg *pb.Segment, localIfaceID, remoteIfaceID *uint32) {
	if localIfaceID != nil {
		pbSeg.LocalIfaceId = new(*localIfaceID)
	}

	if remoteIfaceID != nil {
		pbSeg.RemoteIfaceId = new(*remoteIfaceID)
	}
}

func convertLsNode(lsNode *table.LsNode, lg *logger.Logger) *pb.LsNode {
	if lsNode == nil {
		return nil
	}

	return &pb.LsNode{
		Asn:          lsNode.ASN,
		RouterId:     lsNode.RouterID,
		IsisAreaId:   lsNode.IsisAreaID,
		Hostname:     lsNode.Hostname,
		SrgbBegin:    lsNode.SrgbBegin,
		SrgbEnd:      lsNode.SrgbEnd,
		Links:        convertLsLinks(lsNode.Links, lg),
		Prefixes:     convertLsPrefixes(lsNode.Prefixes),
		Srv6Sids:     convertLsSrv6SIDs(lsNode.SRv6SIDs),
		SrAlgorithms: convertSRAlgorithms(lsNode.SRAlgorithms),
		FlexAlgoDefs: convertFlexAlgoDefs(lsNode.FlexAlgoDefs),
	}
}

func convertSRAlgorithms(algos []table.Algorithm) []uint32 {
	if algos == nil {
		return nil
	}

	result := make([]uint32, 0, len(algos))
	for _, a := range algos {
		result = append(result, uint32(a))
	}

	return result
}

// convertFlexAlgoDefs sorts by algorithm for deterministic output.
func convertFlexAlgoDefs(defs map[table.Algorithm]*table.FlexAlgoDefinition) []*pb.LsFlexAlgoDef {
	if len(defs) == 0 {
		return nil
	}

	algos := make([]table.Algorithm, 0, len(defs))
	for a := range defs {
		algos = append(algos, a)
	}

	slices.Sort(algos)

	result := make([]*pb.LsFlexAlgoDef, 0, len(algos))
	for _, a := range algos {
		d := defs[a]
		result = append(result, &pb.LsFlexAlgoDef{
			Algorithm:          uint32(d.Algorithm),
			MetricType:         uint32(d.MetricType),
			MetricTypeKnown:    d.MetricTypeKnown,
			CalcType:           uint32(d.CalcType),
			Priority:           uint32(d.Priority),
			ExcludeAnyAffinity: d.ExcludeAny,
			IncludeAnyAffinity: d.IncludeAny,
			IncludeAllAffinity: d.IncludeAll,
			DefinitionFlags:    d.Flags,
			ExcludeSrlg:        d.ExcludeSRLG,
			Unsupported:        d.Unsupported,
		})
	}

	return result
}

func convertLsLinks(links []*table.LsLink, lg *logger.Logger) []*pb.LsLink {
	if links == nil {
		return nil
	}

	result := make([]*pb.LsLink, 0, len(links))
	for _, link := range links {
		if link == nil || link.Local.Node == nil || link.Remote.Node == nil {
			lg.Debug("skip link with nil node", logger.Any("link", link))
			continue
		}

		result = append(result, buildLsLink(link))
	}

	return result
}

func convertASLA(a *table.ASLA) *pb.LsApplicationAttributes {
	return &pb.LsApplicationAttributes{
		StandardApplications:    a.Applications.Standard,
		UserDefinedApplications: a.Applications.UserDefined,
		Affinity:                a.Attributes.Affinity,
		AffinityExtended:        a.Attributes.AffinityExtended,
		Srlgs:                   a.Attributes.SRLGs,
		TeMetric:                a.Attributes.TEMetric,
		Delay:                   a.Attributes.Delay,
		MinDelay:                a.Attributes.MinDelay,
	}
}

func buildLsLink(link *table.LsLink) *pb.LsLink {
	pbLink := &pb.LsLink{
		Local:              buildLsLinkEndpoint(link.Local),
		Remote:             buildLsLinkEndpoint(link.Remote),
		Metrics:            convertMetrics(link.Metrics),
		AdminGroup:         link.AdminGroup,
		ExtendedAdminGroup: link.ExtendedAdminGroup,
		Srlgs:              link.SRLGs,
		AslaMalformed:      link.ASLAMalformed,
	}

	for _, a := range link.ASLA {
		if a != nil {
			pbLink.Asla = append(pbLink.Asla, convertASLA(a))
		}
	}

	for _, adjSID := range link.AdjSids {
		pbLink.AdjSids = append(pbLink.AdjSids, &pb.AdjSid{
			Family: toPBAddressFamily(adjSID.Family),
			Sid:    adjSID.Sid,
		})
	}

	for _, endXSID := range link.Srv6EndXSIDs {
		if endXSID != nil {
			pbLink.Srv6EndXSids = append(pbLink.Srv6EndXSids, convertSrv6EndXSID(endXSID))
		}
	}

	return pbLink
}

// buildLsLinkEndpoint preserves each advertised address family independently.
func buildLsLinkEndpoint(e table.LinkEndpoint) *pb.LsLinkEndpoint {
	pbEndpoint := &pb.LsLinkEndpoint{
		RouterId: e.Node.RouterID,
		Asn:      e.Node.ASN,
	}

	if e.InterfaceID != nil {
		pbEndpoint.InterfaceId = new(*e.InterfaceID)
	}

	if e.IPv4.IsValid() {
		pbEndpoint.Ipv4 = e.IPv4.String()
	}

	if e.IPv6.IsValid() {
		pbEndpoint.Ipv6 = e.IPv6.String()
	}

	return pbEndpoint
}

func convertMetrics(metrics []*table.Metric) []*pb.Metric {
	if metrics == nil {
		return nil
	}

	result := make([]*pb.Metric, 0, len(metrics))
	for _, m := range metrics {
		if m != nil {
			if mt, ok := pb.MetricType_value[m.Type.String()]; ok {
				result = append(result, &pb.Metric{Type: pb.MetricType(mt), Value: m.Value})
			}
		}
	}

	return result
}

func convertLsPrefixes(prefixes []*table.LsPrefix) []*pb.LsPrefix {
	if prefixes == nil {
		return nil
	}

	result := make([]*pb.LsPrefix, 0, len(prefixes))
	for _, p := range prefixes {
		if p != nil {
			pbPrefix := &pb.LsPrefix{Prefix: p.Prefix.String()}

			for _, s := range p.SIDs {
				pbPrefix.Sids = append(pbPrefix.Sids, &pb.LsPrefixSID{
					Algorithm: uint32(s.Algorithm),
					Index:     s.Index,
					Flags:     s.Flags,
				})
			}

			result = append(result, pbPrefix)
		}
	}

	return result
}

func convertLsSrv6SIDs(sids []*table.LsSrv6SID) []*pb.LsSrv6SID {
	if sids == nil {
		return nil
	}

	result := make([]*pb.LsSrv6SID, 0, len(sids))
	for _, s := range sids {
		if s != nil {
			result = append(result, buildLsSrv6SID(s))
		}
	}

	return result
}

func buildLsSrv6SID(s *table.LsSrv6SID) *pb.LsSrv6SID {
	pbSID := &pb.LsSrv6SID{
		Sids:         make([]*pb.SID, 0, len(s.Sids)),
		MultiTopoIds: make([]*pb.MultiTopoID, 0, len(s.MultiTopoIDs)),
		SidStructure: buildSidStructure(s.SIDStructure),
	}

	for _, sid := range s.Sids {
		if sid != "" {
			pbSID.Sids = append(pbSID.Sids, &pb.SID{Sid: sid})
		}
	}

	for _, topoID := range s.MultiTopoIDs {
		pbSID.MultiTopoIds = append(pbSID.MultiTopoIds, &pb.MultiTopoID{MultiTopoId: topoID})
	}

	pbSID.EndpointBehavior = buildEndpointBehavior(s.EndpointBehavior)

	return pbSID
}

// buildEndpointBehavior returns nil for the zero value to distinguish an absent
// behavior from the End behavior (0) on the wire.
func buildEndpointBehavior(eb table.EndpointBehavior) *pb.EndpointBehavior {
	if eb == (table.EndpointBehavior{}) {
		return nil
	}

	return &pb.EndpointBehavior{
		Behavior:  uint32(eb.Behavior),
		Flags:     uint32(eb.Flags),
		Algorithm: uint32(eb.Algorithm),
	}
}

// buildSidStructure preserves SID Structure presence.
func buildSidStructure(s *table.SIDStructure) *pb.SidStructure {
	if s == nil {
		return nil
	}

	return &pb.SidStructure{
		LocalBlock: uint32(s.LocalBlock),
		LocalNode:  uint32(s.LocalNode),
		LocalFunc:  uint32(s.LocalFunc),
		LocalArg:   uint32(s.LocalArg),
	}
}

func convertSrv6EndXSID(sid *table.Srv6EndXSID) *pb.Srv6EndXSID {
	pbSID := &pb.Srv6EndXSID{
		EndpointBehavior: buildEndpointBehavior(sid.EndpointBehavior),
		Weight:           uint32(sid.Weight),
		Sids:             make([]*pb.SID, 0, len(sid.Sids)),
		SidStructure:     buildSidStructure(sid.Srv6SIDStructure),
	}

	for _, s := range sid.Sids {
		if s != "" {
			pbSID.Sids = append(pbSID.Sids, &pb.SID{Sid: s})
		}
	}

	return pbSID
}
