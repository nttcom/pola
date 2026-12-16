// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

// Package grpc provides the pola CLI's gRPC client for the PCE server API.
package grpc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	pb "github.com/nttcom/pola/api/pola/v1"
	"github.com/nttcom/pola/internal/safecast"
	"github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

const unknownDisplayValue = "unknown"

func withTimeout() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Second)
}

// Capability tokens.
const (
	CapTokenStateful      = "Stateful"
	CapTokenUpdate        = "Update"
	CapTokenInstantiation = "Instantiation"
)

// AssocTypeToken returns the capability token for an association type.
func AssocTypeToken(assocType uint32) string {
	return fmt.Sprintf("AssocType:%d", assocType)
}

// UnknownTLVToken returns the capability token for an unknown TLV type.
func UnknownTLVToken(tlvType uint32) string {
	return fmt.Sprintf("unknown_type_%d", tlvType)
}

// StatefulCapability holds the RFC 8231/8232 Stateful PCE capability flags.
type StatefulCapability struct {
	LSPUpdate            bool `json:"LSPUpdate"`
	IncludeDBVersion     bool `json:"IncludeDBVersion"`
	LSPInstantiation     bool `json:"LSPInstantiation"`
	TriggeredResync      bool `json:"TriggeredResync"`
	DeltaLSPSync         bool `json:"DeltaLSPSync"`
	TriggeredInitialSync bool `json:"TriggeredInitialSync"`
	Color                bool `json:"Color"`
}

// Strings returns the human-readable flags for this capability.
func (c StatefulCapability) Strings() []string {
	ret := []string{CapTokenStateful}
	if c.LSPUpdate {
		ret = append(ret, CapTokenUpdate)
	}

	if c.IncludeDBVersion {
		ret = append(ret, "Include-DB-Ver")
	}

	if c.LSPInstantiation {
		ret = append(ret, CapTokenInstantiation)
	}

	if c.TriggeredResync {
		ret = append(ret, "Triggered-Resync")
	}

	if c.DeltaLSPSync {
		ret = append(ret, "Delta-LSP-Sync")
	}

	if c.TriggeredInitialSync {
		ret = append(ret, "Triggered-Initial-Sync")
	}

	if c.Color {
		ret = append(ret, "Color")
	}

	return ret
}

// SRCapability holds the RFC 8664 SR-PCE capability flags.
type SRCapability struct {
	UnlimitedMSD bool    `json:"UnlimitedMSD"`
	NAISupported bool    `json:"NAISupported"`
	MSD          *uint32 `json:"MSD"`
}

// Strings returns the human-readable flags for this capability.
func (c SRCapability) Strings() []string {
	ret := []string{"SR"}

	switch {
	case c.UnlimitedMSD:
		ret = append(ret, "Unlimited-SID-Depth")
	case c.MSD != nil:
		ret = append(ret, fmt.Sprintf("MSD=%d", *c.MSD))
	}

	if c.NAISupported {
		ret = append(ret, "SR-NAI-Supported")
	}

	return ret
}

// MSD is an MSD-Type and MSD-Value pair.
type MSD struct {
	Type  uint32 `json:"Type"`
	Value uint32 `json:"Value"`
}

// msdTypeNames maps SRv6 MSD types to their IANA names.
var msdTypeNames = map[uint32]string{
	41: "SRH-Max-SL",
	42: "SRH-Max-End-Pop",
	44: "SRH-Max-H-Encaps",
	45: "SRH-Max-End-D",
}

// MSDToken returns a human-readable token for an MSD pair.
func MSDToken(msdType, value uint32) string {
	if name, ok := msdTypeNames[msdType]; ok {
		return fmt.Sprintf("%s=%d", name, value)
	}

	return fmt.Sprintf("MSD-Type-%d=%d", msdType, value)
}

// SRv6Capability holds the RFC 9603 SRv6-PCE capability flags.
type SRv6Capability struct {
	NAISupported bool  `json:"NAISupported"`
	MSDs         []MSD `json:"MSDs"`
}

// Strings returns the human-readable flags for this capability.
func (c SRv6Capability) Strings() []string {
	ret := []string{"SRv6"}
	if c.NAISupported {
		ret = append(ret, "SRv6-NAI-Supported")
	}

	for _, msd := range c.MSDs {
		ret = append(ret, MSDToken(msd.Type, msd.Value))
	}

	return ret
}

// PathSetupTypeCapability holds advertised Path Setup Types and their capabilities.
type PathSetupTypeCapability struct {
	PathSetupTypes  []uint32     `json:"PathSetupTypes"`
	SubCapabilities []Capability `json:"SubCapabilities"`
}

// Strings returns the human-readable flags for this capability.
func (c PathSetupTypeCapability) Strings() []string {
	var ret []string

	for _, pst := range c.PathSetupTypes {
		switch pst {
		case 1:
			ret = append(ret, "SR-TE")
		case 3:
			ret = append(ret, "SRv6-TE")
		}
	}

	return ret
}

// AssocTypeListCapability holds the raw Association types advertised by the peer.
type AssocTypeListCapability struct {
	AssocTypes []uint32 `json:"AssocTypes"`
}

// Strings returns the human-readable flags for this capability.
func (c AssocTypeListCapability) Strings() []string {
	ret := make([]string, 0, len(c.AssocTypes))
	for _, at := range c.AssocTypes {
		ret = append(ret, AssocTypeToken(at))
	}

	return ret
}

// LSPDBVersionCapability holds the LSP-DB version number advertised by the peer.
type LSPDBVersionCapability struct {
	VersionNumber uint64 `json:"VersionNumber"`
}

// Strings returns the human-readable flags for this capability.
func (c LSPDBVersionCapability) Strings() []string {
	return []string{"LSP-DB-VERSION"}
}

// MultipathCapability holds the multipath capability flags
// (draft-ietf-pce-multipath).
type MultipathCapability struct {
	MaxMultipaths uint32 `json:"MaxMultipaths"`
	Weighted      bool   `json:"Weighted"`
	OppositeDir   bool   `json:"OppositeDir"`
	ForwardClass  bool   `json:"ForwardClass"`
	CompositePath bool   `json:"CompositePath"`
}

// Strings returns the human-readable flags for this capability.
func (c MultipathCapability) Strings() []string {
	ret := []string{"Multipath", fmt.Sprintf("MaxMultipaths=%d", c.MaxMultipaths)}
	if c.Weighted {
		ret = append(ret, "Weighted")
	}

	if c.OppositeDir {
		ret = append(ret, "OppositeDir")
	}

	if c.ForwardClass {
		ret = append(ret, "ForwardClass")
	}

	if c.CompositePath {
		ret = append(ret, "CompositePath")
	}

	return ret
}

// VendorInformationCapability holds the enterprise number of a vendor-specific capability TLV.
type VendorInformationCapability struct {
	EnterpriseNumber uint32 `json:"EnterpriseNumber"`
}

// Strings returns the human-readable flags for this capability.
func (c VendorInformationCapability) Strings() []string {
	return []string{pcep.EnterpriseNumber(c.EnterpriseNumber).DisplayLabel()}
}

// UnknownCapability holds the raw TLV type of a capability Pola does not recognize.
type UnknownCapability struct {
	TLVType uint32 `json:"TLVType"`
}

// Strings returns a human-readable representation of this capability.
func (c UnknownCapability) Strings() []string {
	return []string{UnknownTLVToken(c.TLVType)}
}

// capabilityDetail is implemented by every typed capability detail above.
type capabilityDetail interface {
	Strings() []string
}

// Capability represents a PCEP capability with optional detailed information.
type Capability struct {
	Type   string           `json:"Type"`
	Detail capabilityDetail `json:"Detail"`
}

// Strings returns a human-readable representation of this capability.
func (c Capability) Strings() []string {
	if c.Detail == nil {
		return []string{c.Type}
	}

	return c.Detail.Strings()
}

// SessionTimers holds the timers advertised by a PCEP speaker.
type SessionTimers struct {
	Keepalive uint32 `json:"Keepalive"`
	DeadTimer uint32 `json:"DeadTimer"`
}

// EffectiveTimers holds the timers currently applied by Pola.
// Keepalive and DeadTimer are nil until the session reaches SESSION_STATE_UP.
type EffectiveTimers struct {
	Keepalive *uint32 `json:"Keepalive"`
	DeadTimer *uint32 `json:"DeadTimer"`
}

// MessageCounter mirrors one RFC 9826 sent/rcvd counter pair.
type MessageCounter struct {
	Sent uint64 `json:"Sent"`
	Rcvd uint64 `json:"Rcvd"`
}

// SessionStats contains per-session PCEP statistics.
type SessionStats struct {
	Open             MessageCounter `json:"Open"`
	Keepalive        MessageCounter `json:"Keepalive"`
	Close            MessageCounter `json:"Close"`
	PCErr            MessageCounter `json:"PCErr"`
	PCNtf            MessageCounter `json:"PCNtf"`
	PCReq            MessageCounter `json:"PCReq"`
	PCRep            MessageCounter `json:"PCRep"`
	Report           MessageCounter `json:"Report"`
	Update           MessageCounter `json:"Update"`
	Initiate         MessageCounter `json:"Initiate"`
	UnrecognizedRcvd uint64         `json:"UnrecognizedRcvd"`
	CorruptRcvd      uint64         `json:"CorruptRcvd"`
	SessSetupOK      uint64         `json:"SessSetupOK"`
	SessSetupFail    uint64         `json:"SessSetupFail"`
}

// Session represents a PCEP session.
type Session struct {
	PeerAddr          netip.Addr      `json:"PeerAddr"`
	State             string          `json:"State"`
	LocalSessionID    *uint32         `json:"LocalSessionID"`
	PeerSessionID     *uint32         `json:"PeerSessionID"`
	LocalTimers       *SessionTimers  `json:"LocalTimers"`
	PeerTimers        *SessionTimers  `json:"PeerTimers"`
	EffectiveTimers   EffectiveTimers `json:"EffectiveTimers"`
	PccType           string          `json:"PccType"`
	LocalCapabilities []Capability    `json:"LocalCapabilities"`
	PeerCapabilities  []Capability    `json:"PeerCapabilities"`
	Initiator         string          `json:"Initiator"`
	TransportAuth     string          `json:"TransportAuth"`
	SyncState         string          `json:"SyncState"`
	CreatedAt         time.Time       `json:"CreatedAt"`
	EstablishedAt     time.Time       `json:"EstablishedAt"`
	UptimeNanos       int64           `json:"UptimeNanos"`
	Stats             *SessionStats   `json:"Stats"`
}

// SRPolicySession groups SR Policies by PCEP peer.
type SRPolicySession struct {
	PeerAddr   netip.Addr       `json:"PeerAddr"`
	State      string           `json:"State"`
	SyncState  string           `json:"SyncState"`
	SRPolicies []table.SRPolicy `json:"SRPolicies"`
}

// capabilityFromPB converts a gRPC Capability into its typed client-side representation.
func capabilityFromPB(c *pb.Capability) Capability {
	capability := Capability{Type: strings.TrimPrefix(c.GetType().String(), "CAPABILITY_TYPE_")}
	switch detail := c.GetDetail().(type) {
	case *pb.Capability_Stateful:
		capability.Detail = StatefulCapability{
			LSPUpdate:            detail.Stateful.GetLspUpdate(),
			IncludeDBVersion:     detail.Stateful.GetIncludeDbVersion(),
			LSPInstantiation:     detail.Stateful.GetLspInstantiation(),
			TriggeredResync:      detail.Stateful.GetTriggeredResync(),
			DeltaLSPSync:         detail.Stateful.GetDeltaLspSync(),
			TriggeredInitialSync: detail.Stateful.GetTriggeredInitialSync(),
			Color:                detail.Stateful.GetColor(),
		}
	case *pb.Capability_Sr:
		capability.Detail = SRCapability{
			UnlimitedMSD: detail.Sr.GetUnlimitedMsd(),
			NAISupported: detail.Sr.GetNaiSupported(),
			MSD:          detail.Sr.Msd,
		}
	case *pb.Capability_Srv6:
		srv6 := SRv6Capability{NAISupported: detail.Srv6.GetNaiSupported()}
		for _, msd := range detail.Srv6.GetMsds() {
			srv6.MSDs = append(srv6.MSDs, MSD{Type: msd.GetType(), Value: msd.GetValue()})
		}

		capability.Detail = srv6
	case *pb.Capability_PathSetupType:
		pst := PathSetupTypeCapability{PathSetupTypes: detail.PathSetupType.GetPathSetupTypes()}
		for _, sub := range detail.PathSetupType.GetSubCapabilities() {
			pst.SubCapabilities = append(pst.SubCapabilities, capabilityFromPB(sub))
		}

		capability.Detail = pst
	case *pb.Capability_AssocTypeList:
		capability.Detail = AssocTypeListCapability{AssocTypes: detail.AssocTypeList.GetAssocTypes()}
	case *pb.Capability_LspDbVersion:
		capability.Detail = LSPDBVersionCapability{VersionNumber: detail.LspDbVersion.GetVersionNumber()}
	case *pb.Capability_Multipath:
		capability.Detail = MultipathCapability{
			MaxMultipaths: detail.Multipath.GetMaxMultipaths(),
			Weighted:      detail.Multipath.GetWeighted(),
			OppositeDir:   detail.Multipath.GetOppositeDir(),
			ForwardClass:  detail.Multipath.GetForwardClass(),
			CompositePath: detail.Multipath.GetCompositePath(),
		}
	case *pb.Capability_VendorInformation:
		capability.Detail = VendorInformationCapability{EnterpriseNumber: detail.VendorInformation.GetEnterpriseNumber()}
	case *pb.Capability_Unknown:
		capability.Detail = UnknownCapability{TLVType: detail.Unknown.GetTlvType()}
	}

	return capability
}

func sessionFromPB(pbss *pb.Session) (Session, error) {
	addr, ok := netip.AddrFromSlice(pbss.GetPeerAddr())
	if !ok {
		return Session{}, fmt.Errorf("invalid session address: %v", pbss.GetPeerAddr())
	}

	ss := Session{
		PeerAddr:          addr,
		State:             sessionStateFromPB(pbss.GetState()),
		PccType:           strings.TrimPrefix(pbss.GetPccType().String(), "PCC_TYPE_"),
		LocalCapabilities: []Capability{},
		PeerCapabilities:  []Capability{},
	}
	if v, ok := pb.EffectiveKeepalive(pbss.GetState(), pbss.GetEffectiveTimers()); ok {
		ss.EffectiveTimers.Keepalive = new(v)
	}

	if v, ok := pb.EffectiveDeadTimer(pbss.GetState(), pbss.GetEffectiveTimers()); ok {
		ss.EffectiveTimers.DeadTimer = new(v)
	}

	if pbss.LocalSessionId != nil {
		ss.LocalSessionID = new(pbss.GetLocalSessionId())
	}

	if pbss.PeerSessionId != nil {
		ss.PeerSessionID = new(pbss.GetPeerSessionId())
	}

	if t := pbss.GetLocalTimers(); t != nil {
		ss.LocalTimers = &SessionTimers{Keepalive: t.GetKeepalive(), DeadTimer: t.GetDeadTimer()}
	}

	if t := pbss.GetPeerTimers(); t != nil {
		ss.PeerTimers = &SessionTimers{Keepalive: t.GetKeepalive(), DeadTimer: t.GetDeadTimer()}
	}

	for _, c := range pbss.GetLocalCapabilities() {
		ss.LocalCapabilities = append(ss.LocalCapabilities, capabilityFromPB(c))
	}

	for _, c := range pbss.GetPeerCapabilities() {
		ss.PeerCapabilities = append(ss.PeerCapabilities, capabilityFromPB(c))
	}

	ss.Initiator = initiatorFromPB(pbss.GetInitiator())
	ss.TransportAuth = transportAuthFromPB(pbss.GetTransportAuth())

	ss.SyncState = syncStateFromPB(pbss.GetSyncState())
	if n := pbss.GetCreatedAtUnixNano(); n != 0 {
		ss.CreatedAt = time.Unix(0, n)
	}

	if n := pbss.GetEstablishedAtUnixNano(); n != 0 {
		ss.EstablishedAt = time.Unix(0, n)
	}

	ss.UptimeNanos = pbss.GetUptimeNanos()
	if s := pbss.GetStats(); s != nil {
		ss.Stats = sessionStatsFromPB(s)
	}

	return ss, nil
}

func transportAuthFromPB(auth pb.TransportAuth) string {
	switch auth {
	case pb.TransportAuth_TRANSPORT_AUTH_NONE:
		return "none"
	case pb.TransportAuth_TRANSPORT_AUTH_TCP_MD5:
		return "tcp-md5"
	default:
		return unknownDisplayValue
	}
}

func initiatorFromPB(initiator pb.SessionInitiator) string {
	switch initiator {
	case pb.SessionInitiator_SESSION_INITIATOR_LOCAL:
		return "local"
	case pb.SessionInitiator_SESSION_INITIATOR_REMOTE:
		return "remote"
	default:
		return unknownDisplayValue
	}
}

func sessionStateFromPB(state pb.SessionState) string {
	switch state {
	case pb.SessionState_SESSION_STATE_UP:
		return "up"
	case pb.SessionState_SESSION_STATE_TCP_PENDING:
		return "tcp-pending"
	case pb.SessionState_SESSION_STATE_OPEN_WAIT:
		return "open-wait"
	case pb.SessionState_SESSION_STATE_KEEP_WAIT:
		return "keep-wait"
	default:
		return unknownDisplayValue
	}
}

func syncStateFromPB(state pb.LspDbSyncState) string {
	switch state {
	case pb.LspDbSyncState_LSP_DB_SYNC_STATE_PENDING:
		return "pending"
	case pb.LspDbSyncState_LSP_DB_SYNC_STATE_ONGOING:
		return "ongoing"
	case pb.LspDbSyncState_LSP_DB_SYNC_STATE_FINISHED:
		return "finished"
	default:
		return unknownDisplayValue
	}
}

func messageCounterFromPB(c *pb.MessageCounter) MessageCounter {
	return MessageCounter{Sent: c.GetSent(), Rcvd: c.GetRcvd()}
}

func sessionStatsFromPB(s *pb.SessionStats) *SessionStats {
	return &SessionStats{
		Open:             messageCounterFromPB(s.GetOpen()),
		Keepalive:        messageCounterFromPB(s.GetKeepalive()),
		Close:            messageCounterFromPB(s.GetClose()),
		PCErr:            messageCounterFromPB(s.GetPcerr()),
		PCNtf:            messageCounterFromPB(s.GetPcntf()),
		PCReq:            messageCounterFromPB(s.GetPcreq()),
		PCRep:            messageCounterFromPB(s.GetPcrep()),
		Report:           messageCounterFromPB(s.GetReport()),
		Update:           messageCounterFromPB(s.GetUpdate()),
		Initiate:         messageCounterFromPB(s.GetInitiate()),
		UnrecognizedRcvd: s.GetUnrecognizedRcvd(),
		CorruptRcvd:      s.GetCorruptRcvd(),
		SessSetupOK:      s.GetSessSetupOk(),
		SessSetupFail:    s.GetSessSetupFail(),
	}
}

// GetSessions retrieves PCEP sessions, optionally filtered by peer address.
func GetSessions(client pb.PCEServiceClient, addr netip.Addr, includeStats bool) ([]Session, error) {
	ctx, cancel := withTimeout()
	defer cancel()

	req := &pb.GetSessionListRequest{IncludeStats: includeStats}
	if addr.IsValid() {
		req.PeerAddr = addr.AsSlice()
	}

	ret, err := client.GetSessionList(ctx, req)
	if err != nil {
		return nil, err
	}

	var sessions []Session

	for _, pbss := range ret.GetSessions() {
		ss, err := sessionFromPB(pbss)
		if err != nil {
			return nil, err
		}

		sessions = append(sessions, ss)
	}

	return sessions, nil
}

// DeleteSession requests deletion of a PCEP session.
func DeleteSession(client pb.PCEServiceClient, req *pb.DeleteSessionRequest) error {
	ctx, cancel := withTimeout()
	defer cancel()

	_, err := client.DeleteSession(ctx, req)
	if err != nil {
		return err
	}

	return nil
}

// GetSRPolicyList returns SR Policies grouped by PCEP peer,
// optionally filtered by peer address.
func GetSRPolicyList(client pb.PCEServiceClient, peerAddr netip.Addr) ([]SRPolicySession, error) {
	ctx, cancel := withTimeout()
	defer cancel()

	req := &pb.GetSRPolicyListRequest{}
	if peerAddr.IsValid() {
		req.PeerAddr = peerAddr.AsSlice()
	}

	ret, err := client.GetSRPolicyList(ctx, req)
	if err != nil {
		return nil, err
	}

	sessions := make([]SRPolicySession, 0, len(ret.GetSessions()))
	for _, pbSession := range ret.GetSessions() {
		addr, ok := netip.AddrFromSlice(pbSession.GetPeerAddr())
		if !ok {
			return nil, fmt.Errorf("invalid session address: %v", pbSession.GetPeerAddr())
		}

		ss := SRPolicySession{
			PeerAddr:  addr,
			State:     sessionStateFromPB(pbSession.GetState()),
			SyncState: syncStateFromPB(pbSession.GetSyncState()),
		}

		ss.SRPolicies = make([]table.SRPolicy, 0, len(pbSession.GetSrPolicies()))
		for _, p := range pbSession.GetSrPolicies() {
			policy, err := convertSRPolicy(p)
			if err != nil {
				return nil, err
			}

			ss.SRPolicies = append(ss.SRPolicies, policy)
		}

		sessions = append(sessions, ss)
	}

	return sessions, nil
}

func convertSRPolicy(p *pb.SRPolicy) (table.SRPolicy, error) {
	headend, ok := netip.AddrFromSlice(p.GetHeadend())
	if !ok {
		return table.SRPolicy{}, fmt.Errorf("invalid SR policy headend address: %v", p.GetHeadend())
	}

	endpoint, ok := netip.AddrFromSlice(p.GetEndpoint())
	if !ok {
		return table.SRPolicy{}, fmt.Errorf("invalid SR policy endpoint address: %v", p.GetEndpoint())
	}

	segmentList := make([]table.Segment, 0, len(p.GetSegmentList()))
	for _, s := range p.GetSegmentList() {
		seg, err := segmentFromPB(s)
		if err != nil {
			return table.SRPolicy{}, err
		}

		segmentList = append(segmentList, seg)
	}

	lspID, err := safecast.Uint16(p.GetLspId(), "SR policy LSP-ID")
	if err != nil {
		return table.SRPolicy{}, err
	}

	candidatePath, err := candidatePathFromPB(p.GetCandidatePath())
	if err != nil {
		return table.SRPolicy{}, err
	}

	return table.SRPolicy{
		PlspID:           p.GetPlspId(),
		Name:             p.GetPolicyName(),
		SegmentList:      segmentList,
		Headend:          headend,
		Endpoint:         endpoint,
		HeadendRouterID:  p.GetHeadendRouterId(),
		EndpointRouterID: p.GetEndpointRouterId(),
		Color:            p.Color,
		CandidatePath:    candidatePath,
		LSPID:            lspID,
		State:            policyStateFromPB(p.GetState()),
	}, nil
}

func waypointsFromPB(pbWaypoints []*pb.Waypoint) []table.Waypoint {
	if len(pbWaypoints) == 0 {
		return nil
	}

	waypoints := make([]table.Waypoint, 0, len(pbWaypoints))
	for _, w := range pbWaypoints {
		waypoints = append(waypoints, table.Waypoint{RouterID: w.GetRouterId(), SID: w.GetSid()})
	}

	return waypoints
}

func candidatePathFromPB(cp *pb.CandidatePath) (table.CandidatePath, error) {
	var tableCP table.CandidatePath
	if cp != nil {
		tableCP.Preference = cp.Preference
	}

	switch v := cp.GetPath().(type) {
	case *pb.CandidatePath_Dynamic:
		algo, err := safecast.Uint8(v.Dynamic.GetAlgorithm(), "Dynamic path algorithm")
		if err != nil {
			return table.CandidatePath{}, err
		}

		tableCP.Dynamic = &table.DynamicPath{
			Metric: metricTypeFromPB(v.Dynamic.GetMetric()),
			Plane: table.Plane{
				Family:    fromPBAddressFamily(v.Dynamic.GetUnderlayFamily()),
				DataPlane: fromPBDataPlane(v.Dynamic.GetDataPlane()),
				Algorithm: table.Algorithm(algo),
			},
			Waypoints: waypointsFromPB(v.Dynamic.GetWaypoints()),
		}
	case *pb.CandidatePath_Explicit:
		segmentList := make([]table.Segment, 0, len(v.Explicit.GetSegmentList()))
		for _, s := range v.Explicit.GetSegmentList() {
			seg, err := segmentFromPB(s)
			if err != nil {
				return table.CandidatePath{}, err
			}

			segmentList = append(segmentList, seg)
		}

		tableCP.Explicit = &table.ExplicitPath{SegmentList: segmentList}
	}

	return tableCP, nil
}

func fromPBDataPlane(dp pb.DataPlane) table.DataPlane {
	switch dp {
	case pb.DataPlane_DATA_PLANE_SR_MPLS:
		return table.DPSRMPLS
	case pb.DataPlane_DATA_PLANE_SRV6:
		return table.DPSRv6
	default:
		return table.DPUnspecified
	}
}

func sidStructureFromPB(s *pb.SidStructure) (*table.SIDStructure, error) {
	if s == nil {
		return nil, nil
	}

	localBlock, err := safecast.Uint8(s.GetLocalBlock(), "SID structure LocalBlock")
	if err != nil {
		return nil, err
	}

	localNode, err := safecast.Uint8(s.GetLocalNode(), "SID structure LocalNode")
	if err != nil {
		return nil, err
	}

	localFunc, err := safecast.Uint8(s.GetLocalFunc(), "SID structure LocalFunc")
	if err != nil {
		return nil, err
	}

	localArg, err := safecast.Uint8(s.GetLocalArg(), "SID structure LocalArg")
	if err != nil {
		return nil, err
	}

	return &table.SIDStructure{
		LocalBlock: localBlock,
		LocalNode:  localNode,
		LocalFunc:  localFunc,
		LocalArg:   localArg,
	}, nil
}

func policyStateFromPB(state pb.SRPolicyState) table.PolicyState {
	switch state {
	case pb.SRPolicyState_SR_POLICY_STATE_DOWN:
		return table.PolicyDown
	case pb.SRPolicyState_SR_POLICY_STATE_UP:
		return table.PolicyUp
	case pb.SRPolicyState_SR_POLICY_STATE_ACTIVE:
		return table.PolicyActive
	case pb.SRPolicyState_SR_POLICY_STATE_UNKNOWN:
		return table.PolicyUnknown
	default:
		return ""
	}
}

func metricTypeFromPB(metricType pb.MetricType) table.MetricType {
	switch metricType {
	case pb.MetricType_METRIC_TYPE_IGP:
		return table.IGPMetric
	case pb.MetricType_METRIC_TYPE_TE:
		return table.TEMetric
	case pb.MetricType_METRIC_TYPE_DELAY:
		return table.DelayMetric
	case pb.MetricType_METRIC_TYPE_HOPCOUNT:
		return table.HopcountMetric
	case pb.MetricType_METRIC_TYPE_MIN_DELAY:
		return table.MinDelayMetric
	default:
		return table.UnspecifiedMetric
	}
}

func segmentFromPB(s *pb.Segment) (table.Segment, error) {
	seg, err := parseSegmentSID(s)
	if err != nil {
		return nil, err
	}

	switch v := seg.(type) {
	case table.SegmentSRv6:
		return srv6SegmentFromPB(s, v)
	case table.SegmentSRMPLS:
		return srMPLSSegmentFromPB(s, v)
	default:
		return nil, fmt.Errorf("unsupported segment type for SID %q", s.GetSid())
	}
}

// parseSegmentSID builds a segment from its SID or, for SID-absent
// segments, from its data plane.
func parseSegmentSID(s *pb.Segment) (table.Segment, error) {
	if !s.GetSidAbsent() {
		seg, err := table.NewSegment(s.GetSid())
		if err != nil {
			return nil, fmt.Errorf("parse segment SID %q: %w", s.GetSid(), err)
		}

		return seg, nil
	}

	switch s.GetDataPlane() {
	case pb.DataPlane_DATA_PLANE_SR_MPLS:
		return table.NewSIDAbsentSegmentSRMPLS(), nil
	case pb.DataPlane_DATA_PLANE_SRV6:
		return table.NewSIDAbsentSegmentSRv6(), nil
	case pb.DataPlane_DATA_PLANE_UNSPECIFIED:
		// Older daemons send SR-MPLS SID-absent segments as sid "0" without data_plane.
		legacy, parseErr := table.NewSegment(s.GetSid())
		if _, ok := legacy.(table.SegmentSRMPLS); parseErr != nil || !ok {
			return nil, unsupportedSIDAbsentDataPlane(s)
		}

		return table.NewSIDAbsentSegmentSRMPLS(), nil
	default:
		return nil, unsupportedSIDAbsentDataPlane(s)
	}
}

func unsupportedSIDAbsentDataPlane(s *pb.Segment) error {
	return fmt.Errorf("segment without a SID has unsupported data plane %s", s.GetDataPlane())
}

func srv6SegmentFromPB(s *pb.Segment, v table.SegmentSRv6) (table.Segment, error) {
	var err error

	v.LocalAddr, err = parseOptionalAddr("SRv6 local address", s.GetLocalAddr())
	if err != nil {
		return nil, err
	}

	v.RemoteAddr, err = parseOptionalAddr("SRv6 remote address", s.GetRemoteAddr())
	if err != nil {
		return nil, err
	}

	structure, err := table.ParseSIDStructure(s.GetSidStructure())
	if err != nil {
		return nil, fmt.Errorf("invalid SID structure for SID %q: %w", s.GetSid(), err)
	}

	v.Structure = structure

	behavior, err := safecast.Uint16(s.GetBehavior(), "segment behavior")
	if err != nil {
		return nil, err
	}

	v.Behavior = behavior
	v.LocalIfaceID, v.RemoteIfaceID = s.LocalIfaceId, s.RemoteIfaceId

	return v, nil
}

func srMPLSSegmentFromPB(s *pb.Segment, v table.SegmentSRMPLS) (table.Segment, error) {
	var err error

	v.LocalAddr, err = parseOptionalAddr("SR-MPLS local address", s.GetLocalAddr())
	if err != nil {
		return nil, err
	}

	v.RemoteAddr, err = parseOptionalAddr("SR-MPLS remote address", s.GetRemoteAddr())
	if err != nil {
		return nil, err
	}

	v.LocalIfaceID, v.RemoteIfaceID = s.LocalIfaceId, s.RemoteIfaceId

	return v, nil
}

// parseOptionalAddr parses an IP address, treating an empty string as unset.
func parseOptionalAddr(field, s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid %s %q: %w", field, s, err)
	}

	return addr, nil
}

// CreateSRPolicy sends a create SR policy request to the PCE server.
func CreateSRPolicy(client pb.PCEServiceClient, req *pb.CreateSRPolicyRequest) error {
	ctx, cancel := withTimeout()
	defer cancel()

	_, err := client.CreateSRPolicy(ctx, req)

	return err
}

// DeleteSRPolicy sends a delete SR policy request to the PCE server.
func DeleteSRPolicy(client pb.PCEServiceClient, req *pb.DeleteSRPolicyRequest) error {
	ctx, cancel := withTimeout()
	defer cancel()

	_, err := client.DeleteSRPolicy(ctx, req)

	return err
}

// GetTED retrieves the Traffic Engineering Database (TED) from the PCE server.
func GetTED(client pb.PCEServiceClient) (*table.LsTED, error) {
	ctx, cancel := withTimeout()
	defer cancel()

	ret, err := client.GetTED(ctx, &pb.GetTEDRequest{})
	if err != nil {
		return nil, err
	}

	if !ret.GetEnabled() {
		return nil, nil
	}

	ted := &table.LsTED{
		Nodes: make(map[string]*table.LsNode),
	}

	if err := initializeLsNodes(ted, ret.GetNodes()); err != nil {
		return nil, err
	}

	for _, node := range ret.GetNodes() {
		if err := addLsNode(ted, node); err != nil {
			return nil, err
		}
	}

	return ted, nil
}

// initializeLsNodes initializes LsNodes in the LsTED table.
func initializeLsNodes(ted *table.LsTED, nodes []*pb.LsNode) error {
	for _, node := range nodes {
		lsNode := table.NewLsNode(node.GetAsn(), node.GetRouterId())
		lsNode.Hostname = node.GetHostname()
		lsNode.IsisAreaID = node.GetIsisAreaId()
		lsNode.SrgbBegin = node.GetSrgbBegin()
		lsNode.SrgbEnd = node.GetSrgbEnd()

		for _, a := range node.GetSrAlgorithms() {
			algo, err := safecast.Uint8(a, "SR algorithm")
			if err != nil {
				return err
			}

			lsNode.SRAlgorithms = append(lsNode.SRAlgorithms, table.Algorithm(algo))
		}

		defs, err := flexAlgoDefsFromPB(node.GetFlexAlgoDefs())
		if err != nil {
			return err
		}

		lsNode.FlexAlgoDefs = defs

		ted.Nodes[lsNode.RouterID] = lsNode
	}

	return nil
}

func flexAlgoDefsFromPB(defs []*pb.LsFlexAlgoDef) (map[table.Algorithm]*table.FlexAlgoDefinition, error) {
	if len(defs) == 0 {
		return nil, nil
	}

	out := make(map[table.Algorithm]*table.FlexAlgoDefinition, len(defs))

	for _, d := range defs {
		algo, err := safecast.Uint8(d.GetAlgorithm(), "Flex-Algo algorithm")
		if err != nil {
			return nil, err
		}

		metricType, err := safecast.Uint8(d.GetMetricType(), "Flex-Algo metric type")
		if err != nil {
			return nil, err
		}

		calcType, err := safecast.Uint8(d.GetCalcType(), "Flex-Algo calculation type")
		if err != nil {
			return nil, err
		}

		priority, err := safecast.Uint8(d.GetPriority(), "Flex-Algo priority")
		if err != nil {
			return nil, err
		}

		out[table.Algorithm(algo)] = &table.FlexAlgoDefinition{
			Algorithm:       table.Algorithm(algo),
			MetricType:      metricType,
			MetricTypeKnown: d.GetMetricTypeKnown(),
			CalcType:        calcType,
			Priority:        priority,
			ExcludeAny:      table.Affinity(d.GetExcludeAnyAffinity()),
			IncludeAny:      table.Affinity(d.GetIncludeAnyAffinity()),
			IncludeAll:      table.Affinity(d.GetIncludeAllAffinity()),
			ExcludeSRLG:     d.GetExcludeSrlg(),
			Flags:           d.GetDefinitionFlags(),
			Unsupported:     d.GetUnsupported(),
		}
	}

	return out, nil
}

func addLsNode(ted *table.LsTED, node *pb.LsNode) error {
	for _, link := range node.GetLinks() {
		localNode := ted.Nodes[link.GetLocal().GetRouterId()]
		remoteNode := ted.Nodes[link.GetRemote().GetRouterId()]

		lsLink, err := createLsLink(localNode, remoteNode, link)
		if err != nil {
			return err
		}

		ted.Nodes[node.GetRouterId()].Links = append(ted.Nodes[node.GetRouterId()].Links, lsLink)
	}

	for _, prefix := range node.GetPrefixes() {
		lsPrefix, err := createLsPrefix(ted.Nodes[node.GetRouterId()], prefix)
		if err != nil {
			return err
		}

		ted.Nodes[node.GetRouterId()].Prefixes = append(ted.Nodes[node.GetRouterId()].Prefixes, lsPrefix)
	}

	for _, srv6SID := range node.GetSrv6Sids() {
		lsSrv6SID, err := createSrv6SID(ted.Nodes[node.GetRouterId()], srv6SID)
		if err != nil {
			return err
		}

		ted.Nodes[node.GetRouterId()].SRv6SIDs = append(ted.Nodes[node.GetRouterId()].SRv6SIDs, lsSrv6SID)
	}

	return nil
}

func createLsPrefix(lsNode *table.LsNode, prefix *pb.LsPrefix) (*table.LsPrefix, error) {
	lsPrefix := table.NewLsPrefix(lsNode)

	var err error

	lsPrefix.Prefix, err = netip.ParsePrefix(prefix.GetPrefix())
	if err != nil {
		return nil, fmt.Errorf("parse prefix %q: %w", prefix.GetPrefix(), err)
	}

	for _, s := range prefix.GetSids() {
		algo, err := safecast.Uint8(s.GetAlgorithm(), "Prefix-SID algorithm")
		if err != nil {
			return nil, err
		}

		lsPrefix.SIDs = append(lsPrefix.SIDs, table.PrefixSID{
			Algorithm: table.Algorithm(algo),
			Index:     s.GetIndex(),
			Flags:     s.GetFlags(),
		})
	}

	return lsPrefix, nil
}

func createLsLink(localNode, remoteNode *table.LsNode, link *pb.LsLink) (*table.LsLink, error) {
	lsLink := table.NewLsLink(localNode, remoteNode)

	local, err := createLinkEndpoint(localNode, link.GetLocal())
	if err != nil {
		return nil, fmt.Errorf("invalid local link endpoint: %w", err)
	}

	lsLink.Local = local

	remote, err := createLinkEndpoint(remoteNode, link.GetRemote())
	if err != nil {
		return nil, fmt.Errorf("invalid remote link endpoint: %w", err)
	}

	lsLink.Remote = remote

	for _, adjSid := range link.GetAdjSids() {
		lsLink.AdjSids = append(lsLink.AdjSids, table.AdjSID{
			Family: fromPBAddressFamily(adjSid.GetFamily()),
			Sid:    adjSid.GetSid(),
		})
	}

	for _, metricInfo := range link.GetMetrics() {
		metric, err := createMetric(metricInfo)
		if err != nil {
			return nil, err
		}

		lsLink.Metrics = append(lsLink.Metrics, metric)
	}

	for _, pbEndXSID := range link.GetSrv6EndXSids() {
		srv6EndXSID, err := createSrv6EndXSID(pbEndXSID)
		if err != nil {
			return nil, err
		}

		lsLink.Srv6EndXSIDs = append(lsLink.Srv6EndXSIDs, srv6EndXSID)
	}

	lsLink.AdminGroup = link.GetAdminGroup()
	lsLink.ExtendedAdminGroup = link.GetExtendedAdminGroup()
	lsLink.SRLGs = link.GetSrlgs()
	lsLink.ASLAMalformed = link.GetAslaMalformed()

	for _, a := range link.GetAsla() {
		lsLink.ASLA = append(lsLink.ASLA, &table.ASLA{
			Applications: table.ApplicationMask{
				Standard:    a.GetStandardApplications(),
				UserDefined: a.GetUserDefinedApplications(),
			},
			Attributes: table.LinkAttributes{
				Affinity:         a.GetAffinity(),
				AffinityExtended: a.GetAffinityExtended(),
				SRLGs:            a.GetSrlgs(),
				TEMetric:         a.TeMetric,
				Delay:            a.Delay,
				MinDelay:         a.MinDelay,
			},
		})
	}

	return lsLink, nil
}

func createLinkEndpoint(node *table.LsNode, pbEndpoint *pb.LsLinkEndpoint) (table.LinkEndpoint, error) {
	e := table.LinkEndpoint{Node: node}

	if s := pbEndpoint.GetIpv4(); s != "" {
		if err := e.IPv4.UnmarshalText([]byte(s)); err != nil || !e.IPv4.Is4() {
			return table.LinkEndpoint{}, fmt.Errorf("invalid IPv4 address %q", s)
		}
	}

	if s := pbEndpoint.GetIpv6(); s != "" {
		if err := e.IPv6.UnmarshalText([]byte(s)); err != nil || !e.IPv6.Is6() || e.IPv6.Is4In6() {
			return table.LinkEndpoint{}, fmt.Errorf("invalid IPv6 address %q", s)
		}
	}

	if pbEndpoint != nil && pbEndpoint.InterfaceId != nil {
		ifaceID := pbEndpoint.GetInterfaceId()
		e.InterfaceID = &ifaceID
	}

	return e, nil
}

func fromPBAddressFamily(af pb.AddressFamily) table.AddressFamily {
	switch af {
	case pb.AddressFamily_ADDRESS_FAMILY_IPV4:
		return table.AFIPv4
	case pb.AddressFamily_ADDRESS_FAMILY_IPV6:
		return table.AFIPv6
	default:
		return table.AFUnspecified
	}
}

func createMetric(metricInfo *pb.Metric) (*table.Metric, error) {
	switch metricInfo.GetType() {
	case pb.MetricType_METRIC_TYPE_IGP:
		return table.NewMetric(table.IGPMetric, metricInfo.GetValue()), nil
	case pb.MetricType_METRIC_TYPE_TE:
		return table.NewMetric(table.TEMetric, metricInfo.GetValue()), nil
	case pb.MetricType_METRIC_TYPE_DELAY:
		return table.NewMetric(table.DelayMetric, metricInfo.GetValue()), nil
	case pb.MetricType_METRIC_TYPE_HOPCOUNT:
		return table.NewMetric(table.HopcountMetric, metricInfo.GetValue()), nil
	case pb.MetricType_METRIC_TYPE_MIN_DELAY:
		return table.NewMetric(table.MinDelayMetric, metricInfo.GetValue()), nil
	default:
		return nil, errors.New("unknown metric type")
	}
}

func endpointBehaviorFromPB(name string, eb *pb.EndpointBehavior) (table.EndpointBehavior, error) {
	behavior, err := safecast.Uint16(eb.GetBehavior(), name+" endpoint behavior")
	if err != nil {
		return table.EndpointBehavior{}, err
	}

	flags, err := safecast.Uint8(eb.GetFlags(), name+" endpoint behavior flags")
	if err != nil {
		return table.EndpointBehavior{}, err
	}

	algorithm, err := safecast.Uint8(eb.GetAlgorithm(), name+" endpoint behavior algorithm")
	if err != nil {
		return table.EndpointBehavior{}, err
	}

	return table.EndpointBehavior{Behavior: behavior, Flags: flags, Algorithm: algorithm}, nil
}

func createSrv6EndXSID(srv6EndXSID *pb.Srv6EndXSID) (*table.Srv6EndXSID, error) {
	endpointBehavior, err := endpointBehaviorFromPB("SRv6 End.X SID", srv6EndXSID.GetEndpointBehavior())
	if err != nil {
		return nil, err
	}

	weight, err := safecast.Uint8(srv6EndXSID.GetWeight(), "SRv6 End.X SID weight")
	if err != nil {
		return nil, err
	}

	structure, err := sidStructureFromPB(srv6EndXSID.GetSidStructure())
	if err != nil {
		return nil, err
	}

	lsSrv6EndXSID := &table.Srv6EndXSID{
		EndpointBehavior: endpointBehavior,
		Weight:           weight,
		Sids:             []string{},
		Srv6SIDStructure: structure,
	}

	for _, sid := range srv6EndXSID.GetSids() {
		lsSrv6EndXSID.Sids = append(lsSrv6EndXSID.Sids, sid.GetSid())
	}

	return lsSrv6EndXSID, nil
}

func createSrv6SID(lsNode *table.LsNode, srv6SID *pb.LsSrv6SID) (*table.LsSrv6SID, error) {
	lsSrv6SID := table.NewLsSrv6SID(lsNode)

	for _, sid := range srv6SID.GetSids() {
		lsSrv6SID.Sids = append(lsSrv6SID.Sids, sid.GetSid())
	}

	for _, topoID := range srv6SID.GetMultiTopoIds() {
		lsSrv6SID.MultiTopoIDs = append(lsSrv6SID.MultiTopoIDs, topoID.GetMultiTopoId())
	}

	endpointBehavior, err := endpointBehaviorFromPB("SRv6 SID", srv6SID.GetEndpointBehavior())
	if err != nil {
		return nil, err
	}

	lsSrv6SID.EndpointBehavior = endpointBehavior

	structure, err := sidStructureFromPB(srv6SID.GetSidStructure())
	if err != nil {
		return nil, err
	}

	lsSrv6SID.SIDStructure = structure

	return lsSrv6SID, nil
}
