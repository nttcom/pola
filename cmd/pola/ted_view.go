// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package main

import (
	"encoding/hex"
	"slices"

	"github.com/nttcom/pola/pkg/table"
)

type tedNodeView struct {
	ASN          uint32               `json:"asn"`
	RouterID     string               `json:"routerId"`
	Hostname     string               `json:"hostname"`
	IsisAreaID   string               `json:"isisAreaId"`
	Srgb         srgbView             `json:"srgb"`
	Prefixes     []tedPrefixView      `json:"prefixes"`
	Links        []tedLinkView        `json:"links"`
	SRv6SIDs     []tedSrv6SIDView     `json:"srv6Sids"`
	SRAlgorithms []int                `json:"srAlgorithms,omitempty"`
	FlexAlgoDefs []tedFlexAlgoDefView `json:"flexAlgoDefs,omitempty"`
}

type srgbView struct {
	Begin uint32 `json:"begin"`
	End   uint32 `json:"end"`
}

type tedPrefixView struct {
	Prefix string             `json:"prefix"`
	SIDs   []tedPrefixSIDView `json:"sids,omitempty"`
}

type tedPrefixSIDView struct {
	Algorithm uint8  `json:"algorithm"`
	Index     uint32 `json:"index"`
}

type tedFlexAlgoDefView struct {
	Algorithm       uint8    `json:"algorithm"`
	MetricType      uint8    `json:"metricType"`
	MetricTypeKnown bool     `json:"metricTypeKnown"`
	CalcType        uint8    `json:"calcType"`
	Priority        uint8    `json:"priority"`
	ExcludeAny      []uint32 `json:"excludeAny,omitempty"`
	IncludeAny      []uint32 `json:"includeAny,omitempty"`
	IncludeAll      []uint32 `json:"includeAll,omitempty"`
	ExcludeSRLG     []uint32 `json:"excludeSrlg,omitempty"`
	Unsupported     []string `json:"unsupported,omitempty"`
}

type tedLinkView struct {
	Local              tedLinkEndpointView  `json:"local"`
	Remote             tedLinkEndpointView  `json:"remote"`
	Metrics            []tedMetricView      `json:"metrics"`
	AdjSids            []tedAdjSidView      `json:"adjSids"`
	Srv6EndXSIDs       []tedSrv6EndXSIDView `json:"srv6EndXSids,omitempty"`
	AdminGroup         uint32               `json:"adminGroup,omitempty"`
	ExtendedAdminGroup []uint32             `json:"extendedAdminGroup,omitempty"`
	SRLGs              []uint32             `json:"srlgs,omitempty"`
	ASLA               []tedASLAView        `json:"asla,omitempty"`
	ASLAMalformed      bool                 `json:"aslaMalformed,omitempty"`
}

type tedASLAView struct {
	StandardApplications    string   `json:"standardApplications,omitempty"`
	UserDefinedApplications string   `json:"userDefinedApplications,omitempty"`
	Affinity                []uint32 `json:"affinity,omitempty"`
	SRLGs                   []uint32 `json:"srlgs,omitempty"`
	TEMetric                *uint32  `json:"te,omitempty"`
	Delay                   *uint32  `json:"delay,omitempty"`
	MinDelay                *uint32  `json:"minDelay,omitempty"`
}

type tedLinkEndpointView struct {
	RouterID    string  `json:"routerId,omitempty"`
	IPv4        string  `json:"ipv4,omitempty"`
	IPv6        string  `json:"ipv6,omitempty"`
	InterfaceID *uint32 `json:"interfaceId,omitempty"`
}

type tedAdjSidView struct {
	Family string `json:"family"` // ipv4 | ipv6 | unspecified
	Sid    uint32 `json:"sid"`
}

type tedMetricView struct {
	Type  string `json:"type"` // igp | te | delay | hopcount
	Value uint32 `json:"value"`
}

type tedSrv6SIDView struct {
	Sids             []string             `json:"sids"`
	EndpointBehavior endpointBehaviorView `json:"endpointBehavior"`
	SidStructure     *table.SIDStructure  `json:"sidStructure,omitempty"`
	MultiTopoIDs     []uint32             `json:"multiTopoIds"`
}

type tedSrv6EndXSIDView struct {
	EndpointBehavior endpointBehaviorView `json:"endpointBehavior"`
	Weight           uint8                `json:"weight"`
	Sids             []string             `json:"sids"`
	SidStructure     *table.SIDStructure  `json:"sidStructure,omitempty"`
}

type endpointBehaviorView struct {
	Behavior  uint16 `json:"behavior"`
	Name      string `json:"name"` // table.BehaviorToString
	Flags     uint8  `json:"flags"`
	Algorithm uint8  `json:"algorithm"`
}

// newTEDNodeViews returns views in router ID order for deterministic output.
func newTEDNodeViews(nodes map[string]*table.LsNode) []tedNodeView {
	routerIDs := make([]string, 0, len(nodes))
	for routerID := range nodes {
		routerIDs = append(routerIDs, routerID)
	}

	slices.Sort(routerIDs)

	views := make([]tedNodeView, 0, len(routerIDs))
	for _, routerID := range routerIDs {
		if node := nodes[routerID]; node != nil {
			views = append(views, newTEDNodeView(node))
		}
	}

	return views
}

func newTEDNodeView(node *table.LsNode) tedNodeView {
	return tedNodeView{
		ASN:          node.ASN,
		RouterID:     node.RouterID,
		Hostname:     node.Hostname,
		IsisAreaID:   node.IsisAreaID,
		Srgb:         srgbView{Begin: node.SrgbBegin, End: node.SrgbEnd},
		Prefixes:     newTEDPrefixViews(node.Prefixes),
		Links:        newTEDLinkViews(node.Links),
		SRv6SIDs:     newTEDSrv6SIDViews(node.SRv6SIDs),
		SRAlgorithms: newSRAlgorithmViews(node.SRAlgorithms),
		FlexAlgoDefs: newFlexAlgoDefViews(node.FlexAlgoDefs),
	}
}

func newSRAlgorithmViews(algos []table.Algorithm) []int {
	if len(algos) == 0 {
		return nil
	}

	views := make([]int, 0, len(algos))
	for _, a := range algos {
		views = append(views, int(a))
	}

	return views
}

// newFlexAlgoDefViews sorts by algorithm for deterministic output.
func newFlexAlgoDefViews(defs map[table.Algorithm]*table.FlexAlgoDefinition) []tedFlexAlgoDefView {
	if len(defs) == 0 {
		return nil
	}

	algos := make([]table.Algorithm, 0, len(defs))
	for a := range defs {
		algos = append(algos, a)
	}

	slices.Sort(algos)

	views := make([]tedFlexAlgoDefView, 0, len(algos))
	for _, a := range algos {
		d := defs[a]
		views = append(views, tedFlexAlgoDefView{
			Algorithm:       uint8(d.Algorithm),
			MetricType:      d.MetricType,
			MetricTypeKnown: d.MetricTypeKnown,
			CalcType:        d.CalcType,
			Priority:        d.Priority,
			ExcludeAny:      d.ExcludeAny,
			IncludeAny:      d.IncludeAny,
			IncludeAll:      d.IncludeAll,
			ExcludeSRLG:     d.ExcludeSRLG,
			Unsupported:     d.Unsupported,
		})
	}

	return views
}

func newTEDPrefixViews(prefixes []*table.LsPrefix) []tedPrefixView {
	views := make([]tedPrefixView, 0, len(prefixes))
	for _, p := range prefixes {
		if p == nil {
			continue
		}

		v := tedPrefixView{Prefix: p.Prefix.String()}
		for _, s := range p.SIDs {
			v.SIDs = append(v.SIDs, tedPrefixSIDView{Algorithm: uint8(s.Algorithm), Index: s.Index})
		}

		views = append(views, v)
	}

	return views
}

func newTEDLinkViews(links []*table.LsLink) []tedLinkView {
	views := make([]tedLinkView, 0, len(links))
	for _, l := range links {
		if l == nil {
			continue
		}

		views = append(views, newTEDLinkView(l))
	}

	return views
}

func newTEDLinkView(l *table.LsLink) tedLinkView {
	v := tedLinkView{
		Local:              newTEDLinkEndpointView(l.Local),
		Remote:             newTEDLinkEndpointView(l.Remote),
		Metrics:            newTEDMetricViews(l.Metrics),
		AdjSids:            newTEDAdjSidViews(l.AdjSids),
		AdminGroup:         l.AdminGroup,
		ExtendedAdminGroup: l.ExtendedAdminGroup,
		SRLGs:              l.SRLGs,
		ASLAMalformed:      l.ASLAMalformed,
	}

	for _, a := range l.ASLA {
		if a != nil {
			v.ASLA = append(v.ASLA, newTEDASLAView(a))
		}
	}

	for _, sid := range l.Srv6EndXSIDs {
		if sid == nil {
			continue
		}

		v.Srv6EndXSIDs = append(v.Srv6EndXSIDs, newTEDSrv6EndXSIDView(sid))
	}

	return v
}

func newTEDASLAView(a *table.ASLA) tedASLAView {
	return tedASLAView{
		StandardApplications:    hex.EncodeToString(a.Applications.Standard),
		UserDefinedApplications: hex.EncodeToString(a.Applications.UserDefined),
		Affinity:                a.Attributes.Affinity,
		SRLGs:                   a.Attributes.SRLGs,
		TEMetric:                a.Attributes.TEMetric,
		Delay:                   a.Attributes.Delay,
		MinDelay:                a.Attributes.MinDelay,
	}
}

func newTEDLinkEndpointView(e table.LinkEndpoint) tedLinkEndpointView {
	v := tedLinkEndpointView{}

	if e.Node != nil {
		v.RouterID = e.Node.RouterID
	}

	if e.IPv4.IsValid() {
		v.IPv4 = e.IPv4.String()
	}

	if e.IPv6.IsValid() {
		v.IPv6 = e.IPv6.String()
	}

	if e.InterfaceID != nil {
		ifaceID := *e.InterfaceID
		v.InterfaceID = &ifaceID
	}

	return v
}

func newTEDAdjSidViews(adjSids []table.AdjSID) []tedAdjSidView {
	views := make([]tedAdjSidView, 0, len(adjSids))
	for _, a := range adjSids {
		views = append(views, tedAdjSidView{Family: a.Family.String(), Sid: a.Sid})
	}

	return views
}

func newTEDMetricViews(metrics []*table.Metric) []tedMetricView {
	views := make([]tedMetricView, 0, len(metrics))
	for _, m := range metrics {
		if m == nil {
			continue
		}

		views = append(views, tedMetricView{Type: m.Type.DisplayString(), Value: m.Value})
	}

	return views
}

func newTEDSrv6SIDViews(sids []*table.LsSrv6SID) []tedSrv6SIDView {
	views := make([]tedSrv6SIDView, 0, len(sids))
	for _, s := range sids {
		if s == nil {
			continue
		}

		views = append(views, tedSrv6SIDView{
			Sids:             s.Sids,
			EndpointBehavior: endpointBehaviorViewFrom(s.EndpointBehavior),
			SidStructure:     s.SIDStructure,
			MultiTopoIDs:     s.MultiTopoIDs,
		})
	}

	return views
}

func newTEDSrv6EndXSIDView(s *table.Srv6EndXSID) tedSrv6EndXSIDView {
	return tedSrv6EndXSIDView{
		EndpointBehavior: endpointBehaviorViewFrom(s.EndpointBehavior),
		Weight:           s.Weight,
		Sids:             s.Sids,
		SidStructure:     s.Srv6SIDStructure,
	}
}

func endpointBehaviorViewFrom(eb table.EndpointBehavior) endpointBehaviorView {
	return endpointBehaviorView{
		Behavior:  eb.Behavior,
		Name:      table.BehaviorToString(eb.Behavior),
		Flags:     eb.Flags,
		Algorithm: eb.Algorithm,
	}
}
