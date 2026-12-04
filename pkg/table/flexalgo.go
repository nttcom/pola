// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package table

import (
	"fmt"
	"slices"
	"strings"
)

// Affinity is a variable-length administrative-group bitmask.
// Index 0 contains bits 0–31; shorter masks are zero-extended for comparison.
type Affinity []uint32

func (g Affinity) wordAt(i int) uint32 {
	if i < 0 || i >= len(g) {
		return 0
	}

	return g[i]
}

// IntersectsAny reports whether g and other share at least one set bit.
func (g Affinity) IntersectsAny(other Affinity) bool {
	n := max(len(g), len(other))
	for i := range n {
		if g.wordAt(i)&other.wordAt(i) != 0 {
			return true
		}
	}

	return false
}

// ContainsAll reports whether every bit set in other is also set in g.
func (g Affinity) ContainsAll(other Affinity) bool {
	n := max(len(g), len(other))
	for i := range n {
		word := other.wordAt(i)
		if g.wordAt(i)&word != word {
			return false
		}
	}

	return true
}

// IsZero reports whether no bit is set.
func (g Affinity) IsZero() bool {
	for _, word := range g {
		if word != 0 {
			return false
		}
	}

	return true
}

// Flex-Algo Metric-Type codepoints (RFC 9350 §5.1).
const (
	flexAlgoMetricIGP      uint8 = 0
	flexAlgoMetricMinDelay uint8 = 1
	flexAlgoMetricTE       uint8 = 2
)

// flexAlgoCalcTypeSPF is the only supported Calculation-Type (RFC 9350 §5.2).
const flexAlgoCalcTypeSPF uint8 = 0

// FlexAlgoDefinition is a Flexible Algorithm Definition (RFC 9350 §5),
// advertised in BGP-LS as the FAD TLV (RFC 9351 §3).
type FlexAlgoDefinition struct {
	Algorithm Algorithm
	// MetricType is the raw Metric-Type octet (RFC 9350 §5.1).
	MetricType uint8
	// MetricTypeKnown is false for reserved Metric-Type values passed through by GoBGP.
	MetricTypeKnown bool
	// CalcType is the Calculation-Type (RFC 9350 §5.2); only SPF (0) is supported.
	CalcType uint8
	// Priority selects the winning definition (RFC 9350 §5.3).
	Priority   uint8
	ExcludeAny Affinity // RFC 9351 §3.1
	IncludeAny Affinity // RFC 9351 §3.2
	IncludeAll Affinity // RFC 9351 §3.3
	// ExcludeSRLG lists SRLGs links must not carry (RFC 9351 §3.5).
	ExcludeSRLG []uint32
	// Flags is the raw FAD Flags sub-TLV (RFC 9351 §3.4). The M-flag requires FAPM,
	// which Pola does not ingest.
	Flags []byte
	// Lists reasons the definition cannot be used safely. RFC 9350 §5.3
	// requires the entire FAD to be understood; a non-empty list makes
	// the winning definition unusable.
	Unsupported []string
}

// ResolveMetricType validates the FAD and resolves its metric type.
func (d *FlexAlgoDefinition) ResolveMetricType() (MetricType, error) {
	if len(d.Unsupported) > 0 {
		return UnspecifiedMetric, fmt.Errorf("Flex-Algo %s definition cannot be used: %s",
			d.Algorithm, strings.Join(d.Unsupported, "; "))
	}

	if d.CalcType != flexAlgoCalcTypeSPF {
		return UnspecifiedMetric, fmt.Errorf("Flex-Algo %s uses unsupported calculation type %d", d.Algorithm, d.CalcType)
	}

	if !d.MetricTypeKnown {
		return UnspecifiedMetric, fmt.Errorf("Flex-Algo %s uses reserved metric type %d", d.Algorithm, d.MetricType)
	}

	switch d.MetricType {
	case flexAlgoMetricIGP:
		return IGPMetric, nil
	case flexAlgoMetricMinDelay:
		return MinDelayMetric, nil
	case flexAlgoMetricTE:
		return TEMetric, nil
	default:
		return UnspecifiedMetric, fmt.Errorf("Flex-Algo %s uses unsupported metric type %d", d.Algorithm, d.MetricType)
	}
}

// PermitsLink reports whether l satisfies the FAD's affinity and SRLG
// constraints (RFC 9350 §13).
func (d *FlexAlgoDefinition) PermitsLink(l *LsLink) bool {
	attrs, err := l.FlexAlgoAttributes()
	if err != nil {
		return false
	}

	ag := attrs.Affinity

	if !d.ExcludeAny.IsZero() && ag.IntersectsAny(d.ExcludeAny) {
		return false
	}

	for _, srlg := range d.ExcludeSRLG {
		if slices.Contains(attrs.SRLGs, srlg) {
			return false
		}
	}

	if !d.IncludeAny.IsZero() && !ag.IntersectsAny(d.IncludeAny) {
		return false
	}

	if !d.IncludeAll.IsZero() && !ag.ContainsAll(d.IncludeAll) {
		return false
	}

	return true
}
