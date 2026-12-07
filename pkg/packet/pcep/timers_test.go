// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nttcom/pola/pkg/packet/pcep"
)

func TestTimerPolicy_Accepts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		minK, maxK, minD, maxD *uint8
		keepalive, deadTimer   uint8
		want                   bool
	}{
		{name: "unrestricted", keepalive: 30, deadTimer: 120, want: true},
		{name: "peer deadTimer 0 means unused", keepalive: 30, deadTimer: 0, want: true},
		{name: "deadTimer equal to keepalive", keepalive: 30, deadTimer: 30, want: false},
		{name: "deadTimer below keepalive", keepalive: 30, deadTimer: 29, want: false},
		{name: "deadTimer just above keepalive", keepalive: 30, deadTimer: 31, want: true},
		{name: "keepalive 255 deadTimer 255", keepalive: 255, deadTimer: 255, want: false},
		{name: "keepalive 255 deadTimer 0", keepalive: 255, deadTimer: 0, want: true},
		{name: "keepalive 0 ignores any deadTimer", keepalive: 0, deadTimer: 200, want: true},
		{name: "maxKeepalive does not reject keepalive 0", maxK: new(uint8(60)), keepalive: 0, deadTimer: 0, want: true},
		{name: "minKeepalive 1 rejects keepalive 0", minK: new(uint8(1)), keepalive: 0, deadTimer: 0, want: false},
		{name: "keepalive at min", minK: new(uint8(10)), maxK: new(uint8(60)), keepalive: 10, deadTimer: 40, want: true},
		{name: "keepalive below min", minK: new(uint8(10)), maxK: new(uint8(60)), keepalive: 9, deadTimer: 40, want: false},
		{name: "keepalive at max", minK: new(uint8(10)), maxK: new(uint8(60)), keepalive: 60, deadTimer: 240, want: true},
		{name: "keepalive above max", minK: new(uint8(10)), maxK: new(uint8(60)), keepalive: 61, deadTimer: 244, want: false},
		{name: "deadTimer at min", minD: new(uint8(40)), maxD: new(uint8(200)), keepalive: 10, deadTimer: 40, want: true},
		{name: "deadTimer below min", minD: new(uint8(40)), maxD: new(uint8(200)), keepalive: 10, deadTimer: 39, want: false},
		{name: "deadTimer at max", minD: new(uint8(40)), maxD: new(uint8(200)), keepalive: 10, deadTimer: 200, want: true},
		{name: "deadTimer above max", minD: new(uint8(40)), maxD: new(uint8(200)), keepalive: 10, deadTimer: 201, want: false},
		{name: "deadTimer 0 is an ordinary number for the range", minD: new(uint8(40)), keepalive: 10, deadTimer: 0, want: false},
		{name: "deadTimer range is skipped for keepalive 0", minD: new(uint8(40)), keepalive: 0, deadTimer: 0, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p, err := pcep.NewTimerPolicy(tt.minK, tt.maxK, tt.minD, tt.maxD)
			require.NoError(t, err)
			assert.Equal(t, tt.want, p.Accepts(tt.keepalive, tt.deadTimer))
		})
	}
}

func TestTimerPolicy_ZeroValueIsUnrestricted(t *testing.T) {
	t.Parallel()

	var p pcep.TimerPolicy

	assert.True(t, p.Accepts(0, 0))
	assert.True(t, p.Accepts(255, 0))
	assert.True(t, p.Accepts(254, 255))
}

func TestTimerPolicy_Propose(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		minK, maxK, minD, maxD *uint8
		peerKeepalive          uint8
		wantK, wantD           uint8
	}{
		{name: "keeps peer keepalive", peerKeepalive: 30, wantK: 30, wantD: 120},
		{name: "keepalive 63", peerKeepalive: 63, wantK: 63, wantD: 252},
		{name: "keepalive 64 caps at 255", peerKeepalive: 64, wantK: 64, wantD: 255},
		{name: "keepalive 254", peerKeepalive: 254, wantK: 254, wantD: 255},
		{name: "keepalive 255 is lowered", peerKeepalive: 255, wantK: 254, wantD: 255},
		{name: "keepalive 0", peerKeepalive: 0, wantK: 0, wantD: 0},
		{name: "below min", minK: new(uint8(10)), maxK: new(uint8(60)), peerKeepalive: 5, wantK: 10, wantD: 40},
		{name: "above max", minK: new(uint8(10)), maxK: new(uint8(60)), peerKeepalive: 200, wantK: 60, wantD: 240},
		{name: "deadTimer raised to min", minD: new(uint8(100)), peerKeepalive: 10, wantK: 10, wantD: 100},
		{name: "deadTimer lowered to max", maxD: new(uint8(50)), peerKeepalive: 10, wantK: 10, wantD: 40},
		{name: "keepalive lowered below maxDeadTimer", maxD: new(uint8(20)), peerKeepalive: 30, wantK: 19, wantD: 20},
		{name: "maxDeadTimer 1 falls back to keepalive 0", maxD: new(uint8(1)), peerKeepalive: 30, wantK: 0, wantD: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			p, err := pcep.NewTimerPolicy(tt.minK, tt.maxK, tt.minD, tt.maxD)
			require.NoError(t, err)

			k, d := p.Propose(tt.peerKeepalive)
			assert.Equal(t, tt.wantK, k)
			assert.Equal(t, tt.wantD, d)
			assert.True(t, p.Accepts(k, d))
		})
	}
}

func TestNewTimerPolicy_Unsatisfiable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                   string
		minK, maxK, minD, maxD *uint8
		wantErr                string
	}{
		{name: "min above max keepalive", minK: new(uint8(2)), maxK: new(uint8(1)), wantErr: "minKeepalive must be <= maxKeepalive"},
		{name: "min above max deadTimer", minD: new(uint8(2)), maxD: new(uint8(1)), wantErr: "minDeadTimer must be <= maxDeadTimer"},
		{name: "minKeepalive 255", minK: new(uint8(255)), wantErr: "maxDeadTimer"},
		{name: "minKeepalive 254 with maxDeadTimer 254", minK: new(uint8(254)), maxD: new(uint8(254)), wantErr: "maxDeadTimer"},
		{name: "minKeepalive 254", minK: new(uint8(254))},
		{name: "minKeepalive 0 needs no deadTimer", maxD: new(uint8(0))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := pcep.NewTimerPolicy(tt.minK, tt.maxK, tt.minD, tt.maxD)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}

			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// TestTimerPolicy_ProposalIsAlwaysAccepted checks that NewTimerPolicy rejects
// unsatisfiable policies and Propose always returns an accepted timer pair.
func TestTimerPolicy_ProposalIsAlwaysAccepted(t *testing.T) {
	t.Parallel()

	bounds := []uint8{0, 1, 2, 63, 64, 254, 255}

	for _, minK := range bounds {
		for _, maxK := range bounds {
			for _, minD := range bounds {
				for _, maxD := range bounds {
					p, err := pcep.NewTimerPolicy(&minK, &maxK, &minD, &maxD)
					if err != nil {
						require.False(t, anyAccepted(minK, maxK, minD, maxD), "rejected satisfiable policy %d %d %d %d", minK, maxK, minD, maxD)
						continue
					}

					for peer := range 256 {
						k, d := p.Propose(uint8(peer))
						require.True(t, p.Accepts(k, d), "policy %d %d %d %d peer %d proposed %d/%d", minK, maxK, minD, maxD, peer, k, d)
					}
				}
			}
		}
	}
}

// anyAccepted reports whether the ranges contain an acceptable timer pair.
// Keepalive 0 does not require a DeadTimer.
func anyAccepted(minK, maxK, minD, maxD uint8) bool {
	if minK > maxK || minD > maxD {
		return false
	}

	for k := int(minK); k <= int(maxK); k++ {
		if k == 0 || max(int(minD), k+1) <= int(maxD) {
			return true
		}
	}

	return false
}
