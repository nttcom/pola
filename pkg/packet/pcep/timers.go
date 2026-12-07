// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package pcep

import (
	"errors"
	"fmt"
	"math"
)

const deadTimerMultiplier = 4

// DeadTimerFor returns the recommended DeadTimer (RFC 5440 §7.3).
func DeadTimerFor(keepalive uint8) uint8 {
	return uint8(min(int(keepalive)*deadTimerMultiplier, math.MaxUint8))
}

// ValidateTimers validates Pola's advertised timers. Keepalive 0 requires
// DeadTimer 0 (RFC 5440 §7.3); otherwise DeadTimer must exceed Keepalive
// (RFC 9826). A nil deadTimer selects DeadTimerFor.
func ValidateTimers(keepalive uint8, deadTimer *uint8) error {
	if keepalive == math.MaxUint8 {
		return errors.New("keepalive 255 leaves no valid deadTimer")
	}

	resolved := DeadTimerFor(keepalive)
	if deadTimer != nil {
		resolved = *deadTimer
	}

	switch {
	case keepalive == 0 && resolved != 0:
		return errors.New("deadTimer must be 0 when keepalive is 0")
	case keepalive != 0 && resolved <= keepalive:
		return fmt.Errorf("deadTimer must be greater than keepalive (got deadTimer=%d, keepalive=%d)", resolved, keepalive)
	}

	return nil
}

// TimerPolicy defines the peer timers Pola accepts (RFC 5440 §8.1).
// Bounds of 0 are ordinary values (RFC 9826).
type TimerPolicy struct {
	minKeepalive, minDeadTimer uint8
	maxKeepaliveGap            uint8
	maxDeadTimerGap            uint8
}

func (p TimerPolicy) maxKeepalive() uint8 { return math.MaxUint8 - p.maxKeepaliveGap }
func (p TimerPolicy) maxDeadTimer() uint8 { return math.MaxUint8 - p.maxDeadTimerGap }

// NewTimerPolicy creates a policy with the given bounds.
// Nil bounds are unconstrained.
func NewTimerPolicy(minKeepalive, maxKeepalive, minDeadTimer, maxDeadTimer *uint8) (TimerPolicy, error) {
	var p TimerPolicy

	if minKeepalive != nil {
		p.minKeepalive = *minKeepalive
	}

	if maxKeepalive != nil {
		p.maxKeepaliveGap = math.MaxUint8 - *maxKeepalive
	}

	if minDeadTimer != nil {
		p.minDeadTimer = *minDeadTimer
	}

	if maxDeadTimer != nil {
		p.maxDeadTimerGap = math.MaxUint8 - *maxDeadTimer
	}

	switch {
	case p.minKeepalive > p.maxKeepalive():
		return p, errors.New("minKeepalive must be <= maxKeepalive")
	case p.minDeadTimer > p.maxDeadTimer():
		return p, errors.New("minDeadTimer must be <= maxDeadTimer")
	case p.minKeepalive != 0 && p.maxDeadTimer() <= p.minKeepalive:
		return p, fmt.Errorf("no valid timer pair: maxDeadTimer (%d) must exceed minKeepalive (%d)",
			p.maxDeadTimer(), p.minKeepalive)
	}

	return p, nil
}

// Accepts reports whether a peer's Open timers are valid.
// DeadTimer is ignored when Keepalive is 0; otherwise, it must be 0 or
// greater than Keepalive and satisfy the configured bounds.
func (p TimerPolicy) Accepts(keepalive, deadTimer uint8) bool {
	if keepalive < p.minKeepalive || keepalive > p.maxKeepalive() {
		return false
	}

	if keepalive == 0 {
		return true
	}

	if deadTimer != 0 && deadTimer <= keepalive {
		return false
	}

	return deadTimer >= p.minDeadTimer && deadTimer <= p.maxDeadTimer()
}

// Propose returns timers for a PCErr 1/4 proposal (RFC 5440 §7.15),
// preferring the peer's Keepalive.
func (p TimerPolicy) Propose(peerKeepalive uint8) (keepalive, deadTimer uint8) {
	keepalive = min(max(peerKeepalive, p.minKeepalive), p.maxKeepalive())
	if keepalive == 0 {
		return 0, 0
	}

	deadTimer = min(max(DeadTimerFor(keepalive), p.minDeadTimer), p.maxDeadTimer())
	if deadTimer > keepalive {
		return keepalive, deadTimer
	}

	// Lower Keepalive to leave room for a valid DeadTimer.
	if p.maxDeadTimer() <= 1 {
		return 0, 0
	}

	keepalive = p.maxDeadTimer() - 1

	return keepalive, min(max(DeadTimerFor(keepalive), p.minDeadTimer), p.maxDeadTimer())
}
