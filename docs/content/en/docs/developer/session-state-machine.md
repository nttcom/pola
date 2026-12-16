---
title: Session State Machine
linkTitle: Session State Machine
weight: 30
description: How polad establishes and maintains a PCEP session.
---

The session logic is implemented in `negotiateOpen` and the message loop in `pkg/server/session.go`; tests are in `pkg/server/session_internal_test.go`.
Operator-facing settings are in [PCEP Sessions]({{< ref "/docs/user/pcep-sessions" >}}).

## States are derived, not stored

Pola derives the session state from two conditions:

- `RemoteOK`: the peer's Open has been accepted.
- `LocalOK`: the peer has acknowledged Pola's current Open with a Keepalive.

| RemoteOK | LocalOK | Peer Open rejected | State |
| -------- | ------- | ------------------ | ----- |
| true | true | - | Up |
| true | false | - | KeepWait |
| false | false | yes | KeepWait |
| false | false | no | OpenWait |
| false | true | - | OpenWait |

RFC 5440 Appendix A omits an Open event in KeepWait, but section 6.2 allows a peer to resend its Open after a PCErr 1/4.
Pola's derived-state model accommodates this negotiation.

During establishment, the derived state determines the initialization timer (1 minute) and the error sent on expiry (PCErr 1/2 in OpenWait or 1/7 in KeepWait).

## Establishment

- Pola sends its Open when the TCP connection is accepted, then reads messages.
- Before the peer's Open, a Keepalive or PCErr is answered with PCErr 1/1, and the attempt ends. Any other unexpected message type during establishment has the same result.
- A malformed Open is answered with PCErr 1/1.
- An Open is unacceptable if `TimerPolicy.Accepts` rejects its timers (see [PCEP Sessions]({{< ref "/docs/user/pcep-sessions#validating-the-peers-timers" >}})):
  - Without `allowNegotiation`, Pola sends PCErr 1/3 and closes.
  - With `allowNegotiation`, Pola sends PCErr 1/4 with an OPEN object containing the peer's Session-ID and the values from `TimerPolicy.Propose`. If the second received Open is unacceptable, it sends PCErr 1/5 and closes. The rejection counter counts received Opens, not proposals.
- An accepted Open sets `RemoteOK` and starts Keepalives, the first sent immediately.
- Once `RemoteOK` is set, another Open is answered with PCErr 1/1 and ends the attempt; the accepted parameters are kept.
- After the peer's Open, Pola rejects a PCErr 1/4 with PCErr 1/6 and ends the attempt if it lacks an OPEN object, is a second PCErr 1/4 during establishment, or proposes unacceptable timers. `TimerPolicy.Accepts` checks peer timer bounds; `pcep.ValidateTimers` checks Pola's advertised timer constraints. Otherwise, Pola adopts the proposed timers, resends its Open, and resets `LocalOK`. Keepalive 0 proposals are adopted with DeadTimer 0 (RFC 5440 §7.3).
- Any other well-formed PCErr during establishment ends the attempt without a reply. A malformed PCErr is answered with PCErr 1/1.
- Pola checks the capabilities in the peer's Open. An empty PATH-SETUP-TYPE-CAPABILITY list results in PCErr 10/11, no common path setup type results in PCErr 21/2, and an unsupported SRv6 MSD type results in PCErr 1/1.

Session establishment failures are logged at `debug` level with the failure reason.

## Established sessions

- An Open received while Up is answered with PCErr 1/1; the session continues.
- Unrecognized or unsupported messages (e.g. PCReq) receive PCErr 2/0. More than 5 such messages per minute, including PCRep, PCUpd, and PCInitiate from the PCC, close the session (Close reason 5).
- PCNtf is counted and otherwise ignored.
- The S flag marks LSP-DB synchronization as ongoing; a PCRpt with PLSP-ID 0 and S clear completes it.
- A PCRpt with an unsupported ASSOCIATION type is answered with PCErr 26/1, and Pola still processes the PCRpt.
- A malformed common header, PCRpt, PCErr, or Close is answered with Close (reason 3, malformed PCEP message), and the session ends.

## Timers

The advertised values and the Keepalive interval are described in [PCEP Sessions]({{< ref "/docs/user/pcep-sessions#timers-pola-advertises" >}}).

- `effectiveKeepalive` computes the Keepalive interval. `pcep.ValidateTimers` and `pcep.DeadTimerFor` validate advertised timers; `pcep.TimerPolicy` handles peer timer acceptance and negotiation.
- The read deadline of an established session follows the peer's DeadTimer and is disabled if the peer's Keepalive or DeadTimer is 0. On expiry, Pola sends Close (reason 2, DeadTimer expired).
