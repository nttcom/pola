---
title: PCEP Sessions
linkTitle: PCEP Sessions
weight: 40
description: How PCCs connect to Pola, timer settings, Keepalive negotiation, and session inspection.
---

Pola listens for PCEP connections on `global.pcep.address` and `global.pcep.port`.
Configure each PCC to connect to that address.
Pola accepts one session per peer address; another connection from the same address is answered with PCErr 9/1 and closed.
On Linux, the connection can also be protected with TCP-MD5; see [Configuration]({{< ref "/docs/reference/polad/configuration#tcp-md5" >}}).

## Timers Pola advertises

`keepalive` and `deadTimer` under `global.pcep` are the values Pola advertises in its Open message (RFC 5440, Section 7.3).
Their defaults and constraints are in [Configuration]({{< ref "/docs/reference/polad/configuration#timers" >}}).

Pola sends no Keepalives if `keepalive` is `0`.
Otherwise, it sends them every `keepalive` seconds, or every `deadTimer / 4` seconds if `deadTimer` is nonzero and that is shorter, with a minimum interval of 1 second.

```yaml
global:
  pcep:
    address: "192.0.2.254"
    port: 4189
    keepalive: 30
    deadTimer: 120
```

## Peer timers

Pola closes the session with Close reason "DeadTimer expired" if no message arrives within the peer's advertised DeadTimer.

Pola does not time out the session if the peer advertises a DeadTimer of `0`, or a Keepalive of `0` (even with a nonzero DeadTimer).

## Validating the peer's timers

`minKeepalive` and `maxKeepalive` bound the Keepalive in a peer's Open; `minDeadTimer` and `maxDeadTimer` bound its DeadTimer (RFC 5440 section 8.1).
Each bound is optional, defaulting to 0 for minimums and 255 for maximums.
`0` is an ordinary number, as in RFC 9826: `minKeepalive: 10` rejects a peer Keepalive of 0, while `maxKeepalive: 60` alone still accepts it.

A peer's Open is acceptable if all of these hold:

- Its Keepalive is within `minKeepalive`..`maxKeepalive`.
- If its Keepalive is 0, its DeadTimer is ignored (RFC 5440 section 7.3).
- Otherwise its DeadTimer is 0, which Pola treats as "no DeadTimer", or greater than its Keepalive. The DeadTimer must also be within `minDeadTimer`..`maxDeadTimer`, so a DeadTimer of 0 is rejected when `minDeadTimer` is above 0.

`allowNegotiation` (default `true`) decides what Pola does with an unacceptable Open:

| Value | Behavior |
| ----- | -------- |
| `true` | Pola sends PCErr 1/4 proposing a Keepalive within `minKeepalive`..`maxKeepalive` and a DeadTimer within `minDeadTimer`..`maxDeadTimer` that is greater than the Keepalive. It targets a DeadTimer of four times the Keepalive. If the DeadTimer range leaves no room, Pola lowers the Keepalive. The proposal always passes Pola's own checks. If the peer's next Open is still unacceptable, Pola sends PCErr 1/5 and closes the session. |
| `false` | Pola sends PCErr 1/3 and closes the session. |

```yaml
global:
  pcep:
    address: "192.0.2.254"
    port: 4189
    minKeepalive: 10
    maxKeepalive: 60
    minDeadTimer: 40
    maxDeadTimer: 240
    allowNegotiation: true
```

Pola accepts a PCErr 1/4 proposal only if both timers satisfy the peer timer bounds and Pola's advertised timer rules.
A nonzero Keepalive requires a DeadTimer greater than it.
If the proposed Keepalive is 0, Pola advertises DeadTimer 0 regardless of the proposed DeadTimer (RFC 5440 section 7.3).
For the full negotiation, see [Session State Machine]({{< ref "/docs/developer/session-state-machine" >}}).

## Capabilities

Pola advertises the Stateful PCE capability with support for LSP updates and instantiation (RFC 8231, RFC 8281), the Color capability (RFC 9863), and the SR-MPLS (RFC 8664) and SRv6 (RFC 9603) path setup types.

Pola refuses the session if the PCC's `PATH-SETUP-TYPE-CAPABILITY` lists no path setup type (PCErr 10/11) or none that Pola supports (PCErr 21/2).

Pola does not track delegation.
It ignores the D flag in PCC reports and sets D in every PCInitiate and PCUpd it sends.
Pola answers stateless PCReq messages with PCErr 2/0.

## Inspecting and closing sessions

```bash
pola session                   # list all sessions and their state
pola session 192.0.2.1 detail  # also show creation time, initiator, and message counters
pola session delete 192.0.2.1  # send Close and drop the session
```

Session states are `tcp-pending`, `open-wait`, `keep-wait`, and `up`.

SR Policies can be provisioned only when the session is `up` and LSP-DB synchronization is `finished`.
Synchronization finishes when the PCC sends its end-of-sync report (a PCRpt with PLSP-ID 0, RFC 8231, Section 5.6).

After `pola session delete`, the PCC normally reconnects according to its own retry timer.
On shutdown, `polad` sends Close to every established session.

See the [pola reference]({{< ref "/docs/reference/pola/session" >}}) for the output format.
