---
title: pola sr-policy
linkTitle: pola sr-policy
weight: 20
description: List, create, update, and delete SR Policies.
---

The [global flags]({{< ref "/docs/reference/pola#global-flags" >}}) apply to every command.

## List

```bash
pola sr-policy list [--peer <address>]
```

Lists the LSPs reported by each session, grouped by session and sorted by peer address. Use `--peer` to show one session.

```text
Session: 192.0.2.2 (State: up, LSP-DB Sync: finished)
  PolicyName: sample_policy1
    PlspID: 1
    LSPID: 1
    State: up
    Type: explicit
    Headend: 192.0.2.2 (0000.0aff.0002)
    Endpoint: 192.0.2.1 (0000.0aff.0001)
    Color: 999
    Preference: 100
    SegmentList: 16003 -> 16001

Session: 2001:db8::1 (State: keep-wait, LSP-DB Sync: pending)
  No SR Policies: session is not established.
```

With no sessions, or no session matching `--peer`, the command prints the same messages as [`pola session`]({{< ref "/docs/reference/pola/session#show-sessions" >}}). With `-j`, it prints `[]` in either case.
A session with no policies shows one of these messages:

- `No SR Policies.` when LSP-DB synchronization has finished.
- `No SR Policies: session is not established.` when the session is not up.
- `No SR Policies: session is still synchronizing.` while the session is up but synchronization is not finished.

Router IDs in parentheses are resolved from the TED when it is enabled.

A dynamic policy that Pola created shows `Type: dynamic`, its `Metric`, and the `UnderlayFamily` and `DataPlane` used, whether specified in the request or inferred by Pola.

With `-j`:

```json
[
  {
    "peerAddress": "192.0.2.2",
    "state": "up",
    "lspDbSync": "finished",
    "srPolicies": [
      {
        "headend": "192.0.2.2",
        "endpoint": "192.0.2.1",
        "color": 999,
        "policyName": "sample_policy1",
        "headendRouterId": "0000.0aff.0002",
        "endpointRouterId": "0000.0aff.0001",
        "segmentList": [{ "sid": 16003 }, { "sid": 16001 }],
        "candidatePath": {
          "preference": 100,
          "explicit": { "segmentList": [{ "sid": 16003 }, { "sid": 16001 }] }
        },
        "plspId": 1,
        "lspId": 1,
        "state": "up"
      }
    ]
  },
  {
    "peerAddress": "2001:db8::1",
    "state": "keep-wait",
    "lspDbSync": "pending",
    "srPolicies": []
  }
]
```

- `segmentList` is the segment list currently signaled. For an explicit candidate path, `candidatePath.explicit.segmentList` repeats it.
- A dynamic candidate path appears as `candidatePath.dynamic`, with `metric`, `plane` (`family`, `dataPlane`), and optional `waypoints`. The text output's `UnderlayFamily` and `DataPlane` correspond to `plane.family` and `plane.dataPlane`.
- `plspId`, `lspId`, and the router IDs are omitted when they are zero or unknown. `state` is omitted when unspecified; otherwise, it is `down`, `up`, or `active` based on the LSP object's O flag, or `unknown` for other values.
- `Color` shows the PCC-reported value, or `-` in text output (omitted from JSON) if unavailable. A reported `0` is shown as `0`.
- `Preference` shows the PCC-reported value, or `-` in text output (omitted from JSON) if unavailable. An absent preference TLV in an SR Policy Association defaults to `100` (RFC 9862 Section 4.5.4).
- A policy appears after the PCC first reports it.

## Add

```bash
pola sr-policy add -f <file> [--no-sid-validate]
```

Creates an SR Policy, or updates the segment list of the existing policy on the same session with the same color and endpoint. The policy name is not part of the match.
The file format is described in [SR Policies]({{< ref "/docs/user/sr-policies#policy-file" >}}), [Explicit Paths]({{< ref "/docs/user/explicit-paths" >}}), and [Dynamic Paths]({{< ref "/docs/user/dynamic-paths" >}}).

`--no-sid-validate` skips [SID validation]({{< ref "/docs/user/explicit-paths#sid-validation" >}}) of explicit paths and prints `warning: skipping SID validation (--no-sid-validate)` to standard error.

Prints `success!`, or `{"status":"success"}` with `-j`, once `polad` has sent the PCEP message.
On failure, it prints the server's message and, for common errors, a hint; see [Troubleshooting]({{< ref "/docs/user/troubleshooting#errors-from-pola-sr-policy-add-and-delete" >}}).

## Delete

```bash
pola sr-policy delete -f <file>
```

The file must contain `srPolicy.pcepSessionAddr`, `endpoint`, `color`, and `name`:

```yaml
srPolicy:
  pcepSessionAddr: 192.0.2.1
  endpoint: 192.0.2.4
  color: 100
  name: policy-name
```

`name` is required in the file but is not used for matching: the LSP is matched by session, color, and endpoint. See [Deleting]({{< ref "/docs/user/sr-policies#deleting" >}}).
Prints `success!`, or `{"status":"success"}` with `-j`, once the PCEP message is sent.
