---
title: pola session
linkTitle: pola session
weight: 10
description: Show and close PCEP sessions.
---

The [global flags]({{< ref "/docs/reference/pola#global-flags" >}}) apply to every command.

## Show sessions

```bash
pola session [peer-address] [detail]
```

Shows PCEP sessions sorted by peer address, including their state, timers, and capabilities. Specify `peer-address` to show one peer. Add `detail` to include the session creation time, initiator, and message counters (`Session Creation`, `Initiator`, and `Stats`).

With no sessions, the command prints `No PCEP sessions connected.` If the specified peer has no session, it prints `No PCEP session for <address>.` With `-j`, both cases print `[]`.

Example of `pola session 192.0.2.1 detail`:

```text
Session #0: 192.0.2.1
  State:             up
  LSP-DB Sync:       finished
  Role:              active-stateful-pce
  Up Time:           00:12:22
  Session ID:        Local=1, Peer=7
  Transport:         tcp, auth=none
  Timers:
               Local  Peer  Effective
    Keepalive  30     10    30
    DeadTimer  120    40    40
  Capabilities:
    Common:
      STATEFUL-PCE-CAPABILITY [RFC8231/8281]: Stateful, Update, Instantiation
      SR-PCE-CAPABILITY [RFC8664]: SR
      PATH-SETUP-TYPE-CAPABILITY [RFC8408]: SR-TE
      ASSOC-TYPE-LIST [RFC8697]:
        SR Policy Association (0x0006) [RFC9862]
    Local only:
      STATEFUL-PCE-CAPABILITY [RFC8231/8281]: Color
      SR-PCE-CAPABILITY [RFC8664]: Unlimited-SID-Depth
      SRv6-PCE-CAPABILITY [RFC9603]: SRv6
      PATH-SETUP-TYPE-CAPABILITY [RFC8408]: SRv6-TE
      MULTIPATH-CAP [draft-ietf-pce-multipath]: Multipath, MaxMultipaths=1
      Unrecognized TLVs:
        type=71: SRPOLICY-CAPABILITY (RFC9862)
    Peer only:
      SR-PCE-CAPABILITY [RFC8664]: MSD=10
      Unrecognized TLVs:
        type=73: SR-P2MP-POLICY-CAPABILITY (draft-ietf-pce-sr-p2mp-policy-11) [sub-TLV of PATH-SETUP-TYPE-CAPABILITY]
  Session Creation:  2026-08-19T09:30:05Z
  Initiator:         remote
  Stats:
               Sent  Rcvd
    Open       1     1
    Keepalive  25    74
    Close      0     0
    PCErr      0     0
    PCNtf      0     0
    PCReq      0     0
    PCRep      0     0
    Report     0     3
    Update     1     0
    Initiate   1     0
    Unrecognized Rcvd: 0
    Corrupt Rcvd:      0
    Session Setup:     ok=1, fail=0
```

- `State` is `tcp-pending`, `open-wait`, `keep-wait`, or `up`. `LSP-DB Sync` is `pending`, `ongoing`, or `finished`.
- `Transport` shows `auth=tcp-md5` for peers covered by a [`pcep.tcpMD5`]({{< ref "/docs/reference/polad/configuration#tcp-md5" >}}) entry, and `auth=none` otherwise.
- `Timers`: `Local` and `Peer` are the values advertised by Pola and the PCC, respectively. `Effective` is the Keepalive interval Pola uses and the DeadTimer value after which it gives up on the peer; it is shown only for `up` sessions (`-` otherwise). `disabled` means 0.
- `Capabilities` compares the capabilities advertised in the two Open messages. `Common` lists those advertised by both sides. TLVs without a typed representation in the gRPC API appear under `Unrecognized TLVs`. This includes SRPOLICY-CAPABILITY (type 71). `[sub-TLV of PATH-SETUP-TYPE-CAPABILITY]` identifies a TLV carried inside `PATH-SETUP-TYPE-CAPABILITY`.
- `Stats` are the message counters defined in RFC 9826, with `Open` and `Close` added by Pola. `Session Setup` counts establishment attempts from this peer and persists across reconnections.

The same session with `-j`:

```json
[
  {
    "peerAddress": "192.0.2.1",
    "state": "up",
    "lspDbSync": "finished",
    "upTime": "00:12:22",
    "role": "active-stateful-pce",
    "sessionId": { "local": 1, "peer": 7 },
    "timers": {
      "keepalive": { "local": 30, "peer": 10, "effective": 30 },
      "deadTimer": { "local": 120, "peer": 40, "effective": 40 }
    },
    "transport": { "protocol": "tcp", "auth": "none" },
    "capabilities": {
      "common": {
        "stateful": true,
        "update": true,
        "instantiation": true,
        "pathSetupTypes": ["SR-TE"],
        "associationTypes": [6],
        "unrecognizedTlvTypes": [],
        "capabilities": [
          { "capability": "STATEFUL", "items": ["Stateful", "Update", "Instantiation"] },
          { "capability": "SR", "items": ["SR"] },
          { "capability": "PATH_SETUP_TYPE", "items": ["SR-TE"] },
          { "capability": "ASSOC_TYPE_LIST", "items": ["SR Policy Association (0x0006) [RFC9862]"] }
        ],
        "other": [{ "capability": "SR", "items": ["SR"] }]
      },
      "localOnly": [
        { "capability": "STATEFUL", "items": ["Color"] },
        { "capability": "SR", "items": ["Unlimited-SID-Depth"] },
        { "capability": "SRV6", "items": ["SRv6"] },
        { "capability": "PATH_SETUP_TYPE", "items": ["SRv6-TE"] },
        { "capability": "MULTIPATH", "items": ["Multipath", "MaxMultipaths=1"] },
        { "capability": "UNKNOWN", "items": ["type=71: SRPOLICY-CAPABILITY (RFC9862)"] }
      ],
      "peerOnly": [
        { "capability": "SR", "items": ["MSD=10"] },
        {
          "capability": "UNKNOWN",
          "items": ["type=73: SR-P2MP-POLICY-CAPABILITY (draft-ietf-pce-sr-p2mp-policy-11) [sub-TLV of PATH-SETUP-TYPE-CAPABILITY]"]
        }
      ]
    },
    "sessionCreation": "2026-08-19T09:30:05Z",
    "initiator": "remote",
    "stats": {
      "open": { "sent": 1, "rcvd": 1 },
      "keepalive": { "sent": 25, "rcvd": 74 },
      "close": { "sent": 0, "rcvd": 0 },
      "pcerr": { "sent": 0, "rcvd": 0 },
      "pcntf": { "sent": 0, "rcvd": 0 },
      "pcreq": { "sent": 0, "rcvd": 0 },
      "pcrep": { "sent": 0, "rcvd": 0 },
      "report": { "sent": 0, "rcvd": 3 },
      "update": { "sent": 1, "rcvd": 0 },
      "initiate": { "sent": 1, "rcvd": 0 },
      "unrecognizedRcvd": 0,
      "corruptRcvd": 0,
      "sessionSetup": { "ok": 1, "fail": 0 }
    }
  }
]
```

In `capabilities.common`:

- `capabilities` lists all common capabilities, grouped by TLV.
- `stateful`, `update`, `instantiation`, `pathSetupTypes`, `associationTypes`, and `unrecognizedTlvTypes` provide typed views of the same data.
- `other` lists common capabilities without a typed field. These may also appear in `capabilities`, as shown by `SR` in the example.

## Close a session

```bash
pola session delete <peer-address>
```

Removes the session, sending Close only if it is `up`.
Prints `success!`, or `{"status":"success"}` with `-j`.
The PCC usually reconnects according to its own timers.
