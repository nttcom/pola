---
title: pola ted
linkTitle: pola ted
weight: 30
description: Show the Traffic Engineering Database.
---

The [global flags]({{< ref "/docs/reference/pola#global-flags" >}}) apply to every command.

## Show the TED

```bash
pola ted
```

Shows the TED sorted by router ID. Prints `TED is empty` if no topology has been received.

If the TED is disabled, the command fails with `TED is disabled by polad`.

```text
Node #0: 0000.0aff.0001
  Hostname: host1
  ISIS Area ID: 49.0000
  SRGB: 16000 - 24000
  Prefixes:
    10.0.0.0/30
    10.255.0.1/32
      index: 1
  Links:
    Local: 10.0.0.1, 2001:db8::1 (interface 5) Remote: 10.0.0.2, 2001:db8::2 (interface 6)
      RemoteRouterID: 0000.0aff.0002
      Metrics:
        igp: 10
      Adj-SIDs:
        unspecified: 17
      SRv6 End.X SID:
        EndpointBehavior: ENDX, Flags: 0, Algorithm: 0, Weight: 0
        SIDs: [2001:db8:1::1]
        SID Structure: Block: 32, Node: 16, Func: 16, Arg: 0
  SRv6 SIDs:
    SIDs: [2001:db8:1::]
    Block: 32, Node: 16, Func: 16, Arg: 0
    EndpointBehavior: END, Flags: 0, Algorithm: 0
    MultiTopoIDs: []

Node #1: 0000.0aff.0002
  Hostname: host2
  ISIS Area ID: 49.0000
  SRGB: 16000 - 24000
  Prefixes:
    10.0.0.0/30
    10.255.0.2/32
      index: 2
  Links:
  SRv6 SIDs:
```

With `-j`, the command outputs the TED as a JSON array of nodes:

```json
[
  {
    "asn": 65000,
    "routerId": "0000.0aff.0001",
    "hostname": "host1",
    "isisAreaId": "49.0000",
    "srgb": { "begin": 16000, "end": 24000 },
    "srAlgorithms": [0, 1],
    "prefixes": [
      { "prefix": "10.0.0.0/30" },
      { "prefix": "10.255.0.1/32", "sids": [{ "algorithm": 0, "index": 1 }] }
    ],
    "links": [
      {
        "local": { "routerId": "0000.0aff.0001", "ipv4": "10.0.0.1", "ipv6": "2001:db8::1", "interfaceId": 5 },
        "remote": { "routerId": "0000.0aff.0002", "ipv4": "10.0.0.2", "ipv6": "2001:db8::2", "interfaceId": 6 },
        "metrics": [{ "type": "igp", "value": 10 }],
        "adjSids": [{ "family": "unspecified", "sid": 17 }],
        "srv6EndXSids": [
          {
            "endpointBehavior": { "behavior": 5, "name": "ENDX", "flags": 0, "algorithm": 0 },
            "weight": 0,
            "sids": ["2001:db8:1::1"],
            "sidStructure": { "localBlock": 32, "localNode": 16, "localFunc": 16, "localArg": 0 }
          }
        ]
      }
    ],
    "srv6Sids": [
      {
        "sids": ["2001:db8:1::"],
        "endpointBehavior": { "behavior": 1, "name": "END", "flags": 0, "algorithm": 0 },
        "sidStructure": { "localBlock": 32, "localNode": 16, "localFunc": 16, "localArg": 0 },
        "multiTopoIds": null
      }
    ]
  },
  {
    "asn": 65000,
    "routerId": "0000.0aff.0002",
    "hostname": "host2",
    "isisAreaId": "49.0000",
    "srgb": { "begin": 16000, "end": 24000 },
    "prefixes": [
      { "prefix": "10.0.0.0/30" },
      { "prefix": "10.255.0.2/32", "sids": [{ "algorithm": 0, "index": 2 }] }
    ],
    "links": [],
    "srv6Sids": []
  }
]
```

- `links[].local` and `links[].remote` contain advertised `ipv4` and `ipv6` addresses, `routerId` when known, and `interfaceId` when the link identifiers are advertised.
- `adjSids[].family` is derived from the IS-IS F flag or, for OSPFv2 and OSPFv3, from the protocol when available. Otherwise, it is `unspecified`.
- `endpointBehavior.flags` is the raw flags octet from the advertisement. `weight` is the End.X SID load-balancing weight.
- `srAlgorithms` lists the algorithms from the node's SR-Algorithm TLV as a JSON array of numbers (for example, `[0, 1]`). It is omitted if the node does not advertise the TLV.
- `prefixes[].sids` lists Prefix-SIDs by algorithm as `{ "algorithm", "index" }`. It is omitted if the prefix has no Prefix-SID.
