---
title: Dynamic Paths
linkTitle: Dynamic Paths
weight: 80
description: Compute segment lists with CSPF over the TED and understand when paths are recomputed.
---

`polad` computes a dynamic candidate path from the [TED]({{< ref "/docs/user/traffic-engineering-database" >}}).

## Prerequisites

- The TED is enabled (`global.ted.enable: true`) and contains the topology (`pola ted` shows nodes).
- `asn` in the policy file equals `global.ted.asn`.
- The headend and the nodes on the path advertise node SIDs for the data plane: SR-MPLS Prefix-SIDs with an SRGB, or SRv6 SIDs.

## Example

```yaml
asn: 65000
srPolicy:
  pcepSessionAddr: 192.0.2.1
  headendRouterID: 0000.0aff.0001
  endpointRouterID: 0000.0aff.0004
  name: policy-name
  color: 100
  candidatePath:
    dynamic:
      metric: igp
```

```bash
pola sr-policy add -f policy.yaml
```

The address endpoint form (`headend`, `endpoint`) is also supported; both addresses are looked up in the TED.

## Fields

| Field | Values | Description |
| ----- | ------ | ----------- |
| `metric` | `igp`, `te`, `delay`, `hopcount` | Required. The metric to minimize. |
| `dataPlane` | `sr-mpls`, `srv6` | Optional. |
| `underlayFamily` | `ipv4`, `ipv6` | Optional. The address family of the links the path uses. |
| `waypoints` | list of `routerID`, optional `sid` | Optional. Nodes the path must visit, in order. |

`dataPlane` and `underlayFamily` together select the underlay plane:

| `underlayFamily` | `dataPlane` | Status |
| ---------------- | ----------- | ------ |
| `ipv4` | `sr-mpls` | Supported |
| `ipv6` | `sr-mpls` | Supported |
| `ipv6` | `srv6` | Supported |
| `ipv4` | `srv6` | Rejected; SRv6 SIDs are IPv6 addresses |

If `dataPlane` or `underlayFamily` is omitted, Pola selects the only plane for which the headend advertises SIDs.
If several planes are possible, for example a dual-stack SR-MPLS headend with Prefix-SIDs in both families, the request fails with `TED_DATA_INCOMPLETE`; set the fields explicitly.

## Waypoints

```yaml
    dynamic:
      metric: igp
      waypoints:
        - routerID: 0000.0aff.0002
        - routerID: 0000.0aff.0003
          sid: "2001:db8:3:e000::"
```

The path concatenates shortest paths from the headend through each waypoint, in order, to the endpoint.
By default, Pola uses each waypoint's node SID. The optional `sid` overrides that SID (an MPLS label for SR-MPLS or an IPv6 address for SRv6); it is not validated against the TED.
For SRv6, the waypoint must still advertise an SRv6 SID.
The overriding segment uses the endpoint behavior and SID structure of the waypoint's first SRv6 SID.

## How the path is computed

CSPF runs Dijkstra's algorithm over the links of the selected plane, minimizing one metric. The result contains one node SID for each node after the headend:

- SR-MPLS: the node's algorithm-0 Prefix-SID in the plane's address family.
- SRv6: the node's advertised SRv6 SID.

If a node advertises multiple SIDs of the relevant type, Pola uses the first one received from GoBGP.
For SRv6, the selection does not consider the SID's behavior or algorithm.

Consequences:

- Long paths produce long segment lists. If a list exceeds the MSD the PCC advertised, the request fails with `PCEP_REQUEST_FAILED`.
- Adj-SIDs, SID-list compression, and uSID packing are not used.
- When several equal-cost paths exist, any one of them may be chosen, and repeated computations may differ.
- `te` and `delay` fail with `METRIC_NOT_CARRIED` if any link examined during the search lacks the metric, even if that link is not on the resulting path. A value of `0` counts as missing.
- A node without a SID for the plane fails the request with `TED_DATA_INCOMPLETE`, even off the best path.

Not supported: bandwidth, affinity, SRLG, include/exclude, and disjointness constraints, MSD-aware computation, and Flex-Algo.

## Recomputation on reports

`polad` computes paths for unsolicited PCRpt messages: reports that do not answer a Pola request and are not part of the initial state synchronization.
These include reports reflecting LSP state changes and reports for LSPs configured locally on the PCC.
LSPs relearned during the initial state synchronization are registered but not recomputed.

For each such report, with the TED enabled, `polad` computes a path and sends a PCUpd with the result.
It skips the computation for explicit paths that it created itself in the current session, and when the TED is disabled.

- Metric: the policy's metric if Pola created it; otherwise the first METRIC object in the report (IGP, TE, or hop count). Without one, or with another metric type, TE is used, or IGP for legacy Juniper PCCs.
- Plane: the policy's plane if Pola created it; otherwise the LSP's address family with SR-MPLS for IPv4. For IPv6, the data plane is derived from the PCC's path setup types, which fails if the PCC supports both SR-MPLS and SRv6.
- If computation fails, the error is logged and the report is dropped, so `pola sr-policy list` does not show the new state for that LSP.
- If the PCUpd cannot be sent (for example, the segment list exceeds the PCC's MSD), the error is logged and the report is registered as the PCC sent it.

Each computation uses the latest TED, including topology changes received after the session was established.

### Reports received before the first TED synchronization

With the TED enabled, `polad` waits for its initial synchronization with GoBGP before computing paths, because the TED is empty until then.
An unsolicited report that arrives earlier is registered exactly as the PCC sent it, with no PCUpd.
When the initial synchronization completes, `polad` computes the path for one deferred report per LSP (the one with the highest LSP-ID, the latest among equals) and sends the PCUpd.
The deferred computation is skipped if the LSP has been removed or given an explicit path in the meantime.
This does not depend on whether the session or the TED synchronization finishes first.
If the initial read from GoBGP fails, reports stay deferred until a later read succeeds.

{{% alert title="Known limitation: no recomputation on TED changes" color="warning" %}}
`polad` recomputes a path only when the PCC sends a report, and once after the initial TED synchronization for reports that were deferred.
A later topology change does not by itself move existing LSPs; they follow it the next time the PCC reports them.
{{% /alert %}}

{{% alert title="Explicit paths relearned after a restart" color="warning" %}}
After `polad` restarts, it no longer knows which LSPs had explicit paths.
With the TED enabled, the next unsolicited report for such an LSP triggers a CSPF computation and a PCUpd that replaces the explicit segment list.
{{% /alert %}}
