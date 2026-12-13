---
title: Documentation
linkTitle: Documentation
weight: 20
menu:
  main:
    weight: 20
description: Install, configure, and use Pola PCE.
---

Pola PCE is a stateful Path Computation Element (PCE) for Segment Routing networks and a PCEP library written in Go. It provisions SR Policies on routers (PCCs) over PCEP, supporting SR-MPLS and SRv6 (full SID and uSID).

{{% alert title="Development version" color="info" %}}
This site is built from the `{{< param github_branch >}}` branch and can describe features that are not in the latest release.
{{% /alert %}}

## Components

| Component | Description |
| --------- | ----------- |
| `polad` | The PCE daemon. Accepts PCEP sessions from PCCs, serves the gRPC API, and optionally builds a Traffic Engineering Database (TED) from BGP-LS. |
| `pola` | The command-line client. Manages SR Policies and inspects sessions and the TED through the gRPC API. |
| PCEP library | The Go package `github.com/nttcom/pola/pkg/packet/pcep`, usable on its own. |

```text
pola CLI /
your controller -- gRPC -->  polad  <--- PCEP ---  PCC (router)
                               ^
                               | gRPC
                               |
                             GoBGP  <-- BGP-LS --  network
```

## Features

- Active stateful PCE: PCE-initiated SR Policies (PCInitiate), updates (PCUpd), and state reports (PCRpt).
- SR-MPLS and SRv6 (full SID and uSID) segment lists.
- IPv4 and IPv6 underlays, including dual-stack topologies.
- Explicit paths: any segment list you define, optionally validated against the TED.
- Dynamic paths: shortest-path computation (CSPF) over a TED built from BGP-LS received by GoBGP.
- A gRPC API for building your own controller.

## Scope

- Pola is a PCE only. PCCs connect to Pola; Pola never connects to a PCC.
- Stateless path computation (PCReq/PCRep) is not supported.
- The PCEP listener supports TCP-MD5 (Linux only) but not TLS or TCP-AO. The gRPC API and the GoBGP connection have no TLS or authentication.
- SR Policy state is held in memory and is relearned from PCCs after a restart.
- CSPF optimizes a single metric and supports no other constraints (bandwidth, affinity, SRLG, disjointness).

See [Standards and Feature Support]({{< ref "/docs/reference/standards" >}}) for the complete list of supported standards and features.
