---
title: Interoperability
linkTitle: Interoperability
weight: 110
description: PCC interoperability, vendor-specific encodings, and known issues.
---

## PCC implementations

| Data plane | Implementations | Where |
| ---------- | --------------- | ----- |
| SR-MPLS | Cisco IOS-XR, Juniper Junos, FRRouting | sr-mpls-explicit-path lab and scenario tests |
| SRv6 full SID | Juniper Junos | srv6-explicit-path-l3vpn lab |
| SRv6 uSID | Juniper Junos (headend); Cisco IOS-XR (PCC and transit) | uSID labs and scenario tests |
| SRv6 uSID | Huawei VRP | Previously verified; not tested with current releases; no lab in the repository |

The [labs]({{< ref "/docs/user/examples" >}}) and scenario tests use IOS-XR 24.4.1 (XRd), Junos 25.2R1.9 (vJunos), and FRRouting 8.4.1.
The labs run the latest released `polad` image; the scenario tests run binaries built from the source tree.

## Vendor-specific encodings

Pola sends the SR Policy Association (RFC 9862) when the PCC advertises the required capability in its Open message.
As a compatibility exception, it also sends the association to PCCs that list the SR Policy Association type in `ASSOC-TYPE-LIST` but omit `SRPOLICY-CAPABILITY`, as Junos 25.2R1.9 does.

Otherwise, Pola uses a vendor-specific encoding selected by the association types in the PCC's `ASSOC-TYPE-LIST`: a Juniper `ASSOCIATION` object for association type `0xffe1`, and a Cisco `VENDOR-INFORMATION` object for all other PCCs.

See [What Pola sends]({{< ref "/docs/reference/standards#what-pola-sends" >}}) for the exact rules.

The Juniper encoding supports IPv4 endpoints only: Pola refuses to initiate a policy with an IPv6 endpoint on such a PCC (`PCEP_REQUEST_FAILED`).
There is no Huawei-specific encoding.

`pola session detail` shows the capabilities each PCC advertised.

## Known issues

Observed in the scenario tests with the dual-stack SR-MPLS topology:

- IOS-XR 24.4.1 rejects PCE-initiated SR-MPLS policies with an IPv6 endpoint (`pcinitiate: bad sock info`).
- IOS-XR 24.4.1 rejects PCE-initiated SR-MPLS policies with an IPv4 endpoint whose SIDs are IPv6 Prefix-SIDs (`Path-Type mismatch detected`).
- Junos 25.2R1.9 rejects PCE-initiated SR-MPLS policies with IPv6 endpoints because their SR Policy Association uses IPv6 (`IPv6 SRPAG received for non SRv6 LSP`).

Both implementations rejected SR-MPLS policies with IPv6 endpoints. Junos accepted an IPv4 endpoint over an IPv6 underlay; IOS-XR did not.
