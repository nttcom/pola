---
title: Examples
linkTitle: Examples
weight: 100
description: Containerlab labs and Go gRPC client examples in the repository.
---

The labs run `polad` with emulated routers under [Containerlab](https://containerlab.dev/).
Each lab's README is the canonical description of its topology, images, and commands.
Host setup shared by all labs is in the [Containerlab conventions]({{< repo-url "examples/containerlab/README.md" >}}).

| Lab | Data plane | Path | Routers | TED |
| --- | ---------- | ---- | ------- | --- |
| [sr-mpls-explicit-path]({{< repo-url "examples/containerlab/sr-mpls-explicit-path" "tree" >}}) | SR-MPLS | Explicit | IOS-XR (XRd), Junos (vJunos), FRRouting | Disabled |
| [sr-mpls-explicit-path-l3vpn]({{< repo-url "examples/containerlab/sr-mpls-explicit-path-l3vpn" "tree" >}}) | SR-MPLS, VPNv4 | Explicit | FRRouting | Disabled |
| [srv6-explicit-path-l3vpn]({{< repo-url "examples/containerlab/srv6-explicit-path-l3vpn" "tree" >}}) | SRv6, VPNv4/VPNv6 | Explicit | Junos (vJunos) | Disabled |
| [srv6-usid-dynamic-path]({{< repo-url "examples/containerlab/srv6-usid-dynamic-path" "tree" >}}) | SRv6 uSID | Dynamic | IOS-XR (XRd), Junos (vJunos, PCC) | GoBGP |
| [flex-algo-sr-mpls]({{< repo-url "examples/containerlab/flex-algo-sr-mpls" "tree" >}}) | SR-MPLS | Dynamic, Flex-Algo 128-130 | IOS-XR (XRd, PCC), Junos (vJunos, PCC) | GoBGP |
| [flex-algo-srv6-usid]({{< repo-url "examples/containerlab/flex-algo-srv6-usid" "tree" >}}) | SRv6 uSID | Dynamic, Flex-Algo 128-130 | IOS-XR (XRd), Junos (vJunos, PCC) | GoBGP |
| [srv6-usid-dynamic-path-loose-source-routing-sfc]({{< repo-url "examples/containerlab/srv6-usid-dynamic-path-loose-source-routing-sfc" "tree" >}}) | SRv6 uSID | Dynamic with waypoints | IOS-XR (XRd), Junos (vJunos, PCC) | GoBGP |

The explicit-path labs disable the TED and therefore use `--no-sid-validate` when adding policies.

The uSID labs use port 50051 for GoBGP and 50052 for `polad`'s gRPC server.
Their commands use `pola -p 50052`.

Router images (XRd, vJunos) are not distributed with Pola; obtain them from the vendors.
The labs run the latest released image (`ghcr.io/nttcom/pola:latest-debug`), so features that exist only on the `{{< param github_branch >}}` branch may not be available.
The [scenario tests]({{< ref "/docs/developer/testing#scenario-tests" >}}) use their own topologies.

## Go gRPC client

[examples/grpc/go]({{< repo-url "examples/grpc/go" "tree" >}}) contains small programs demonstrating the [gRPC API]({{< ref "/docs/reference/grpc-api" >}}): listing and deleting sessions, creating explicit, SRv6, and dynamic policies (with and without SID validation), listing and deleting policies, and querying the TED.

Use them as a starting point for your own controller.
