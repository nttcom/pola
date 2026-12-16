---
title: Pola PCE
description: A multi-vendor stateful PCE for SR-MPLS and SRv6, with a PCEP library in Go.
---

{{< blocks/lead color="light" >}}
<div class="mx-auto">
  <img class="pola-hero__logo" src="{{< static-url "images/pola.png" >}}" alt="" width="160" height="160">
  <h1 class="pola-hero__title">Pola PCE</h1>
  <p class="pola-hero__subtitle">A multi-vendor stateful PCE for SR-MPLS and SRv6 networks.</p>
  <a class="btn btn-lg btn-primary me-3 mb-4" href="{{< ref "/docs" >}}">Documentation <i class="fas fa-arrow-alt-circle-right ms-2" aria-hidden="true"></i></a>
  <a class="btn btn-lg btn-primary me-3 mb-4" href="https://github.com/nttcom/pola/releases">Releases <i class="fab fa-github ms-2" aria-hidden="true"></i></a>
  <p class="pola-hero__note">This site is built from the <code>{{< param github_branch >}}</code> branch and may describe features that are not yet released.</p>
</div>
{{< /blocks/lead >}}

{{% blocks/section color="light" type="row" %}}
{{% blocks/feature icon="fa-route" title="Explicit and dynamic paths" %}}
Provision explicit segment lists, or compute paths dynamically using CSPF with BGP-LS information.
{{% /blocks/feature %}}
{{% blocks/feature icon="fa-network-wired" title="Multi-vendor interoperability" %}}
Interoperable with routers from multiple vendors. See [examples](https://github.com/nttcom/pola/tree/main/examples/containerlab).
{{% /blocks/feature %}}
{{% blocks/feature icon="fa-code" title="Programmable" %}}
Build your own controller using the gRPC API, or reuse the PCEP library in Go.
{{% /blocks/feature %}}
{{% /blocks/section %}}
