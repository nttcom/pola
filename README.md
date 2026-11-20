<p align="center">
<img src="https://github.com/nttcom/pola/blob/main/docs/figures/pola-logo.png" alt="Pola" width="20%">
</p>

# Pola PCE

[![Linter](https://github.com/nttcom/pola/actions/workflows/ci.yml/badge.svg)](https://github.com/nttcom/pola/actions)
[![Releaser](https://github.com/nttcom/pola/actions/workflows/release.yml/badge.svg)](https://github.com/nttcom/pola/actions)
[![Go Reference](https://pkg.go.dev/badge/github.com/nttcom/pola.svg)](https://pkg.go.dev/github.com/nttcom/pola)
[![Go version](https://img.shields.io/github/go-mod/go-version/nttcom/pola)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Pola PCE is an implementation of the Path Computation Element (PCE)
and a PCEP Library in Go.

## Features

* Support for SRv6 (full-SID/uSID) and SR-MPLS
* IPv4 / IPv6 underlay support, including dual-stack topologies
* Implementation of active stateful PCE functionality (PCInitiate, PCUpdate, etc.)
* Dynamic and explicit SR policy definition using YAML
  * Dynamic path: Utilizes CSPF with GoBGP BGP-LS TED
  * Explicit path: Allows users to define and provision any Segment List

## Interoperability

Pola has been tested with Cisco IOS-XR, Juniper Junos, and FRRouting for SR-MPLS, with Junos for SRv6 (full-SID), and with Junos and IOS-XR for SRv6 (uSID).
Huawei VRP was previously verified for SRv6 (uSID), but it has not been tested with current releases, and the repository has no lab or test for it.
See [Interoperability](https://nttcom.github.io/pola/docs/user/interoperability/) for the details, tested versions, and known issues.

## Installation & Use

* [Documentation](https://nttcom.github.io/pola/) (built from `develop`)
* [Installation](https://nttcom.github.io/pola/docs/user/installation/) (binaries, `go install`, Docker image)
* [Quick Start](https://nttcom.github.io/pola/docs/user/quick-start/)
* [`pola` reference](https://nttcom.github.io/pola/docs/reference/pola/)
* [`polad` reference](https://nttcom.github.io/pola/docs/reference/polad/) and [configuration](https://nttcom.github.io/pola/docs/reference/polad/configuration/)
* Examples (powered by [Containerlab](https://containerlab.dev/))
  * [Containerlab Conventions](examples/containerlab)
  * [SR-MPLS Explicit Path](examples/containerlab/sr-mpls-explicit-path)
  * [SR-MPLS L3VPN](examples/containerlab/sr-mpls-explicit-path-l3vpn)
  * [SRv6 Explicit Path L3VPN](examples/containerlab/srv6-explicit-path-l3vpn)
  * [SRv6 uSID Dynamic Path](examples/containerlab/srv6-usid-dynamic-path)
  * [SRv6 uSID Loose Source Routing SFC](examples/containerlab/srv6-usid-dynamic-path-loose-source-routing-sfc)
* [Go gRPC API Examples](examples/grpc/go) (for building your own controller)

## Contributing

If you are interested in contributing to the project, please refer to the
[CONTRIBUTING](CONTRIBUTING.md)
guidelines. Development commands (including Make targets) are documented there.

Feel free to fork the repository and create a Pull Request.
Your contributions are highly appreciated.

## Licensing

Pola PCE is licensed under the [MIT License](LICENSE).
