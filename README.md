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

Pola PCE has been tested with the following PCCs:

* SR-MPLS: Cisco IOS-XR, Juniper Junos, and FRRouting
* SRv6 (full-SID): Juniper Junos
* SRv6 (uSID): Cisco IOS-XR and Juniper Junos

Huawei VRP was previously tested with SRv6 (uSID), but has not been tested with current releases.
No Huawei VRP lab or test is currently included in this repository.

See [Interoperability](https://nttcom.github.io/pola/docs/user/interoperability/) for tested versions and known issues.

## Installation & Use

* [Documentation](https://nttcom.github.io/pola/) (built from `develop`)
* [Installation](https://nttcom.github.io/pola/docs/user/installation/) (binaries, `go install`, Docker image)
* [Quick Start](https://nttcom.github.io/pola/docs/user/quick-start/)
* [`pola` reference](https://nttcom.github.io/pola/docs/reference/pola/)
* [`polad` reference](https://nttcom.github.io/pola/docs/reference/polad/) and [configuration](https://nttcom.github.io/pola/docs/reference/polad/configuration/)
* Examples (powered by [Containerlab](https://containerlab.dev/))
  * [Containerlab Conventions](examples/containerlab)
  * [Explicit Path (SR-MPLS)](examples/containerlab/explicit-path-sr-mpls)
  * [Explicit Path with L3VPN (SR-MPLS)](examples/containerlab/explicit-path-sr-mpls-l3vpn)
  * [Explicit Path with L3VPN (SRv6)](examples/containerlab/explicit-path-srv6-l3vpn)
  * [Dynamic Path (SRv6 uSID)](examples/containerlab/dynamic-path-srv6-usid)
  * [Dynamic Path with Loose Source Routing SFC (SRv6 uSID)](examples/containerlab/dynamic-path-srv6-usid-sfc)
  * [Flexible Algorithm (SR-MPLS)](examples/containerlab/flex-algo-sr-mpls)
  * [Flexible Algorithm (SRv6 uSID)](examples/containerlab/flex-algo-srv6-usid)
* [Go gRPC API Examples](examples/grpc/go) (for building your own controller)

## Contributing

If you are interested in contributing to the project, please refer to the
[CONTRIBUTING](CONTRIBUTING.md)
guidelines. Development commands (including Make targets) are documented there.

Feel free to fork the repository and create a Pull Request.
Your contributions are highly appreciated.

## Licensing

Pola PCE is licensed under the [MIT License](LICENSE).
