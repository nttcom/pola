---
title: Testing
linkTitle: Testing
weight: 50
description: Unit tests, coverage checks, scenario tests, and API changes.
---

The contribution workflow and Make targets are documented in [CONTRIBUTING.md]({{< repo-url "CONTRIBUTING.md" >}}).

## Unit tests

Add unit tests to cover all reachable lines, and run `make test-examples` for the separate examples module.

`make test-coverage-diff` checks changed-line coverage against `DIFF_BASE` and fails below `DIFF_COVER_MIN` (default 90%). CI enforces the same threshold on pull requests.

`make ci` runs the local checks. CI runs these checks except `make check-proto`, and also runs the following CI-only checks:

- `make test-race`
- `make vuln`
- editorconfig-checker
- CodeQL

The documentation build runs for changes under `docs/`.

## Scenario tests

Scenario tests run `polad` built from the source tree against emulated routers in Containerlab. Their topologies are under `test/scenario/`, separate from but similar to the [example labs]({{< ref "/docs/user/examples" >}}).

Run them with `make test-scenario`. `make test-scenario-parallel` runs four workers; tests that share a topology run on the same worker.

They require Docker, Containerlab, uv, and images for XRd and vJunos. Pola does not distribute these images.
Setup and options are documented in [test/README.md]({{< repo-url "test/README.md" >}}).

## Changing the gRPC API

Edit `api/pola/v1/pola.proto`, run `make proto`, and verify that `make check-proto` passes. CI does not run this check.

Update the [gRPC API]({{< ref "/docs/reference/grpc-api" >}}) and [pola]({{< ref "/docs/reference/pola" >}}) references in the same pull request.
