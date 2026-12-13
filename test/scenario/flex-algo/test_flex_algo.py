# Copyright (c) 2022 NTT Communications Corporation
#
# This software is released under the MIT License.
# see https://github.com/nttcom/pola/blob/main/LICENSE

import os
import re
import time

import paramiko
import pytest
from helpers.router import (
    flex_asla,
    junos_lsp_segments,
    pola_add_policy,
    pola_policies,
    pola_segments,
    sr_algorithms,
    ssh_run,
    ted_link,
    ted_node,
    traceroute_hops,
    wait_until_policy,
)
from helpers.wait import (
    get_ted,
    run_command,
    wait_for_ssh,
    wait_until_command_success,
    wait_until_lsp_up,
    wait_until_ted_has_links,
    wait_until_ted_has_routers,
)

HERE = os.path.abspath(os.path.dirname(__file__))

# Keep xdist_group on each class: pytest-xdist combines marks from the module
# and class instead of letting the class-level mark override the module mark.

# Shared topology: (node_a, node_b, IGP, TE, delay, affinity).
BLUE, RED = 0b100, 0b010
LINK_TABLE = [
    ("pe01", "p01", 10, 10, 1000, BLUE),
    ("pe01", "p02", 100, 10, 10, 0),
    ("pe02", "p01", 120, 10, 10, BLUE),
    ("pe02", "p02", 10, 100, 1000, BLUE),
    ("p01", "p02", 10, 10, 10, RED | BLUE),
]
NODE_NUMBER = {"pe01": 1, "pe02": 2, "p01": 3, "p02": 4}
FLEX_ALGOS = (128, 129, 130)

# Expected FADs from XRd (RFC 9350 §5.1): metric types 0=IGP, 1=min-delay, 2=TE.
EXPECTED_FADS = {
    128: {"metricType": 0, "excludeAny": [RED]},
    129: {"metricType": 2, "includeAny": [BLUE]},
    130: {"metricType": 1},
}
FAD_ADVERTISERS = ("pe01", "p01", "p02")

UNDEFINED_ALGORITHM_ERROR = "no Flex-Algo definition for algorithm 199 in the TED"
INITIATE_RACE_LOG = "Report precedes the response to PCInitiate, not recomputing"


def router_id(lab_number: int, name: str) -> str:
    return f"0000.000{lab_number}.000{NODE_NUMBER[name]}"


def link_attributes(lab_number: int) -> dict[tuple[str, str], dict]:
    """Expected attributes of every directed link."""

    expected = {}
    for a, b, igp, te, delay, affinity in LINK_TABLE:
        attrs = {"igp": igp, "te": te, "minDelay": delay, "affinity": affinity}
        expected[(router_id(lab_number, a), router_id(lab_number, b))] = attrs
        expected[(router_id(lab_number, b), router_id(lab_number, a))] = attrs

    return expected


def expected_link_set(lab_number: int) -> set[frozenset[str]]:
    return {
        frozenset((router_id(lab_number, a), router_id(lab_number, b)))
        for a, b, *_ in LINK_TABLE
    }


def assert_ted_link_attributes(ted: list, lab_number: int) -> None:
    """Check that Flex-Algo link attributes are advertised only in ASLA."""

    for (local, remote), want in link_attributes(lab_number).items():
        link = ted_link(ted, local, remote)

        igp = next(m["value"] for m in link["metrics"] if m["type"] == "igp")
        assert igp == want["igp"], (local, remote)

        asla = flex_asla(link)
        assert asla.get("te") == want["te"], (local, remote, asla)
        assert asla.get("minDelay") == want["minDelay"], (local, remote, asla)
        assert asla.get("affinity", [0])[0] == want["affinity"], (local, remote, asla)

        # Reject legacy top-level attributes and malformed ASLA.
        assert not link.get("adminGroup"), (local, remote, link)
        assert not link.get("extendedAdminGroup"), (local, remote, link)
        assert not link.get("aslaMalformed"), (local, remote, link)


def wait_for_ted_link_attributes(pola: str, lab_number: int) -> list:
    """Wait until all links have the expected ASLA attributes in the TED."""

    deadline = time.time() + 300
    while True:
        ted = get_ted(pola)
        try:
            assert_ted_link_attributes(ted, lab_number)
            return ted
        except (AssertionError, StopIteration, KeyError):
            assert time.time() < deadline, "TED link attributes did not converge"
            time.sleep(5)


def assert_ted_flex_algo_definitions(ted: list, lab_number: int) -> None:
    for name in NODE_NUMBER:
        node = ted_node(ted, router_id(lab_number, name))
        assert {0, *FLEX_ALGOS} <= set(sr_algorithms(node)), name

        fads = {f["algorithm"]: f for f in node.get("flexAlgoDefs", [])}
        if name not in FAD_ADVERTISERS:
            assert not fads, f"{name} must only participate: {fads}"
            continue

        assert set(fads) == set(EXPECTED_FADS), name
        for algorithm, want in EXPECTED_FADS.items():
            got = fads[algorithm]
            assert got["metricTypeKnown"], (name, algorithm)

            for key, value in want.items():
                assert got.get(key) == value, (name, algorithm, key, got)


def add_policy_ok(pola: str, policy_file: str) -> None:
    result = pola_add_policy(pola, policy_file)
    assert "success" in result.stdout.lower(), (
        f"failed to add {policy_file}\nstdout: {result.stdout}\nstderr: {result.stderr}"
    )


def assert_undefined_algorithm_rejected(pola: str, headend: str, session: str) -> None:
    """Check that an algorithm without a FAD is rejected without creating state."""

    result = pola_add_policy(pola, "/sr-policies/pe02-algo199.yaml")
    assert result.returncode != 0
    assert UNDEFINED_ALGORITHM_ERROR in result.stderr, result.stderr

    assert "pe02-algo199" not in pola_policies(pola, session)
    assert "pe02-algo199" not in ssh_run(headend, "show spring-traffic-engineering lsp")


# --------------------------------------------------------------------------
# SR-MPLS
# --------------------------------------------------------------------------

MPLS_LAB = "flex-algo-sr-mpls"
MPLS_DIR = os.path.join(HERE, "sr-mpls")
MPLS_POLA = f"clab-{MPLS_LAB}-pola"
MPLS_PE01 = f"clab-{MPLS_LAB}-pe01"  # XRd, PCC
MPLS_PE02 = f"clab-{MPLS_LAB}-pe02"  # Junos, PCC
MPLS_PE01_SESSION = "10.0.0.1"
MPLS_PE02_SESSION = "10.0.0.2"
MPLS_ROUTER_NUMBER = 3

# Prefix-SID index = algorithm base + node number; label = SRGB + index.
SRGB = 16000


def mpls_label(algorithm: int, node: str) -> int:
    base = {0: 0, 128: 1000, 129: 2000, 130: 3000}[algorithm]
    return SRGB + base + NODE_NUMBER[node]


# Each case is (algorithm, labels pe02->pe01, first-label next-hop interface,
# traceroute hops). Hop addresses are the responding routers' incoming interfaces.
JUNOS_CASES = {
    "igp": (
        0,
        [16004, 16003, 16001],
        "ge-0/0/1.0",
        ["10.0.4.1", "10.0.5.1", "10.0.1.1"],
    ),
    "algo128": (128, [17004, 17001], "ge-0/0/1.0", ["10.0.4.1", "10.0.2.1"]),
    "algo129": (129, [18003, 18001], "ge-0/0/0.0", ["10.0.3.1", "10.0.1.1"]),
    "algo130": (
        130,
        [19003, 19004, 19001],
        "ge-0/0/0.0",
        ["10.0.3.1", "10.0.5.2", "10.0.2.1"],
    ),
}

# Each case is (algorithm, preference, labels pe01->pe02).
XRD_CASES = {
    "igp": (0, 100, [16003, 16004, 16002]),
    "algo128": (128, 128, [17004, 17002]),
    "algo129": (129, 129, [18003, 18002]),
    "algo130": (130, 130, [19004, 19003, 19002]),
}


@pytest.fixture(scope="module")
def sr_mpls_lab(clab_deploy_module):
    """Deploy the SR-MPLS lab and wait for the PCE to learn the full TED."""

    clab_deploy_module(MPLS_DIR)

    print("Waiting for PCEP sessions")
    for session in (MPLS_PE01_SESSION, MPLS_PE02_SESSION):
        wait_until_command_success(
            f"docker exec {MPLS_POLA} /bin/pola session -p 50052 | grep 'Session #.: {session}'"
        )

    wait_until_ted_has_routers(
        MPLS_POLA, [router_id(MPLS_ROUTER_NUMBER, n) for n in NODE_NUMBER]
    )
    wait_until_ted_has_links(MPLS_POLA, expected_link_set(MPLS_ROUTER_NUMBER))


class TestFlexAlgoSRMPLS:
    """Test SR-MPLS Flex-Algo path computation, installation and forwarding."""

    pytestmark = pytest.mark.xdist_group(MPLS_LAB)

    def test_ted_carries_flex_algo_state(self, sr_mpls_lab):
        """Check FADs, per-algorithm Prefix-SIDs and ASLA attributes in the TED."""

        ted = wait_for_ted_link_attributes(MPLS_POLA, MPLS_ROUTER_NUMBER)

        assert_ted_flex_algo_definitions(ted, MPLS_ROUTER_NUMBER)

        for name, number in NODE_NUMBER.items():
            node = ted_node(ted, router_id(MPLS_ROUTER_NUMBER, name))
            loopback = next(
                p for p in node["prefixes"] if p["prefix"] == f"10.255.0.{number}/32"
            )
            sids = {s["algorithm"]: s["index"] for s in loopback["sids"]}
            assert sids == {
                0: number,
                128: 1000 + number,
                129: 2000 + number,
                130: 3000 + number,
            }, name

    @pytest.mark.parametrize("case", JUNOS_CASES)
    def test_junos_headend(self, sr_mpls_lab, case):
        """Check that Junos installs and forwards over the requested Flex-Algo path."""

        algorithm, labels, interface, hops = JUNOS_CASES[case]
        name = f"pe02-{case}"

        add_policy_ok(MPLS_POLA, f"/sr-policies/{name}.yaml")

        # PCE: computed policy.
        policy = wait_until_policy(MPLS_POLA, MPLS_PE02_SESSION, name)
        plane = policy["candidatePath"]["dynamic"]["plane"]
        assert plane["algorithm"] == algorithm
        assert plane["dataPlane"] == "sr-mpls"
        assert pola_segments(policy) == labels

        # PCC: installed path.
        ssh = wait_for_ssh(MPLS_PE02)
        try:
            installed = wait_until_lsp_up(ssh, name)
        finally:
            ssh.close()
        assert junos_lsp_segments(installed) == labels, installed

        # Control plane: the first label resolves through the algorithm-specific
        # topology; the last is pe01's Node SID for that algorithm.
        assert labels[-1] == mpls_label(algorithm, "pe01")
        first = ssh_run(MPLS_PE02, f"show route table mpls.0 label {labels[0]}")
        assert f"via {interface}" in first, first

        # Forwarding: verify the installed policy's path.
        trace = ssh_run(
            MPLS_PE02,
            f"traceroute mpls segment-routing spring-te source-routing-path {name}",
        )
        assert traceroute_hops(trace) == hops, trace

    def test_undefined_algorithm_is_rejected(self, sr_mpls_lab):
        """An algorithm without a FAD fails before any SID or path lookup."""

        assert_undefined_algorithm_rejected(MPLS_POLA, MPLS_PE02, MPLS_PE02_SESSION)

    def test_xrd_headend_keeps_requested_intent(self, sr_mpls_lab):
        """Ensure XRd reports do not overwrite the intent of a PCInitiate LSP."""

        for case in XRD_CASES:
            add_policy_ok(MPLS_POLA, f"/sr-policies/pe01-{case}.yaml")

        def assert_state():
            policies = pola_policies(MPLS_POLA, MPLS_PE01_SESSION)
            # One session per poll: XRd's management SSH is slow under load.
            ssh = wait_for_ssh(MPLS_PE01, timeout=30)
            try:
                for case, (algorithm, color, labels) in XRD_CASES.items():
                    name = f"pe01-{case}"
                    assert name in policies, (name, sorted(policies))
                    plane = policies[name]["candidatePath"]["dynamic"]["plane"]
                    assert plane["algorithm"] == algorithm, name
                    assert pola_segments(policies[name]) == labels, name

                    _, stdout, _ = ssh.exec_command(
                        f"show segment-routing traffic-eng policy color {color} "
                        "endpoint ipv4 10.255.0.2",
                        timeout=30,
                    )
                    output = stdout.read().decode()
                    assert "Operational: up" in output, output
                    assert re.findall(r"SID\[\d+\]:\s*(\d+)", output) == [
                        str(label) for label in labels
                    ], output
            finally:
                ssh.close()

        # Wait for XRd to program the policies; retry transient SSH failures.
        deadline = time.time() + 120
        while True:
            try:
                assert_state()
                break
            except (AssertionError, TimeoutError, OSError, paramiko.SSHException):
                assert time.time() < deadline
                time.sleep(5)

        # Confirm that the initial report preceded the PCInitiate response.
        log = run_command(f"docker exec {MPLS_POLA} cat /var/log/pola/polad.log")
        assert INITIATE_RACE_LOG in log.stdout

        # Allow several periodic reports, then check that the intent is preserved.
        time.sleep(30)
        assert_state()


# --------------------------------------------------------------------------
# SRv6 uSID
# --------------------------------------------------------------------------

SRV6_LAB = "flex-algo-srv6-usid"
SRV6_DIR = os.path.join(HERE, "srv6-usid")
SRV6_POLA = f"clab-{SRV6_LAB}-pola"
SRV6_PE02 = f"clab-{SRV6_LAB}-pe02"  # Junos, PCC
SRV6_PE02_SESSION = "fd00::2"
SRV6_ROUTER_NUMBER = 4

# Separate uSID block per algorithm.
USID_BLOCK = {0: "fcbb:bb00", 128: "fcbb:bb01", 129: "fcbb:bb02", 130: "fcbb:bb03"}


def usid(algorithm: int, node: str) -> str:
    return f"{USID_BLOCK[algorithm]}:100{NODE_NUMBER[node]}::"


# Each case is (algorithm, uSID nodes pe02->pe01, pe01 locator next-hop
# interface, traceroute hops).
SRV6_CASES = {
    "igp": (0, ["p02", "p01", "pe01"], "ge-0/0/1.0", ["p02", "p01", "pe01"]),
    "algo128": (128, ["p02", "pe01"], "ge-0/0/1.0", ["p02", "pe01"]),
    "algo129": (129, ["p01", "pe01"], "ge-0/0/0.0", ["p01", "pe01"]),
    "algo130": (130, ["p01", "p02", "pe01"], "ge-0/0/0.0", ["p01", "p02", "pe01"]),
}


@pytest.fixture(scope="module")
def srv6_usid_lab(clab_deploy_module):
    """Deploy the SRv6 uSID lab and wait for the PCE to learn the full TED."""

    clab_deploy_module(SRV6_DIR)

    print("Waiting for PCEP session")
    wait_until_command_success(
        f"docker exec {SRV6_POLA} /bin/pola session -p 50052 "
        f"| grep 'Session #.: {SRV6_PE02_SESSION}'"
    )

    wait_until_ted_has_routers(
        SRV6_POLA, [router_id(SRV6_ROUTER_NUMBER, n) for n in NODE_NUMBER]
    )
    wait_until_ted_has_links(SRV6_POLA, expected_link_set(SRV6_ROUTER_NUMBER))


class TestFlexAlgoSRv6uSID:
    """Test SRv6 uSID Flex-Algo path computation and locator forwarding.

    Forwarding is verified per locator. End-to-end forwarding across a
    multi-uSID carrier is not asserted because the SID shift is not
    observable hop by hop through the XRd transit routers.
    """

    pytestmark = pytest.mark.xdist_group(SRV6_LAB)

    def test_ted_carries_flex_algo_state(self, srv6_usid_lab):
        """Check FADs, per-algorithm uSID locators and ASLA attributes in the TED."""

        ted = wait_for_ted_link_attributes(SRV6_POLA, SRV6_ROUTER_NUMBER)

        assert_ted_flex_algo_definitions(ted, SRV6_ROUTER_NUMBER)

        for name in NODE_NUMBER:
            node = ted_node(ted, router_id(SRV6_ROUTER_NUMBER, name))
            sids = {
                s["endpointBehavior"]["algorithm"]: s["sids"] for s in node["srv6Sids"]
            }
            assert sids == {a: [usid(a, name)] for a in USID_BLOCK}, name

    @pytest.mark.parametrize("case", SRV6_CASES)
    def test_junos_headend(self, srv6_usid_lab, case):
        """Check that Junos installs and forwards over the requested Flex-Algo path."""

        algorithm, nodes, interface, hops = SRV6_CASES[case]
        name = f"pe02-{case}"
        segments = [usid(algorithm, n) for n in nodes]

        add_policy_ok(SRV6_POLA, f"/sr-policies/{name}.yaml")

        # PCE: computed policy.
        policy = wait_until_policy(SRV6_POLA, SRV6_PE02_SESSION, name)
        plane = policy["candidatePath"]["dynamic"]["plane"]
        assert plane["algorithm"] == algorithm
        assert plane["dataPlane"] == "srv6"
        assert pola_segments(policy) == segments

        # PCC: installed path.
        ssh = wait_for_ssh(SRV6_PE02)
        try:
            installed = wait_until_lsp_up(ssh, name)
        finally:
            ssh.close()
        assert junos_lsp_segments(installed) == segments, installed

        # Control plane: verify that the pe01 locator uses the algorithm's
        # topology.
        locator = f"{usid(algorithm, 'pe01')}/48"
        route = ssh_run(SRV6_PE02, f"show route {locator}")
        assert f"via {interface}" in route, route

        # Forwarding: trace to the locator, not through the uSID list.
        # Router loopbacks are fd00:ffff::<node number>.
        trace = ssh_run(
            SRV6_PE02,
            f"traceroute {usid(algorithm, 'pe01')} no-resolve wait 2 ttl 8",
        )
        visited = re.findall(r"^\s*\d+\s+(fd00:ffff::\d+)\s", trace, re.MULTILINE)
        assert visited == [f"fd00:ffff::{NODE_NUMBER[n]}" for n in hops], trace

    def test_undefined_algorithm_is_rejected(self, srv6_usid_lab):
        """An algorithm without a FAD fails before any SID or path lookup."""

        assert_undefined_algorithm_rejected(SRV6_POLA, SRV6_PE02, SRV6_PE02_SESSION)
