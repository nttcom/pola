# Copyright (c) 2022 NTT Communications Corporation
#
# This software is released under the MIT License.
# see https://github.com/nttcom/pola/blob/main/LICENSE

"""Helpers that query Pola and the routers for Flex-Algo scenario checks."""

import json
import re
import subprocess
import time

from helpers.wait import run_command, wait_for_ssh

GRPC_PORT = 50052


def pola_add_policy(pola: str, policy_file: str) -> subprocess.CompletedProcess:
    """Add an SR policy through the pola CLI and return the finished process."""

    return run_command(
        f"docker exec {pola} /bin/pola sr-policy add -f {policy_file} -p {GRPC_PORT}"
    )


def pola_policies(pola: str, session: str) -> dict[str, dict]:
    """Return the SR policies of one PCEP session keyed by policy name."""

    result = run_command(
        f"docker exec {pola} /bin/pola sr-policy list -j -p {GRPC_PORT}"
    )
    assert result.returncode == 0, result.stderr

    for sess in json.loads(result.stdout):
        if sess["peerAddress"] == session:
            return {p["policyName"]: p for p in sess.get("srPolicies", [])}

    return {}


def wait_until_policy(
    pola: str, session: str, name: str, timeout: int = 60, interval: int = 1
) -> dict:
    """Wait until the PCC reports the policy."""

    deadline = time.time() + timeout
    while True:
        policies = pola_policies(pola, session)
        if name in policies:
            return policies[name]
        if time.time() > deadline:
            raise TimeoutError(f"Timeout waiting for policy {name}: {sorted(policies)}")
        time.sleep(interval)


def pola_segments(policy: dict) -> list:
    """Return the SIDs of a policy as MPLS labels or SRv6 SID strings."""

    return [s.get("sid") or s.get("srv6Sid") or s for s in policy["segmentList"]]


def ssh_run(host: str, command: str) -> str:
    """Run one operational command on a router and return its output."""

    ssh = wait_for_ssh(host)
    try:
        _, stdout, _ = ssh.exec_command(command)
        return stdout.read().decode()
    finally:
        ssh.close()


def sr_algorithms(node: dict) -> list[int]:
    """Return the SR-Algorithm TLV of a TED node."""

    return node.get("srAlgorithms", [])


def ted_node(ted: list, router_id: str) -> dict:
    return next(n for n in ted if n["routerId"] == router_id)


def ted_link(ted: list, local: str, remote: str) -> dict:
    node = ted_node(ted, local)
    return next(link for link in node["links"] if link["remote"]["routerId"] == remote)


def flex_asla(link: dict) -> dict:
    """Return the single ASLA entry scoped to the Flex-Algo application."""

    # RFC 9350 §12 assigns bit 3 (0x10) to the Flex-Algo application.
    # An omitted standardApplications means an empty mask.
    entries = [
        a
        for a in link.get("asla", [])
        if int((a.get("standardApplications") or "00")[:2], 16) & 0x10
    ]
    assert len(entries) == 1, link
    return entries[0]


def junos_lsp_segments(output: str) -> list:
    """Extract SR-MPLS labels or SRv6 uSID carriers from a Junos LSP detail."""

    labels = re.findall(r"SID type:\s*20-bit label,\s*Value:\s*(\d+)", output)
    if labels:
        return [int(label) for label in labels]

    return re.findall(r"SID type:\s*Micro SRv6 SID,\s*Value:\s*([0-9a-fA-F:]+)", output)


def traceroute_hops(output: str) -> list[str]:
    """Return the distinct hop addresses of a Junos MPLS OAM traceroute in order.

    The command probes once per segment, so the same hop appears repeatedly.
    """

    hops: list[str] = []
    for line in output.splitlines():
        match = re.match(
            r"\s+\d+\s+(?:\d+\s+\w+\s+)?(\d+\.\d+\.\d+\.\d+)\s.*(?:Success|Egress)",
            line,
        )
        if match and (not hops or hops[-1] != match.group(1)):
            hops.append(match.group(1))

    return hops
