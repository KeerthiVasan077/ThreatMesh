import uuid
from types import SimpleNamespace

from app.services.graph_engine import build_attack_graph, format_react_flow


def test_isolated_cves_excluded_and_valid_chains_scored():
    asset = SimpleNamespace(
        id=uuid.uuid4(),
        name="AWS IMDS Node API",
        cpe_uri="cpe:2.3:a:nodejs:node.js:18.16.0:*:*:*:*:*:*:*",
        vendor="nodejs",
        product="node.js",
        version="18.16.0",
        criticality="critical",
    )

    chainable_cve = SimpleNamespace(
        id="CVE-2024-9001",
        description="SSRF leading to AWS metadata token theft.",
        cvss_score=9.8,
        severity="CRITICAL",
        cwe_ids=["CWE-918"],
        cpe_matches=["cpe:2.3:a:nodejs:node.js:18.16.0:*:*:*:*:*:*:*"],
        has_exploit=True,
        exploit_url="https://www.exploit-db.com/exploits/51901",
    )

    # Matches asset, but has no mapped CWE -> Technique link
    unmapped_cwe_cve = SimpleNamespace(
        id="CVE-2024-9991",
        description="Minor warning log issue in Node.js.",
        cvss_score=4.0,
        severity="MEDIUM",
        cwe_ids=["CWE-9999"],
        cpe_matches=["cpe:2.3:a:nodejs:node.js:18.16.0:*:*:*:*:*:*:*"],
        has_exploit=False,
        exploit_url=None,
    )

    # Unrelated product (noise CVE)
    noise_cve = SimpleNamespace(
        id="CVE-2023-8100",
        description="XSS in unrelated plugin.",
        cvss_score=5.0,
        severity="MEDIUM",
        cwe_ids=["CWE-918"],
        cpe_matches=["cpe:2.3:a:unrelated:plugin:1.0.0:*:*:*:*:*:*:*"],
        has_exploit=False,
        exploit_url=None,
    )

    technique = SimpleNamespace(
        id="T1190",
        name="Exploit Public-Facing Application",
        tactic="initial-access",
        description="Exploit internet-facing app.",
        cwe_ids=["CWE-918"],
        kill_chain_order=1,
    )

    graph, chains, metrics = build_attack_graph(
        [asset],
        [chainable_cve, unmapped_cwe_cve, noise_cve],
        [technique],
    )

    assert metrics["total_cves_in_db"] == 3
    assert metrics["asset_matched_cves"] == 2
    assert metrics["chained_attack_path_cves"] == 1

    assert len(chains) == 1
    chain = chains[0]
    assert chain.cve_id == "CVE-2024-9001"
    assert chain.cwe_id == "CWE-918"
    assert chain.technique_id == "T1190"
    assert chain.tactic == "initial-access"
    assert 0.0 <= chain.chain_risk_score <= 100.0
    assert chain.chain_risk_score >= 80.0

    # Verify React Flow formatting & left-to-right column positions
    flow = format_react_flow(graph, chains)
    assert len(flow.nodes) == 5
    assert len(flow.edges) == 4
    positions = {node.type: node.position.x for node in flow.nodes}
    assert (
        positions["asset"]
        < positions["cve"]
        < positions["cwe"]
        < positions["technique"]
        < positions["tactic"]
    )
    assert all(edge.animated is True for edge in flow.edges)


def test_exploits_only_and_min_cvss_filters():
    asset = SimpleNamespace(
        id=uuid.uuid4(),
        name="Edge Nginx Proxy",
        cpe_uri="cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
        vendor="f5",
        product="nginx",
        version="1.24.0",
        criticality="high",
    )
    cve_no_exploit = SimpleNamespace(
        id="CVE-2024-5001",
        description="Path traversal without public exploit.",
        cvss_score=6.5,
        severity="MEDIUM",
        cwe_ids=["CWE-22"],
        cpe_matches=["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"],
        has_exploit=False,
        exploit_url=None,
    )
    technique = SimpleNamespace(
        id="T1190",
        name="Exploit Public-Facing Application",
        tactic="initial-access",
        description="Exploit internet-facing app.",
        cwe_ids=["CWE-22"],
        kill_chain_order=1,
    )

    _, chains_all, _ = build_attack_graph([asset], [cve_no_exploit], [technique])
    assert len(chains_all) == 1

    _, chains_exploits, _ = build_attack_graph(
        [asset], [cve_no_exploit], [technique], exploits_only=True
    )
    assert len(chains_exploits) == 0

    _, chains_high_cvss, _ = build_attack_graph(
        [asset], [cve_no_exploit], [technique], min_cvss=8.0
    )
    assert len(chains_high_cvss) == 0
