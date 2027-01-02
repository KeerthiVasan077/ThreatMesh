import uuid
from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.models import Asset, AssetCriticality, CVE, MitreTechnique
from app.schemas.graph import (
    AttackChain,
    FlowEdge,
    FlowNode,
    FlowPosition,
    GraphPathsResponse,
    GraphSummaryResponse,
)

_CRITICALITY_MULTIPLIER: dict[str, float] = {
    "low": 0.7,
    "medium": 0.85,
    "high": 1.0,
    "critical": 1.15,
}

_COLUMN_ORDER: list[str] = ["asset", "cve", "cwe", "technique", "tactic"]
_COLUMN_X: dict[str, float] = {
    "asset": 0.0,
    "cve": 300.0,
    "cwe": 600.0,
    "technique": 900.0,
    "tactic": 1200.0,
}
_ROW_SPACING_Y = 120.0


def _criticality_value(criticality: Any) -> str:
    if isinstance(criticality, AssetCriticality):
        return criticality.value
    return str(criticality).lower()


def asset_matches_cve(asset: Any, cve: Any) -> bool:
    """Return True if a CVE applies to an asset via exact CPE URI or vendor:product."""
    cpe_matches = [str(m).lower() for m in (getattr(cve, "cpe_matches", None) or [])]
    if not cpe_matches:
        return False

    asset_cpe = str(getattr(asset, "cpe_uri", "") or "").lower()
    if asset_cpe and asset_cpe in cpe_matches:
        return True

    vendor = str(getattr(asset, "vendor", "") or "").strip().lower()
    product = str(getattr(asset, "product", "") or "").strip().lower()
    if vendor and product:
        token = f":{vendor}:{product}:"
        if any(token in m for m in cpe_matches):
            return True

    return False


def compute_chain_risk_score(
    criticality: str,
    cvss_score: float,
    has_exploit: bool,
    kill_chain_order: int,
    depth: int = 5,
) -> float:
    """Deterministic 0-100 risk score for an attack chain."""
    mult = _CRITICALITY_MULTIPLIER.get(criticality.lower(), 1.0)
    base_cvss = max(min(float(cvss_score or 0.0), 10.0), 0.0) * 6.0  # 0..60
    exploit_bonus = 20.0 if has_exploit else 0.0
    kill_chain_bonus = min(max(int(kill_chain_order), 1) * 1.0, 12.0)
    depth_bonus = min(max(int(depth), 1) * 1.6, 8.0)

    raw = (base_cvss + kill_chain_bonus + depth_bonus) * mult + exploit_bonus
    return round(min(max(raw, 0.0), 100.0), 2)


def build_attack_graph(
    assets: list[Any],
    cves: list[Any],
    techniques: list[Any],
    *,
    asset_id: str | uuid.UUID | None = None,
    min_cvss: float = 0.0,
    exploits_only: bool = False,
) -> tuple[nx.DiGraph, list[AttackChain], dict[str, int]]:
    """Build a directed NetworkX graph and extract complete attack chains.

    Edge flow: Asset -> CVE -> CWE -> MITRE Technique -> Tactic
    """
    graph = nx.DiGraph()
    target_asset_id = str(asset_id) if asset_id is not None else None

    # Index techniques by CWE ID
    cwe_to_techniques: dict[str, list[Any]] = {}
    for tech in techniques:
        tech_node_id = f"technique:{tech.id}"
        tactic_name = str(tech.tactic).lower()
        tactic_node_id = f"tactic:{tactic_name}"

        graph.add_node(
            tech_node_id,
            node_type="technique",
            label=f"{tech.id}: {tech.name}",
            technique_id=tech.id,
            name=tech.name,
            tactic=tactic_name,
            description=tech.description,
            kill_chain_order=int(tech.kill_chain_order),
        )
        graph.add_node(
            tactic_node_id,
            node_type="tactic",
            label=tactic_name.replace("-", " ").title(),
            tactic=tactic_name,
            kill_chain_order=int(tech.kill_chain_order),
        )
        graph.add_edge(tech_node_id, tactic_node_id, relation="BELONGS_TO_TACTIC")

        for cwe_id in tech.cwe_ids or []:
            norm_cwe = str(cwe_id).upper()
            cwe_to_techniques.setdefault(norm_cwe, []).append(tech)

    matched_cve_ids: set[str] = set()
    chained_cve_ids: set[str] = set()
    chains: list[AttackChain] = []

    for asset in assets:
        aid = str(asset.id)
        if target_asset_id and aid != target_asset_id:
            continue

        crit = _criticality_value(asset.criticality)
        asset_node_id = f"asset:{aid}"
        graph.add_node(
            asset_node_id,
            node_type="asset",
            label=asset.name,
            asset_id=aid,
            cpe_uri=asset.cpe_uri,
            vendor=asset.vendor,
            product=asset.product,
            version=asset.version,
            criticality=crit,
        )

        for cve in cves:
            if not asset_matches_cve(asset, cve):
                continue

            matched_cve_ids.add(cve.id)

            cvss = float(cve.cvss_score) if cve.cvss_score is not None else 0.0
            has_exploit = bool(cve.has_exploit)

            if cvss < float(min_cvss or 0.0):
                continue
            if exploits_only and not has_exploit:
                continue

            cve_node_id = f"cve:{cve.id}"
            severity = str(cve.severity or "UNKNOWN").upper()

            graph.add_node(
                cve_node_id,
                node_type="cve",
                label=cve.id,
                cve_id=cve.id,
                description=cve.description,
                cvss_score=cvss,
                severity=severity,
                has_exploit=has_exploit,
                exploit_url=cve.exploit_url,
            )
            graph.add_edge(asset_node_id, cve_node_id, relation="HAS_VULNERABILITY")

            for raw_cwe in cve.cwe_ids or []:
                norm_cwe = str(raw_cwe).upper()
                linked_techs = cwe_to_techniques.get(norm_cwe, [])
                if not linked_techs:
                    continue

                cwe_node_id = f"cwe:{norm_cwe}"
                graph.add_node(
                    cwe_node_id,
                    node_type="cwe",
                    label=norm_cwe,
                    cwe_id=norm_cwe,
                )
                graph.add_edge(cve_node_id, cwe_node_id, relation="EXPLOITS_WEAKNESS")

                for tech in linked_techs:
                    tech_node_id = f"technique:{tech.id}"
                    tactic_name = str(tech.tactic).lower()
                    tactic_node_id = f"tactic:{tactic_name}"
                    graph.add_edge(cwe_node_id, tech_node_id, relation="MAPS_TO_TECHNIQUE")

                    chained_cve_ids.add(cve.id)
                    node_ids = [
                        asset_node_id,
                        cve_node_id,
                        cwe_node_id,
                        tech_node_id,
                        tactic_node_id,
                    ]
                    risk = compute_chain_risk_score(
                        criticality=crit,
                        cvss_score=cvss,
                        has_exploit=has_exploit,
                        kill_chain_order=int(tech.kill_chain_order),
                        depth=len(node_ids),
                    )
                    chains.append(
                        AttackChain(
                            id=f"{aid}:{cve.id}:{norm_cwe}:{tech.id}",
                            asset_id=aid,
                            asset_name=asset.name,
                            asset_criticality=crit,
                            cve_id=cve.id,
                            cvss_score=cvss,
                            severity=severity,
                            has_exploit=has_exploit,
                            exploit_url=cve.exploit_url,
                            cwe_id=norm_cwe,
                            technique_id=tech.id,
                            technique_name=tech.name,
                            tactic=tactic_name,
                            kill_chain_order=int(tech.kill_chain_order),
                            chain_risk_score=risk,
                            node_ids=node_ids,
                        )
                    )

    chains.sort(key=lambda c: (-c.chain_risk_score, c.kill_chain_order, c.cve_id))

    metrics = {
        "total_cves_in_db": len(cves),
        "asset_matched_cves": len(matched_cve_ids),
        "chained_attack_path_cves": len(chained_cve_ids),
    }
    return graph, chains, metrics


def format_react_flow(
    graph: nx.DiGraph,
    chains: list[AttackChain],
) -> GraphPathsResponse:
    """Convert extracted complete attack chains into React Flow nodes and edges."""
    included_nodes: set[str] = set()
    included_edges: dict[tuple[str, str], bool] = {}

    for chain in chains:
        for nid in chain.node_ids:
            included_nodes.add(nid)
        for idx in range(len(chain.node_ids) - 1):
            edge_key = (chain.node_ids[idx], chain.node_ids[idx + 1])
            included_edges[edge_key] = included_edges.get(edge_key, False) or chain.has_exploit

    # Compute max chain risk score touching each node for UI styling
    node_max_risk: dict[str, float] = {}
    for chain in chains:
        for nid in chain.node_ids:
            prev = node_max_risk.get(nid, 0.0)
            if chain.chain_risk_score > prev:
                node_max_risk[nid] = chain.chain_risk_score

    columns: dict[str, list[str]] = {col: [] for col in _COLUMN_ORDER}
    for nid in included_nodes:
        attrs = graph.nodes[nid]
        ntype = attrs.get("node_type", "cve")
        columns.setdefault(ntype, []).append(nid)

    # Sort each column deterministically so layout is stable
    for col_type, node_list in columns.items():
        if col_type in ("technique", "tactic"):
            node_list.sort(
                key=lambda n: (
                    graph.nodes[n].get("kill_chain_order", 99),
                    graph.nodes[n].get("label", n),
                )
            )
        else:
            node_list.sort(
                key=lambda n: (-node_max_risk.get(n, 0.0), graph.nodes[n].get("label", n))
            )

    flow_nodes: list[FlowNode] = []
    for col_type in _COLUMN_ORDER:
        x = _COLUMN_X[col_type]
        for row_idx, nid in enumerate(columns.get(col_type, [])):
            attrs = dict(graph.nodes[nid])
            attrs["risk_score"] = node_max_risk.get(nid, 0.0)
            flow_nodes.append(
                FlowNode(
                    id=nid,
                    type=col_type,
                    data=attrs,
                    position=FlowPosition(x=x, y=row_idx * _ROW_SPACING_Y),
                )
            )

    flow_edges: list[FlowEdge] = []
    for (src, dst), animated in sorted(included_edges.items()):
        rel = graph.edges.get((src, dst), {}).get("relation")
        flow_edges.append(
            FlowEdge(
                id=f"{src}->{dst}",
                source=src,
                target=dst,
                animated=animated,
                label=rel,
            )
        )

    return GraphPathsResponse(nodes=flow_nodes, edges=flow_edges, chains=chains)


async def _load_graph_entities(
    session: AsyncSession,
) -> tuple[list[Asset], list[CVE], list[MitreTechnique]]:
    assets = list((await session.execute(select(Asset))).scalars().all())
    cves = list((await session.execute(select(CVE))).scalars().all())
    techniques = list((await session.execute(select(MitreTechnique))).scalars().all())
    return assets, cves, techniques


async def get_graph_paths(
    session: AsyncSession,
    *,
    asset_id: uuid.UUID | None = None,
    min_cvss: float = 0.0,
    exploits_only: bool = False,
) -> GraphPathsResponse:
    assets, cves, techniques = await _load_graph_entities(session)
    graph, chains, _ = build_attack_graph(
        assets,
        cves,
        techniques,
        asset_id=asset_id,
        min_cvss=min_cvss,
        exploits_only=exploits_only,
    )
    return format_react_flow(graph, chains)


async def get_graph_summary(session: AsyncSession) -> GraphSummaryResponse:
    assets, cves, techniques = await _load_graph_entities(session)
    _, chains, metrics = build_attack_graph(assets, cves, techniques)

    total = metrics["total_cves_in_db"]
    chained = metrics["chained_attack_path_cves"]
    reduction = round(((total - chained) / total) * 100.0, 2) if total > 0 else 0.0

    return GraphSummaryResponse(
        total_cves_in_db=total,
        asset_matched_cves=metrics["asset_matched_cves"],
        chained_attack_path_cves=chained,
        alert_reduction_pct=reduction,
        top_critical_chains=chains[:10],
    )
