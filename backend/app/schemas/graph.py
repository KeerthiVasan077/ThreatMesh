from typing import Any

from pydantic import BaseModel


class FlowPosition(BaseModel):
    x: float
    y: float


class FlowNode(BaseModel):
    id: str
    type: str
    data: dict[str, Any]
    position: FlowPosition


class FlowEdge(BaseModel):
    id: str
    source: str
    target: str
    animated: bool = False
    label: str | None = None


class AttackChain(BaseModel):
    id: str
    asset_id: str
    asset_name: str
    asset_criticality: str
    cve_id: str
    cvss_score: float
    severity: str
    has_exploit: bool
    exploit_url: str | None = None
    cwe_id: str
    technique_id: str
    technique_name: str
    tactic: str
    kill_chain_order: int
    chain_risk_score: float
    node_ids: list[str]


class GraphPathsResponse(BaseModel):
    nodes: list[FlowNode]
    edges: list[FlowEdge]
    chains: list[AttackChain]


class GraphSummaryResponse(BaseModel):
    total_cves_in_db: int
    asset_matched_cves: int
    chained_attack_path_cves: int
    alert_reduction_pct: float
    top_critical_chains: list[AttackChain]
