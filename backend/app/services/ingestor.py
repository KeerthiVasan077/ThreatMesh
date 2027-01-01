import asyncio
import csv
import io
import logging
import random
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import redis.asyncio as aioredis
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.rate_limiter import SlidingWindowRateLimiter
from app.models.models import Asset, AssetCriticality, CVE, MitreTechnique, SyncState
from app.services.embeddings import embed_batch

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RATE_LIMIT_KEY = "nvd_api"
MITRE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
)
EXPLOITDB_CSV_URL = (
    "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
)

CVE_ID_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Tactic shortname -> kill chain order (1 = Initial Access .. 12 = Impact)
TACTIC_KILL_CHAIN_ORDER: dict[str, int] = {
    "initial-access": 1,
    "execution": 2,
    "persistence": 3,
    "privilege-escalation": 4,
    "defense-evasion": 5,
    "credential-access": 6,
    "discovery": 7,
    "lateral-movement": 8,
    "collection": 9,
    "command-and-control": 10,
    "exfiltration": 11,
    "impact": 12,
}

# Curated CWE -> MITRE Technique mapping for core vulnerability classes
TECHNIQUE_CWE_MAP: dict[str, list[str]] = {
    "T1190": ["CWE-89", "CWE-918", "CWE-78", "CWE-502", "CWE-22", "CWE-79", "CWE-94", "CWE-611"],
    "T1059": ["CWE-78", "CWE-94", "CWE-502", "CWE-77"],
    "T1203": ["CWE-502", "CWE-119", "CWE-787", "CWE-416"],
    "T1068": ["CWE-269", "CWE-276", "CWE-416", "CWE-787", "CWE-284"],
    "T1552": ["CWE-918", "CWE-200", "CWE-798", "CWE-522", "CWE-312"],
    "T1078": ["CWE-287", "CWE-798", "CWE-306", "CWE-288"],
    "T1110": ["CWE-287", "CWE-307", "CWE-521"],
    "T1021": ["CWE-287", "CWE-798", "CWE-918"],
    "T1210": ["CWE-78", "CWE-502", "CWE-89", "CWE-119"],
    "T1005": ["CWE-22", "CWE-89", "CWE-200", "CWE-611"],
    "T1041": ["CWE-918", "CWE-200", "CWE-89"],
    "T1189": ["CWE-79", "CWE-352"],
    "T1133": ["CWE-287", "CWE-306", "CWE-798"],
    "T1499": ["CWE-400", "CWE-770", "CWE-835"],
    "T1505": ["CWE-22", "CWE-434", "CWE-78"],
    "T1548": ["CWE-269", "CWE-276", "CWE-732"],
}

# Offline fallback MITRE Enterprise ATT&CK subset
FALLBACK_MITRE_TECHNIQUES: list[dict[str, Any]] = [
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "initial-access",
        "description": "Adversaries exploit a weakness in an Internet-facing host or program such as SSRF, SQLi, deserialization, or RCE.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1190"],
        "kill_chain_order": 1,
    },
    {
        "id": "T1133",
        "name": "External Remote Services",
        "tactic": "initial-access",
        "description": "Adversaries leverage external-facing remote services like SSH or VPN with weak or bypassed authentication.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1133"],
        "kill_chain_order": 1,
    },
    {
        "id": "T1189",
        "name": "Drive-by Compromise",
        "tactic": "initial-access",
        "description": "Adversaries gain access through normal web browsing, including stored or reflected XSS payloads.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1189"],
        "kill_chain_order": 1,
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "execution",
        "description": "Adversaries abuse command and script interpreters to execute arbitrary OS commands or code.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1059"],
        "kill_chain_order": 2,
    },
    {
        "id": "T1203",
        "name": "Exploitation for Client Execution",
        "tactic": "execution",
        "description": "Adversaries exploit software vulnerabilities such as unsafe deserialization or memory corruption to execute code.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1203"],
        "kill_chain_order": 2,
    },
    {
        "id": "T1505",
        "name": "Server Software Component",
        "tactic": "persistence",
        "description": "Adversaries abuse server components or file upload/path traversal flaws to plant persistent web shells.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1505"],
        "kill_chain_order": 3,
    },
    {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "privilege-escalation",
        "description": "Adversaries exploit software vulnerabilities to elevate privileges from unprivileged user to root or SYSTEM.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1068"],
        "kill_chain_order": 4,
    },
    {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "privilege-escalation",
        "description": "Adversaries circumvent mechanisms designed to control elevated privileges due to improper permissions.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1548"],
        "kill_chain_order": 4,
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "defense-evasion",
        "description": "Adversaries obtain and abuse credentials of existing accounts, including stolen IAM tokens or hardcoded secrets.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1078"],
        "kill_chain_order": 5,
    },
    {
        "id": "T1552",
        "name": "Unsecured Credentials",
        "tactic": "credential-access",
        "description": "Adversaries steal cloud instance metadata tokens (IMDS), hardcoded passwords, or exposed secrets.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1552"],
        "kill_chain_order": 6,
    },
    {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "credential-access",
        "description": "Adversaries use brute force techniques to gain access to accounts when authentication lacks throttling.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1110"],
        "kill_chain_order": 6,
    },
    {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "lateral-movement",
        "description": "Adversaries use stolen credentials or SSRF pivots to move laterally across internal services.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1021"],
        "kill_chain_order": 8,
    },
    {
        "id": "T1210",
        "name": "Exploitation of Remote Services",
        "tactic": "lateral-movement",
        "description": "Adversaries exploit internal remote services (Redis, PostgreSQL, Struts) to spread within a network.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1210"],
        "kill_chain_order": 8,
    },
    {
        "id": "T1005",
        "name": "Data from Local System",
        "tactic": "collection",
        "description": "Adversaries collect sensitive files or database records via path traversal, SQL injection, or XXE.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1005"],
        "kill_chain_order": 9,
    },
    {
        "id": "T1041",
        "name": "Exfiltration Over C2 Channel",
        "tactic": "exfiltration",
        "description": "Adversaries steal data by exfiltrating it over an existing command channel or outbound SSRF request.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1041"],
        "kill_chain_order": 11,
    },
    {
        "id": "T1499",
        "name": "Endpoint Denial of Service",
        "tactic": "impact",
        "description": "Adversaries perform denial-of-service attacks to degrade or block availability of target services.",
        "cwe_ids": TECHNIQUE_CWE_MAP["T1499"],
        "kill_chain_order": 12,
    },
]


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            cvss_data = entries[0].get("cvssData", {})
            score = cvss_data.get("baseScore")
            severity = cvss_data.get("baseSeverity") or entries[0].get("baseSeverity")
            return (float(score) if score is not None else None, severity)
    return None, None


def _extract_cwes(weaknesses: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for weakness in weaknesses:
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-") and val not in found:
                found.append(val)
    return found


def _extract_cpes(configurations: list[dict[str, Any]]) -> list[str]:
    cpes: list[str] = []
    for config in configurations:
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria")
                if criteria and criteria not in cpes:
                    cpes.append(criteria)
    return cpes[:25]


def _build_cve_embedding_text(
    cve_id: str, description: str, cwe_ids: list[str]
) -> str:
    cwe_part = ", ".join(cwe_ids) if cwe_ids else "none"
    return f"{cve_id}. {description} Weaknesses: {cwe_part}"


async def _upsert_cves(session: AsyncSession, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0

    for row in rows:
        tsv_text = (
            f"{row['id']} {row['description']} {' '.join(row.get('cwe_ids', []))}"
        )
        stmt = pg_insert(CVE).values(
            id=row["id"],
            description=row["description"],
            cvss_score=row.get("cvss_score"),
            severity=row.get("severity"),
            cwe_ids=row.get("cwe_ids", []),
            cpe_matches=row.get("cpe_matches", []),
            has_exploit=row.get("has_exploit", False),
            exploit_url=row.get("exploit_url"),
            published_at=row.get("published_at"),
            last_modified_at=row.get("last_modified_at"),
            embedding=row.get("embedding"),
            tsv=func.to_tsvector("english", tsv_text),
        )
        update_fields: dict[str, Any] = {
            "description": stmt.excluded.description,
            "cvss_score": stmt.excluded.cvss_score,
            "severity": stmt.excluded.severity,
            "cwe_ids": stmt.excluded.cwe_ids,
            "cpe_matches": stmt.excluded.cpe_matches,
            "published_at": stmt.excluded.published_at,
            "last_modified_at": stmt.excluded.last_modified_at,
            "embedding": stmt.excluded.embedding,
            "tsv": func.to_tsvector("english", tsv_text),
        }
        if row.get("has_exploit"):
            update_fields["has_exploit"] = stmt.excluded.has_exploit
            update_fields["exploit_url"] = stmt.excluded.exploit_url

        stmt = stmt.on_conflict_do_update(index_elements=[CVE.id], set_=update_fields)
        await session.execute(stmt)

    await session.commit()
    return len(rows)


async def _upsert_mitre_techniques(
    session: AsyncSession, rows: list[dict[str, Any]]
) -> int:
    if not rows:
        return 0

    for row in rows:
        stmt = pg_insert(MitreTechnique).values(
            id=row["id"],
            name=row["name"],
            tactic=row["tactic"],
            description=row["description"],
            cwe_ids=row.get("cwe_ids", []),
            kill_chain_order=row["kill_chain_order"],
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[MitreTechnique.id],
            set_={
                "name": stmt.excluded.name,
                "tactic": stmt.excluded.tactic,
                "description": stmt.excluded.description,
                "cwe_ids": stmt.excluded.cwe_ids,
                "kill_chain_order": stmt.excluded.kill_chain_order,
            },
        )
        await session.execute(stmt)

    await session.commit()
    return len(rows)


async def _fetch_nvd_page(
    client: httpx.AsyncClient,
    rate_limiter: SlidingWindowRateLimiter,
    params: dict[str, Any],
    headers: dict[str, str],
    max_retries: int = 4,
) -> dict[str, Any]:
    for attempt in range(max_retries):
        await rate_limiter.wait_for_slot(NVD_RATE_LIMIT_KEY)
        resp = await client.get(NVD_API_URL, params=params, headers=headers)
        if resp.status_code in (429, 503):
            backoff = (2 ** attempt) + random.uniform(0.2, 1.0)
            logger.warning(
                "NVD API returned %s; backing off %.2fs (attempt %d/%d)",
                resp.status_code,
                backoff,
                attempt + 1,
                max_retries,
            )
            await asyncio.sleep(backoff)
            continue
        resp.raise_for_status()
        return resp.json()
    raise RuntimeError(f"NVD API request failed after {max_retries} retries")


async def sync_nvd(
    session: AsyncSession,
    redis_client: aioredis.Redis,
    max_records: int = 200,
) -> tuple[int, str]:
    """Incrementally sync CVEs from NVD API 2.0 using Redis sliding-window throttling."""
    state = await session.get(SyncState, "nvd")
    now_utc = datetime.now(timezone.utc)

    if state and state.last_cursor:
        start_dt = _parse_iso_datetime(state.last_cursor) or (
            now_utc - timedelta(days=7)
        )
    else:
        start_dt = now_utc - timedelta(days=7)

    last_mod_start = start_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
    last_mod_end = now_utc.strftime("%Y-%m-%dT%H:%M:%S.000")

    headers: dict[str, str] = {}
    if settings.NVD_API_KEY.strip():
        headers["apiKey"] = settings.NVD_API_KEY.strip()

    rate_limiter = SlidingWindowRateLimiter(redis_client=redis_client)
    total_processed = 0
    start_index = 0
    page_size = min(max_records, 100)

    async with httpx.AsyncClient(timeout=30.0) as client:
        while total_processed < max_records:
            params = {
                "lastModStartDate": last_mod_start,
                "lastModEndDate": last_mod_end,
                "startIndex": start_index,
                "resultsPerPage": page_size,
            }
            payload = await _fetch_nvd_page(client, rate_limiter, params, headers)
            vulnerabilities = payload.get("vulnerabilities", [])
            if not vulnerabilities:
                break

            parsed_rows: list[dict[str, Any]] = []
            embed_inputs: list[str] = []

            for item in vulnerabilities:
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                if not cve_id:
                    continue
                descriptions = cve.get("descriptions", [])
                en_desc = next(
                    (d["value"] for d in descriptions if d.get("lang") == "en"),
                    descriptions[0]["value"] if descriptions else "",
                )
                cvss_score, severity = _extract_cvss(cve.get("metrics", {}))
                cwe_ids = _extract_cwes(cve.get("weaknesses", []))
                cpe_matches = _extract_cpes(cve.get("configurations", []))

                parsed_rows.append(
                    {
                        "id": cve_id,
                        "description": en_desc,
                        "cvss_score": cvss_score,
                        "severity": severity,
                        "cwe_ids": cwe_ids,
                        "cpe_matches": cpe_matches,
                        "published_at": _parse_iso_datetime(cve.get("published")),
                        "last_modified_at": _parse_iso_datetime(
                            cve.get("lastModified")
                        ),
                    }
                )
                embed_inputs.append(
                    _build_cve_embedding_text(cve_id, en_desc, cwe_ids)
                )

            if parsed_rows:
                vectors = await asyncio.to_thread(embed_batch, embed_inputs)
                for row, vec in zip(parsed_rows, vectors):
                    row["embedding"] = vec
                total_processed += await _upsert_cves(session, parsed_rows)

            total_results = payload.get("totalResults", 0)
            start_index += len(vulnerabilities)
            if start_index >= total_results:
                break

    new_cursor = now_utc.isoformat()
    return total_processed, new_cursor


async def sync_mitre(session: AsyncSession) -> tuple[int, str]:
    """Fetch MITRE Enterprise ATT&CK STIX JSON (with offline fallback) and upsert techniques."""
    techniques: list[dict[str, Any]] = []
    source_cursor = "stix-online"

    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.get(MITRE_STIX_URL)
            resp.raise_for_status()
            bundle = resp.json()

        for obj in bundle.get("objects", []):
            if obj.get("type") != "attack-pattern":
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue

            ext_refs = obj.get("external_references", [])
            tech_id = next(
                (
                    ref.get("external_id")
                    for ref in ext_refs
                    if ref.get("source_name") == "mitre-attack"
                    and ref.get("external_id", "").startswith("T")
                    and "." not in ref.get("external_id", "")
                ),
                None,
            )
            if not tech_id:
                continue

            phases = obj.get("kill_chain_phases", [])
            tactic = phases[0].get("phase_name", "initial-access") if phases else "initial-access"
            order = TACTIC_KILL_CHAIN_ORDER.get(tactic, 1)

            techniques.append(
                {
                    "id": tech_id,
                    "name": obj.get("name", tech_id),
                    "tactic": tactic,
                    "description": (obj.get("description") or "").strip()[:2000],
                    "cwe_ids": TECHNIQUE_CWE_MAP.get(tech_id, []),
                    "kill_chain_order": order,
                }
            )
    except Exception as exc:
        logger.warning("MITRE STIX fetch failed (%s); using bundled fallback.", exc)
        techniques = list(FALLBACK_MITRE_TECHNIQUES)
        source_cursor = "bundled-fallback"

    processed = await _upsert_mitre_techniques(session, techniques)
    return processed, source_cursor


async def sync_exploitdb(session: AsyncSession) -> tuple[int, str]:
    """Stream Exploit-DB files_exploits.csv and flag matching CVEs with exploit URLs."""
    result = await session.execute(select(CVE.id))
    known_cves = set(result.scalars().all())
    if not known_cves:
        return 0, "no-cves-in-db"

    matches: dict[str, str] = {}
    async with httpx.AsyncClient(timeout=60.0) as client:
        async with client.stream("GET", EXPLOITDB_CSV_URL) as resp:
            resp.raise_for_status()
            content = await resp.aread()

    reader = csv.DictReader(io.StringIO(content.decode("utf-8", errors="replace")))
    for row in reader:
        edb_id = (row.get("id") or "").strip()
        codes = row.get("codes") or ""
        if not edb_id or not codes:
            continue
        for cve_id in CVE_ID_PATTERN.findall(codes):
            norm_id = cve_id.upper()
            if norm_id in known_cves and norm_id not in matches:
                matches[norm_id] = f"https://www.exploit-db.com/exploits/{edb_id}"

    updated = 0
    for cve_id, url in matches.items():
        await session.execute(
            update(CVE)
            .where(CVE.id == cve_id)
            .values(has_exploit=True, exploit_url=url)
        )
        updated += 1

    await session.commit()
    return updated, datetime.now(timezone.utc).isoformat()


async def seed_realistic_dataset(session: AsyncSession) -> dict[str, int]:
    """Seed 6 realistic assets, MITRE techniques, and 42 CVEs (6 chainable + 36 noise)."""
    now_utc = datetime.now(timezone.utc)

    # 1. Six realistic software assets
    seed_assets = [
        {
            "name": "Edge Nginx Proxy",
            "cpe_uri": "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*",
            "vendor": "f5",
            "product": "nginx",
            "version": "1.24.0",
            "criticality": AssetCriticality.critical,
        },
        {
            "name": "Legacy Struts Portal",
            "cpe_uri": "cpe:2.3:a:apache:struts:2.5.30:*:*:*:*:*:*:*",
            "vendor": "apache",
            "product": "struts",
            "version": "2.5.30",
            "criticality": AssetCriticality.high,
        },
        {
            "name": "Redis Cache Cluster",
            "cpe_uri": "cpe:2.3:a:redis:redis:7.0.11:*:*:*:*:*:*:*",
            "vendor": "redis",
            "product": "redis",
            "version": "7.0.11",
            "criticality": AssetCriticality.high,
        },
        {
            "name": "AWS IMDS Node API",
            "cpe_uri": "cpe:2.3:a:nodejs:node.js:18.16.0:*:*:*:*:*:*:*",
            "vendor": "nodejs",
            "product": "node.js",
            "version": "18.16.0",
            "criticality": AssetCriticality.critical,
        },
        {
            "name": "Core PostgreSQL DB",
            "cpe_uri": "cpe:2.3:a:postgresql:postgresql:15.3:*:*:*:*:*:*:*",
            "vendor": "postgresql",
            "product": "postgresql",
            "version": "15.3",
            "criticality": AssetCriticality.critical,
        },
        {
            "name": "Bastion OpenSSH Host",
            "cpe_uri": "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*",
            "vendor": "openbsd",
            "product": "openssh",
            "version": "9.3p1",
            "criticality": AssetCriticality.medium,
        },
    ]

    existing_asset_names = set(
        (await session.execute(select(Asset.name))).scalars().all()
    )
    assets_added = 0
    for item in seed_assets:
        if item["name"] not in existing_asset_names:
            session.add(Asset(id=uuid.uuid4(), **item))
            assets_added += 1
    await session.commit()

    # 2. MITRE techniques (bundled subset)
    techniques_added = await _upsert_mitre_techniques(session, FALLBACK_MITRE_TECHNIQUES)

    # 3. 6 high-impact chainable CVEs (SSRF -> Metadata Token Theft -> RCE -> PrivEsc -> Lateral -> Exfil)
    chain_cves: list[dict[str, Any]] = [
        {
            "id": "CVE-2024-9001",
            "description": (
                "Server-Side Request Forgery (SSRF) in AWS IMDS-connected Node.js API proxy endpoint "
                "allows unauthenticated attackers to reach http://169.254.169.254/latest/meta-data/ "
                "and steal temporary IAM role credentials and metadata tokens."
            ),
            "cvss_score": 9.8,
            "severity": "CRITICAL",
            "cwe_ids": ["CWE-918"],
            "cpe_matches": ["cpe:2.3:a:nodejs:node.js:18.16.0:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51901",
            "published_at": now_utc - timedelta(days=20),
            "last_modified_at": now_utc - timedelta(days=2),
        },
        {
            "id": "CVE-2024-9002",
            "description": (
                "Unsafe Java deserialization in Apache Struts 2.5.30 file upload plugin enables "
                "remote command execution (RCE) and arbitrary OS command injection on public-facing web nodes."
            ),
            "cvss_score": 9.6,
            "severity": "CRITICAL",
            "cwe_ids": ["CWE-502", "CWE-78"],
            "cpe_matches": ["cpe:2.3:a:apache:struts:2.5.30:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51902",
            "published_at": now_utc - timedelta(days=18),
            "last_modified_at": now_utc - timedelta(days=1),
        },
        {
            "id": "CVE-2024-9003",
            "description": (
                "Path traversal in Edge Nginx reverse proxy alias directive allows attackers to read "
                "sensitive configuration files, SSH keys, and backend environment secrets from local disk."
            ),
            "cvss_score": 8.6,
            "severity": "HIGH",
            "cwe_ids": ["CWE-22"],
            "cpe_matches": ["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51903",
            "published_at": now_utc - timedelta(days=15),
            "last_modified_at": now_utc - timedelta(days=2),
        },
        {
            "id": "CVE-2024-9004",
            "description": (
                "Improper privilege management and Lua sandbox escape in Redis 7.0.11 allows authenticated "
                "or SSRF-pivoted attackers to escalate privileges to host root and execute arbitrary commands."
            ),
            "cvss_score": 9.1,
            "severity": "CRITICAL",
            "cwe_ids": ["CWE-269", "CWE-78"],
            "cpe_matches": ["cpe:2.3:a:redis:redis:7.0.11:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51904",
            "published_at": now_utc - timedelta(days=12),
            "last_modified_at": now_utc - timedelta(days=1),
        },
        {
            "id": "CVE-2024-9005",
            "description": (
                "SQL injection in PostgreSQL 15.3 extension handler permits attackers with valid or stolen "
                "session tokens to dump sensitive database tables and exfiltrate records."
            ),
            "cvss_score": 8.8,
            "severity": "HIGH",
            "cwe_ids": ["CWE-89"],
            "cpe_matches": ["cpe:2.3:a:postgresql:postgresql:15.3:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51905",
            "published_at": now_utc - timedelta(days=10),
            "last_modified_at": now_utc - timedelta(days=1),
        },
        {
            "id": "CVE-2024-9006",
            "description": (
                "Authentication bypass in OpenSSH 9.3p1 certificate verification allows lateral movement "
                "and remote access to bastion hosts using forged or stolen IAM-derived credentials."
            ),
            "cvss_score": 8.1,
            "severity": "HIGH",
            "cwe_ids": ["CWE-287"],
            "cpe_matches": ["cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*"],
            "has_exploit": True,
            "exploit_url": "https://www.exploit-db.com/exploits/51906",
            "published_at": now_utc - timedelta(days=8),
            "last_modified_at": now_utc - timedelta(days=1),
        },
    ]

    # 4. 36 isolated noise CVEs across unrelated software / lower impact
    noise_templates = [
        ("wordpress", "contact_form", "CWE-79", "Cross-site scripting in legacy blog comment widget.", 4.3, "MEDIUM"),
        ("adobe", "reader_demo", "CWE-400", "Excessive CPU consumption when rendering malformed PDF font table.", 5.0, "MEDIUM"),
        ("grafana_plugin", "clock_panel", "CWE-200", "Minor version string disclosure in debug header.", 3.7, "LOW"),
        ("jenkins_old", "theme_ext", "CWE-352", "Missing CSRF token on non-critical UI preference endpoint.", 4.1, "MEDIUM"),
        ("php_legacy", "gallery_mod", "CWE-79", "Reflected XSS on deprecated thumbnail preview query parameter.", 5.4, "MEDIUM"),
        ("drupal_contrib", "poll_box", "CWE-20", "Improper input validation causes harmless warning log entry.", 3.1, "LOW"),
        ("tomcat_sample", "docs_app", "CWE-200", "Directory listing enabled on static sample documentation folder.", 4.8, "MEDIUM"),
        ("magento_theme", "slider_js", "CWE-79", "DOM-based XSS in promotional banner carousel.", 5.3, "MEDIUM"),
        ("jira_addon", "emoji_pack", "CWE-400", "Large animated GIF upload causes temporary UI slowdown.", 4.0, "MEDIUM"),
        ("gitlab_runner_demo", "badge_svc", "CWE-200", "Leak of build counter metric in unauthenticated status SVG.", 3.5, "LOW"),
        ("kibana_old", "viz_helper", "CWE-400", "Regex backtracking on complex filter slows browser tab.", 4.9, "MEDIUM"),
        ("splunk_app", "demo_map", "CWE-79", "Stored XSS in admin-only map tooltip label.", 4.6, "MEDIUM"),
    ]

    noise_cves: list[dict[str, Any]] = []
    for i in range(36):
        vendor, product, cwe, desc, score, sev = noise_templates[i % len(noise_templates)]
        cve_num = 8100 + i
        noise_cves.append(
            {
                "id": f"CVE-2023-{cve_num}",
                "description": f"{desc} Component: {vendor} {product} (module build {i + 1}).",
                "cvss_score": score,
                "severity": sev,
                "cwe_ids": [cwe],
                "cpe_matches": [f"cpe:2.3:a:{vendor}:{product}:1.{i % 5}.0:*:*:*:*:*:*:*"],
                "has_exploit": False,
                "exploit_url": None,
                "published_at": now_utc - timedelta(days=90 + i),
                "last_modified_at": now_utc - timedelta(days=30 + (i % 20)),
            }
        )

    all_cves = chain_cves + noise_cves
    embed_texts = [
        _build_cve_embedding_text(c["id"], c["description"], c["cwe_ids"])
        for c in all_cves
    ]
    vectors = await asyncio.to_thread(embed_batch, embed_texts)
    for row, vec in zip(all_cves, vectors):
        row["embedding"] = vec

    cves_added = await _upsert_cves(session, all_cves)

    # 5. Update sync_state rows so UI/API reflect seeded freshness
    for src, count, cursor in (
        ("nvd", cves_added, now_utc.isoformat()),
        ("mitre", techniques_added, "bundled-fallback"),
        ("exploitdb", len(chain_cves), now_utc.isoformat()),
    ):
        stmt = pg_insert(SyncState).values(
            source=src,
            last_cursor=cursor,
            records_processed=count,
            status="idle",
            error_message=None,
            last_synced_at=now_utc,
        ).on_conflict_do_update(
            index_elements=[SyncState.source],
            set_={
                "last_cursor": cursor,
                "records_processed": count,
                "status": "idle",
                "error_message": None,
                "last_synced_at": now_utc,
            },
        )
        await session.execute(stmt)
    await session.commit()

    return {
        "assets_added": assets_added,
        "mitre_techniques": techniques_added,
        "cves_upserted": cves_added,
    }
