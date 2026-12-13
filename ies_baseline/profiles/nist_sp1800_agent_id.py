"""NIST NCCoE SP 1800 Non-Human Identity (NHI) & Agentic Workload Profile."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ..scanners import SEVERITY_ORDER, Finding, ScanReport, _iter_files

NIST_SP1800_CONTROLS = {
    "NHI-SP1800-01": "Explicit workload identity attestation (SPIFFE ID / federated OIDC)",
    "NHI-SP1800-02": "Short-lived bounded credentials (credential TTL <= 3600 seconds)",
    "NHI-SP1800-03": "Zero static long-lived secrets in agent/MCP descriptors",
    "NHI-SP1800-04": "Explicit delegation chain and entity-boundary scope metadata",
}

_STATIC_SECRET_HINT_RE = re.compile(
    r"(?:api[_-]?key|client[_-]?secret|private[_-]?key|bearer\s+[a-z0-9._-]{16,})",
    re.IGNORECASE,
)


def _evaluate_json_descriptor(rel_path: str, data: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    # Check MCP / agent identity descriptors
    ident = data.get("nonHumanIdentity") or data.get("agentIdentity") or {}
    has_spiffe_or_oidc = False
    if isinstance(ident, dict) and ident:
        spiffe = str(ident.get("spiffeId") or "")
        method = str(ident.get("workloadAttestationMethod") or "")
        if spiffe.startswith("spiffe://") and method in {
            "oidc-federated",
            "x509-svid",
            "jwt-svid",
            "tpm-attestation",
        }:
            has_spiffe_or_oidc = True

        ttl = ident.get("credentialTtlSeconds")
        if ttl is None or int(ttl) > 3600 or int(ttl) <= 0:
            findings.append(
                Finding(
                    rule_id="NHI-SP1800-02",
                    pillar="mcp_agent_hygiene",
                    severity="high",
                    title="Missing or unbounded non-human credential TTL",
                    description="Agent identity lacks credentialTtlSeconds <= 3600 under NIST SP 1800 short-lived token guidance.",
                    remediation="Set credentialTtlSeconds <= 300..3600 and issue ephemeral workload SVIDs or OIDC tokens.",
                    founder_impact="Long-lived or unbounded agent credentials widen blast radius if a runtime is compromised.",
                    file_path=rel_path,
                    line=1,
                    evidence=f"credentialTtlSeconds={ttl!r}",
                )
            )

        if not ident.get("delegationChain"):
            findings.append(
                Finding(
                    rule_id="NHI-SP1800-04",
                    pillar="mcp_agent_hygiene",
                    severity="medium",
                    title="Missing explicit agent delegationChain",
                    description="Agent identity does not record an explicit human-to-agent delegation chain.",
                    remediation="Include nonHumanIdentity.delegationChain and entityBoundary scope attestation.",
                    founder_impact="Auditors cannot prove which human principal authorized downstream agent tool calls.",
                    file_path=rel_path,
                    line=1,
                    evidence="delegationChain missing",
                )
            )
    else:
        if "mcpServers" in data or "tools" in data or "agentId" in data:
            findings.append(
                Finding(
                    rule_id="NHI-SP1800-01",
                    pillar="mcp_agent_hygiene",
                    severity="high",
                    title="Missing NIST SP 1800 workload attestation identity",
                    description="Agent/MCP descriptor lacks nonHumanIdentity with SPIFFE ID and federated attestation method.",
                    remediation="Attach nonHumanIdentity.{agentId, spiffeId, workloadAttestationMethod, issuer, credentialTtlSeconds}.",
                    founder_impact="Unattested agents cannot be cryptographically distinguished across tenants or environments.",
                    file_path=rel_path,
                    line=1,
                    evidence="nonHumanIdentity absent",
                )
            )

    if isinstance(ident, dict) and ident and not has_spiffe_or_oidc:
        findings.append(
            Finding(
                rule_id="NHI-SP1800-01",
                pillar="mcp_agent_hygiene",
                severity="high",
                title="Unverified or non-federated agent workload identity",
                description="nonHumanIdentity must bind a valid spiffe:// URI and attested workloadAttestationMethod.",
                remediation="Configure oidc-federated, x509-svid, jwt-svid, or tpm-attestation with a spiffe:// URI.",
                founder_impact="Static or self-asserted agent identifiers can be spoofed across service boundaries.",
                file_path=rel_path,
                line=1,
                evidence=f"spiffeId={ident.get('spiffeId')!r}",
            )
        )
    return findings


def scan_nist_sp1800_agent_id(target: str | Path) -> ScanReport:
    """Scan a file or directory against the NIST NCCoE SP 1800 Non-Human Identity profile."""
    root = Path(target).resolve()
    findings: list[Finding] = []
    scanned_files = 0

    for file_path in _iter_files(root):
        scanned_files += 1
        rel_path = file_path.name if root.is_file() else str(file_path.relative_to(root))
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for idx, line in enumerate(content.splitlines(), start=1):
            if _STATIC_SECRET_HINT_RE.search(line) and "example" not in line.lower():
                findings.append(
                    Finding(
                        rule_id="NHI-SP1800-03",
                        pillar="secrets_ci_supply_chain",
                        severity="critical",
                        title="Static credential reference in agent workload config",
                        description="Detected static API key, client secret, or bearer credential reference.",
                        remediation="Replace static secrets with ephemeral federated workload tokens (SPIFFE/OIDC).",
                        founder_impact="Embedded static credentials enable persistent unauthorized API access.",
                        file_path=rel_path,
                        line=idx,
                        evidence=line.strip()[:120],
                    )
                )

        if file_path.suffix.lower() == ".json":
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                findings.extend(_evaluate_json_descriptor(rel_path, parsed))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return ScanReport(
        target=str(root),
        scanned_files=scanned_files,
        host_checked=False,
        findings=findings,
    )
