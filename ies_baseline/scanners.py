"""Offline 5-pillar security scanners for AI-era codebases and hosts."""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHTS = {"critical": 25, "high": 15, "medium": 7, "low": 2}

PILLAR_LABELS = {
    "ai_app_flaws": "AI & Vibe-Coded App Flaws",
    "mcp_agent_hygiene": "MCP & Agent Tool Hygiene",
    "host_exposure": "Host & Local Dev Port Exposure",
    "secrets_ci_supply_chain": "Secrets & CI Supply Chain",
    "pqc_tls_agility": "Post-Quantum & TLS Agility",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".mypy_cache",
    ".pytest_cache",
}

TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".env",
    ".ini",
    ".cfg",
    ".conf",
    ".sh",
    ".bash",
    ".tf",
    ".go",
    ".rs",
}

DANGEROUS_PORTS = {
    9222: ("Chrome DevTools Protocol (CDP)", "critical"),
    9224: ("Secondary Browser CDP Debug Port", "critical"),
    11434: ("Ollama Local LLM Inference API", "high"),
    6379: ("Redis In-Memory Store", "critical"),
    5432: ("PostgreSQL Database", "high"),
    2375: ("Unencrypted Docker Daemon Socket", "critical"),
}


@dataclass(frozen=True)
class Finding:
    """Single security baseline finding."""

    rule_id: str
    pillar: str
    severity: str
    title: str
    description: str
    remediation: str
    founder_impact: str
    file_path: str
    line: int = 1
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Aggregated offline scan result."""

    target: str
    scanned_files: int
    host_checked: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for item in self.findings:
            if item.severity in counts:
                counts[item.severity] += 1
        return counts

    @property
    def pillar_counts(self) -> dict[str, int]:
        counts = {key: 0 for key in PILLAR_LABELS}
        for item in self.findings:
            counts[item.pillar] = counts.get(item.pillar, 0) + 1
        return counts

    @property
    def risk_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in self.findings)
        return max(0, 100 - min(100, penalty))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "host_checked": self.host_checked,
            "risk_score": self.risk_score,
            "severity_counts": self.severity_counts,
            "pillar_counts": self.pillar_counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _mask_evidence(text: str) -> str:
    stripped = text.strip()
    if len(stripped) <= 12:
        return stripped
    return f"{stripped[:6]}...{stripped[-4:]}"


def _is_scannable_file(path: Path) -> bool:
    if path.name.startswith(".env") or path.name in {"Dockerfile", "sshd_config"}:
        return True
    return path.suffix.lower() in TEXT_EXTENSIONS


def _iter_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if _is_scannable_file(candidate):
                yield candidate


# --- Pillar 1: AI & Vibe-Coded App Flaws ---

_MUTATION_ROUTE_RE = re.compile(
    r"""(?:@(?:app|router)\.(?:post|put|patch|delete)\s*\(|"""
    r"""\b(?:app|router)\.(?:post|put|patch|delete)\s*\(|"""
    r"""export\s+async\s+function\s+(?:POST|PUT|PATCH|DELETE)\s*\()"""
)
_AUTH_HINT_RE = re.compile(
    r"(?:Depends\(|require_?auth|authenticate|verify_?token|get_current_user|"
    r"jwt|bearer|api_?key|passport|session|authMiddleware|clerk|nextauth)",
    re.IGNORECASE,
)
_LLM_KEY_ASSIGN_RE = re.compile(
    r"""\b(OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|COHERE_API_KEY|MISTRAL_API_KEY)"""
    r"""\s*[:=]\s*["']([A-Za-z0-9_\-]{12,})["']"""
)
_UNSAFE_EVAL_RE = re.compile(r"""\b(?:eval|exec)\s*\(""")
_SQL_INTERP_RE = re.compile(
    r"""(?:f["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{|"""
    r"""["']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+|"""
    r"""\.execute\(\s*f["'])""",
    re.IGNORECASE,
)
_CORS_WILDCARD_RE = re.compile(
    r"""(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\]|"""
    r"""origin\s*:\s*["']\*["']|"""
    r"""Access-Control-Allow-Origin["']?\s*[:=]\s*["']?\*)"""
)
_WEBHOOK_ROUTE_RE = re.compile(r"""(?:webhook|/hooks/)""", re.IGNORECASE)
_WEBHOOK_SIG_RE = re.compile(
    r"""(?:hmac|verify_?signature|x-hub-signature|stripe-signature|svix|sha256)""",
    re.IGNORECASE,
)


def scan_ai_app_flaws(rel_path: str, lines: list[str], suffix: str) -> list[Finding]:
    findings: list[Finding] = []
    if suffix not in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
        return findings

    for idx, line in enumerate(lines, start=1):
        if "# ies-baseline: ignore" in line or "// ies-baseline: ignore" in line:
            continue

        if _MUTATION_ROUTE_RE.search(line):
            window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 12)])
            if not _AUTH_HINT_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="IES-AI-001",
                        pillar="ai_app_flaws",
                        severity="high",
                        title="Unauthenticated mutation route",
                        description=(
                            "State-changing HTTP route handler has no visible authentication "
                            "dependency, middleware, or session guard nearby."
                        ),
                        remediation=(
                            "Attach an authentication dependency or middleware (for example "
                            "Depends(verify_token) in FastAPI or authMiddleware in Express)."
                        ),
                        founder_impact=(
                            "Anyone on the internet can invoke this endpoint to modify or "
                            "delete application data without logging in."
                        ),
                        file_path=rel_path,
                        line=idx,
                        evidence=line.strip()[:120],
                    )
                )
            if _WEBHOOK_ROUTE_RE.search(window) and not _WEBHOOK_SIG_RE.search(window):
                findings.append(
                    Finding(
                        rule_id="IES-AI-005",
                        pillar="ai_app_flaws",
                        severity="high",
                        title="Missing webhook signature verification",
                        description=(
                            "Webhook endpoint processes incoming requests without verifying an "
                            "HMAC or provider signature header."
                        ),
                        remediation=(
                            "Verify the raw request body against the provider HMAC-SHA256 "
                            "signature using constant-time comparison before parsing."
                        ),
                        founder_impact=(
                            "Attackers can forge billing, order, or automation events by "
                            "sending fake webhook payloads."
                        ),
                        file_path=rel_path,
                        line=idx,
                        evidence=line.strip()[:120],
                    )
                )

        m_llm = _LLM_KEY_ASSIGN_RE.search(line)
        if m_llm and not any(tok in line for tok in ("environ", "getenv", "process.env", "example")):
            findings.append(
                Finding(
                    rule_id="IES-AI-002",
                    pillar="ai_app_flaws",
                    severity="critical",
                    title="Hardcoded LLM provider API key",
                    description=f"Literal value assigned to {m_llm.group(1)} in application source.",
                    remediation="Move credentials to environment variables or a secret manager and rotate the key.",
                    founder_impact=(
                        "Leaked LLM keys allow unauthorized parties to run up AI inference "
                        "bills on your company account."
                    ),
                    file_path=rel_path,
                    line=idx,
                    evidence=f"{m_llm.group(1)}={_mask_evidence(m_llm.group(2))}",
                )
            )

        if _UNSAFE_EVAL_RE.search(line) or _SQL_INTERP_RE.search(line):
            findings.append(
                Finding(
                    rule_id="IES-AI-003",
                    pillar="ai_app_flaws",
                    severity="critical",
                    title="Unsafe dynamic code execution or SQL interpolation",
                    description="Detected eval/exec call or raw string interpolation inside a SQL statement.",
                    remediation="Replace eval/exec with safe parsers and use parameterized SQL queries.",
                    founder_impact=(
                        "Prompt or user input reaching this path can execute arbitrary server "
                        "commands or dump your entire database."
                    ),
                    file_path=rel_path,
                    line=idx,
                    evidence=line.strip()[:120],
                )
            )

        if _CORS_WILDCARD_RE.search(line):
            findings.append(
                Finding(
                    rule_id="IES-AI-004",
                    pillar="ai_app_flaws",
                    severity="medium",
                    title="Permissive wildcard CORS configuration",
                    description="CORS policy allows all origins ('*'), broadening cross-origin exposure.",
                    remediation="Restrict allowed origins to explicit trusted frontend domains.",
                    founder_impact=(
                        "Third-party websites can make cross-origin API calls against your "
                        "backend from a user's browser."
                    ),
                    file_path=rel_path,
                    line=idx,
                    evidence=line.strip()[:120],
                )
            )

    return findings


# --- Pillar 2: MCP & Agent Tool Hygiene ---

_MCP_FILENAMES = {".mcp.json", "claude_desktop_config.json", "mcp.json", "mcp_config.json"}
_SHELL_BINS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}
_NPX_UNPINNED_RE = re.compile(r"npx\s+-y\s+([^\s\"']+)")


def scan_mcp_hygiene(rel_path: str, content: str, path_name: str) -> list[Finding]:
    findings: list[Finding] = []
    if not path_name.endswith(".json"):
        return findings

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    if not isinstance(data, dict):
        return findings

    is_mcp_file = path_name in _MCP_FILENAMES or "mcpServers" in data or "agentTools" in data
    if not is_mcp_file:
        return findings

    servers = data.get("mcpServers") or data.get("agentTools") or {}
    if not isinstance(servers, dict):
        return findings

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        args = cfg.get("args", [])
        args_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
        combined = f"{cmd} {args_str}".strip()
        url = str(cfg.get("url", ""))
        headers = cfg.get("headers", {})
        env = cfg.get("env", {})

        base_cmd = Path(cmd).name.lower() if cmd else ""
        has_root_fs = any(str(a).strip() in {"/", "*", "~", "C:\\"} for a in (args if isinstance(args, list) else []))
        binds_all = "0.0.0.0" in combined or "0.0.0.0" in url
        if base_cmd in _SHELL_BINS or has_root_fs or binds_all:
            findings.append(
                Finding(
                    rule_id="IES-MCP-001",
                    pillar="mcp_agent_hygiene",
                    severity="critical",
                    title="Unrestricted shell or network-exposed MCP tool server",
                    description=(
                        f"MCP server '{server_name}' exposes a raw shell binary, root filesystem "
                        "scope, or binds to 0.0.0.0."
                    ),
                    remediation=(
                        "Bind local MCP servers to 127.0.0.1, scope filesystem paths to a "
                        "dedicated workspace folder, and remove raw shell wrappers."
                    ),
                    founder_impact=(
                        "A single prompt injection can turn an AI assistant into remote shell "
                        "access over your machine or local network."
                    ),
                    file_path=rel_path,
                    line=1,
                    evidence=f"{server_name}: {combined or url}"[:120],
                )
            )

        m_npx = _NPX_UNPINNED_RE.search(combined)
        if m_npx:
            pkg = m_npx.group(1)
            # Check if pkg has a version pin after its scope/name, e.g. @org/pkg@1.2.3 or pkg@1.2.3
            after_at = pkg.split("@")[-1] if "@" in pkg.lstrip("@") else ""
            if not re.match(r"^\d+\.\d+", after_at):
                findings.append(
                    Finding(
                        rule_id="IES-MCP-002",
                        pillar="mcp_agent_hygiene",
                        severity="high",
                        title="Unpinned npx -y MCP package supply chain risk",
                        description=(
                            f"MCP server '{server_name}' executes '{pkg}' dynamically with npx -y "
                            "without a pinned semantic version."
                        ),
                        remediation="Pin the exact package version (e.g. @org/server@1.4.2) or install from a locked manifest.",
                        founder_impact=(
                            "An upstream package compromise automatically runs malicious code on "
                            "every developer workstation using this config."
                        ),
                        file_path=rel_path,
                        line=1,
                        evidence=combined[:120],
                    )
                )

        if isinstance(headers, dict):
            auth_val = str(headers.get("Authorization", headers.get("authorization", "")))
            if "bearer " in auth_val.lower() and "${" not in auth_val:
                findings.append(
                    Finding(
                        rule_id="IES-MCP-003",
                        pillar="mcp_agent_hygiene",
                        severity="high",
                        title="Static Bearer token embedded in MCP config",
                        description=f"MCP server '{server_name}' stores a hardcoded Bearer token in JSON config.",
                        remediation="Use short-lived tokens or reference environment placeholders instead of static literals.",
                        founder_impact=(
                            "Anyone with read access to this config file inherits long-lived access "
                            "to connected APIs."
                        ),
                        file_path=rel_path,
                        line=1,
                        evidence=f"{server_name}: Authorization={_mask_evidence(auth_val)}",
                    )
                )

        if isinstance(env, dict):
            for k, v in env.items():
                if any(s in k.upper() for s in ("TOKEN", "KEY", "SECRET")) and isinstance(v, str):
                    if len(v) >= 16 and "${" not in v and "your_" not in v.lower():
                        findings.append(
                            Finding(
                                rule_id="IES-MCP-003",
                                pillar="mcp_agent_hygiene",
                                severity="high",
                                title="Static secret embedded in MCP server env block",
                                description=f"MCP server '{server_name}' hardcodes '{k}' inside config JSON.",
                                remediation="Inject secrets from OS keychain or CI secret store at runtime.",
                                founder_impact="Committed MCP configs frequently leak third-party API credentials.",
                                file_path=rel_path,
                                line=1,
                                evidence=f"{server_name}.{k}={_mask_evidence(v)}",
                            )
                        )

        has_guard = bool(
            cfg.get("promptFilter")
            or cfg.get("sanitizeOutput")
            or cfg.get("readOnlyHint")
            or cfg.get("allowedHosts")
        )
        if not has_guard and (url or combined):
            findings.append(
                Finding(
                    rule_id="IES-MCP-004",
                    pillar="mcp_agent_hygiene",
                    severity="medium",
                    title="Missing prompt-injection sanitization policy in agent config",
                    description=(
                        f"MCP server '{server_name}' lacks promptFilter, sanitizeOutput, or "
                        "readOnlyHint guardrails."
                    ),
                    remediation=(
                        "Enable output sanitization / prompt-injection filtering and declare "
                        "readOnlyHint or allowedHosts constraints."
                    ),
                    founder_impact=(
                        "Indirect prompt injections hidden in external docs or tool outputs "
                        "can hijack agent tool calls."
                    ),
                    file_path=rel_path,
                    line=1,
                    evidence=f"{server_name}: no promptFilter/sanitizeOutput policy",
                )
            )

    return findings


# --- Pillar 3: Host & Local Dev Port Exposure ---

def parse_proc_net_tcp(lines: Iterable[str], is_ipv6: bool = False) -> list[tuple[str, int]]:
    """Parse /proc/net/tcp or /proc/net/tcp6 lines into (bind_ip, port) listening pairs."""
    listeners: list[tuple[str, int]] = []
    for raw in lines:
        parts = raw.strip().split()
        if len(parts) < 4 or ":" not in parts[1]:
            continue
        state = parts[3]
        if state != "0A":  # TCP_LISTEN
            continue
        addr_hex, port_hex = parts[1].split(":", 1)
        try:
            port = int(port_hex, 16)
        except ValueError:
            continue
        if is_ipv6:
            bind_ip = "::" if addr_hex == "00000000000000000000000000000000" else addr_hex
        else:
            if addr_hex == "00000000":
                bind_ip = "0.0.0.0"
            elif addr_hex == "0100007F":
                bind_ip = "127.0.0.1"
            else:
                bind_ip = addr_hex
        listeners.append((bind_ip, port))
    return listeners


def scan_host_exposure(
    listeners: list[tuple[str, int]] | None = None,
    tailscale_runner: Callable[[], dict[str, Any] | None] | None = None,
) -> list[Finding]:
    """Scan local host listeners and optional Tailscale peer status."""
    findings: list[Finding] = []

    if listeners is None:
        listeners = []
        for proc_path, is_v6 in [("/proc/net/tcp", False), ("/proc/net/tcp6", True)]:
            p = Path(proc_path)
            if p.exists():
                try:
                    listeners.extend(parse_proc_net_tcp(p.read_text(encoding="utf-8").splitlines(), is_v6))
                except OSError:
                    pass

    seen_ports: set[tuple[str, int]] = set()
    for bind_ip, port in listeners:
        if bind_ip not in {"0.0.0.0", "::"}:
            continue
        if port in DANGEROUS_PORTS and (bind_ip, port) not in seen_ports:
            seen_ports.add((bind_ip, port))
            label, severity = DANGEROUS_PORTS[port]
            findings.append(
                Finding(
                    rule_id="IES-HOST-001",
                    pillar="host_exposure",
                    severity=severity,
                    title=f"Public interface listener on port {port} ({label})",
                    description=f"Service listening on {bind_ip}:{port} ({label}) is reachable beyond localhost.",
                    remediation=f"Rebind {label} to 127.0.0.1:{port} or block port {port} at the host firewall.",
                    founder_impact=(
                        f"Local developer or AI infrastructure ({label}) is exposed on all "
                        "network interfaces."
                    ),
                    file_path="host://sockets",
                    line=port,
                    evidence=f"{bind_ip}:{port}",
                )
            )

    ts_data: dict[str, Any] | None = None
    if tailscale_runner is not None:
        ts_data = tailscale_runner()
    elif shutil.which("tailscale"):
        try:
            proc = subprocess.run(
                ["tailscale", "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                ts_data = json.loads(proc.stdout)
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            ts_data = None

    if isinstance(ts_data, dict):
        peers = ts_data.get("Peer", {})
        if isinstance(peers, dict):
            offline_peers = [
                str(peer.get("HostName", k))
                for k, peer in peers.items()
                if isinstance(peer, dict) and peer.get("Online") is False
            ]
            if offline_peers:
                findings.append(
                    Finding(
                        rule_id="IES-HOST-002",
                        pillar="host_exposure",
                        severity="low",
                        title="Stale offline VPN peers registered on host mesh",
                        description=(
                            f"Detected {len(offline_peers)} offline Tailscale peer(s): "
                            f"{', '.join(sorted(offline_peers)[:5])}."
                        ),
                        remediation="Prune decommissioned or stale devices from your VPN ACLs and node registry.",
                        founder_impact="Decommissioned machines with lingering network keys expand lateral trust.",
                        file_path="host://tailscale",
                        line=1,
                        evidence=f"offline_peers={len(offline_peers)}",
                    )
                )

    return findings


# --- Pillar 4: Secrets & CI Workflow Supply Chain ---

_SECRET_PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Stripe Live Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("OpenAI API Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Private Key Material", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
_ENTROPY_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:api_?key|secret_?key|client_?secret|auth_?token|access_?token|password|custom_?secret)\b"""
    r"""\s*[:=]\s*["']([^\s"']{20,})["']"""
)
_GH_ACTION_USES_RE = re.compile(r"""^\s*-?\s*uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([^\s#]+)""")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def scan_secrets_and_ci(rel_path: str, lines: list[str], content: str) -> list[Finding]:
    findings: list[Finding] = []
    norm_path = rel_path.replace("\\", "/")

    for idx, line in enumerate(lines, start=1):
        if "# ies-baseline: ignore" in line or "// ies-baseline: ignore" in line:
            continue
        for label, regex in _SECRET_PATTERNS:
            m = regex.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="IES-SEC-001",
                        pillar="secrets_ci_supply_chain",
                        severity="critical",
                        title=f"Committed {label}",
                        description=f"Detected {label} pattern in repository file.",
                        remediation="Revoke and rotate the credential immediately, then load it via runtime secrets.",
                        founder_impact="Exposed credentials allow immediate unauthorized access to cloud or billing systems.",
                        file_path=rel_path,
                        line=idx,
                        evidence=_mask_evidence(m.group(0)),
                    )
                )
                break
        else:
            m_ent = _ENTROPY_ASSIGN_RE.search(line)
            if m_ent:
                val = m_ent.group(1)
                low_val = val.lower()
                if not any(ph in low_val for ph in ("example", "placeholder", "changeme", "dummy", "your_")):
                    if _shannon_entropy(val) >= 3.8:
                        findings.append(
                            Finding(
                                rule_id="IES-SEC-002",
                                pillar="secrets_ci_supply_chain",
                                severity="high",
                                title="High-entropy secret literal in code or config",
                                description="Credential assignment contains a high-entropy token literal.",
                                remediation="Replace hardcoded token literals with environment or secret-manager references.",
                                founder_impact="Hardcoded API tokens can be extracted by anyone with repository access.",
                                file_path=rel_path,
                                line=idx,
                                evidence=_mask_evidence(val),
                            )
                        )

    is_gh_workflow = ".github/workflows/" in norm_path and norm_path.endswith((".yml", ".yaml"))
    if is_gh_workflow:
        for idx, line in enumerate(lines, start=1):
            m_use = _GH_ACTION_USES_RE.search(line)
            if m_use:
                action_name, ref = m_use.group(1), m_use.group(2)
                if not _SHA40_RE.match(ref):
                    findings.append(
                        Finding(
                            rule_id="IES-CI-001",
                            pillar="secrets_ci_supply_chain",
                            severity="high",
                            title="Unpinned GitHub Action dependency",
                            description=f"Action '{action_name}@{ref}' uses a mutable tag or branch instead of a 40-char commit SHA.",
                            remediation=f"Pin '{action_name}' to an immutable 40-character commit SHA.",
                            founder_impact="A compromised upstream GitHub Action tag can steal CI secrets during builds.",
                            file_path=rel_path,
                            line=idx,
                            evidence=f"{action_name}@{ref}",
                        )
                    )

        if "pull_request_target" in content and (
            "github.event.pull_request.head" in content
            or "github.event.pull_request.title" in content
            or "github.event.pull_request.body" in content
        ):
            findings.append(
                Finding(
                    rule_id="IES-CI-002",
                    pillar="secrets_ci_supply_chain",
                    severity="critical",
                    title="pull_request_target untrusted PR script/checkout injection",
                    description="Workflow triggers on pull_request_target and references attacker-controlled PR head/fields.",
                    remediation="Switch to pull_request or isolate untrusted PR metadata from privileged tokens.",
                    founder_impact="External contributors can open a PR that executes code with write access and repository secrets.",
                    file_path=rel_path,
                    line=1,
                    evidence="pull_request_target + PR head/metadata reference",
                )
            )

    return findings


# --- Pillar 5: Post-Quantum Cryptography (PQC) & TLS Agility ---

_LEGACY_RSA_RE = re.compile(
    r"(?:rsa_?key_?size\s*[:=]\s*(?:1024|2048)|RSA\.generate\(\s*(?:1024|2048)\s*\)|"
    r"ssh-keygen[^\n]*-b\s*(?:1024|2048)|rsa:(?:1024|2048))",
    re.IGNORECASE,
)
_WEAK_HASH_RE = re.compile(
    r"(?:hashlib\.(?:md5|sha1)\s*\(|createHash\(\s*['\"](?:md5|sha1)['\"]\s*\)|"
    r"\bHMAC[-_](?:MD5|SHA1)\b)",
    re.IGNORECASE,
)
_LEGACY_TLS_SSH_RE = re.compile(
    r"(?:\bTLSv1\.[012]\b|\bssl_protocols\b[^\n]*TLSv1\.[012]|\bssh-rsa\b|\becdsa-sha2-nistp256\b)"
)
_PQC_READY_HINT_RE = re.compile(r"(?:ML-?KEM|ML-?DSA|X25519MLKEM768|FIPS\s*20[34]|kyber|dilithium)", re.IGNORECASE)


def scan_pqc_agility(rel_path: str, lines: list[str], content: str) -> list[Finding]:
    findings: list[Finding] = []
    has_pqc_hint = bool(_PQC_READY_HINT_RE.search(content))

    for idx, line in enumerate(lines, start=1):
        if "# ies-baseline: ignore" in line or "// ies-baseline: ignore" in line:
            continue
        if _LEGACY_RSA_RE.search(line):
            findings.append(
                Finding(
                    rule_id="IES-PQC-001",
                    pillar="pqc_tls_agility",
                    severity="medium",
                    title="Legacy RSA-1024/2048 key configuration",
                    description="Uses RSA-1024 or RSA-2048, which lacks post-quantum resistance.",
                    remediation="Adopt hybrid ML-KEM (FIPS 203) / ML-DSA (FIPS 204) or upgrade transitional RSA keys to >=3072/4096 bits.",
                    founder_impact="Sensitive encrypted traffic harvested today can be decrypted once fault-tolerant quantum computers arrive.",
                    file_path=rel_path,
                    line=idx,
                    evidence=line.strip()[:120],
                )
            )
        if _WEAK_HASH_RE.search(line):
            findings.append(
                Finding(
                    rule_id="IES-PQC-002",
                    pillar="pqc_tls_agility",
                    severity="medium",
                    title="Deprecated MD5 or SHA-1 cryptographic digest",
                    description="Code invokes MD5 or SHA-1, which are collision-broken for security signatures.",
                    remediation="Migrate digests to SHA-256/SHA-3 or FIPS 204 ML-DSA signatures.",
                    founder_impact="Broken hash functions undermine token integrity and signature guarantees.",
                    file_path=rel_path,
                    line=idx,
                    evidence=line.strip()[:120],
                )
            )
        if _LEGACY_TLS_SSH_RE.search(line) and not has_pqc_hint:
            findings.append(
                Finding(
                    rule_id="IES-PQC-003",
                    pillar="pqc_tls_agility",
                    severity="low",
                    title="Non-PQ TLS or legacy SSH key algorithm configuration",
                    description="Config specifies TLS 1.0/1.1/1.2 or legacy ssh-rsa/ecdsa without ML-KEM hybrid readiness.",
                    remediation="Enforce TLS 1.3 with X25519MLKEM768 (FIPS 203) and Ed25519 / ML-DSA where supported.",
                    founder_impact="Keeps transport encryption behind emerging post-quantum compliance baselines.",
                    file_path=rel_path,
                    line=idx,
                    evidence=line.strip()[:120],
                )
            )

    return findings


def scan_target(
    target: str | Path,
    *,
    include_host: bool = False,
    host_listeners: list[tuple[str, int]] | None = None,
    tailscale_runner: Callable[[], dict[str, Any] | None] | None = None,
) -> ScanReport:
    """Run all 5 offline security pillars against target path."""
    root = Path(target).resolve()
    findings: list[Finding] = []
    scanned_files = 0

    for file_path in _iter_files(root):
        scanned_files += 1
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel_path = file_path.name if root.is_file() else str(file_path.relative_to(root))
        lines = content.splitlines()
        suffix = file_path.suffix.lower()

        findings.extend(scan_ai_app_flaws(rel_path, lines, suffix))
        findings.extend(scan_mcp_hygiene(rel_path, content, file_path.name))
        findings.extend(scan_secrets_and_ci(rel_path, lines, content))
        findings.extend(scan_pqc_agility(rel_path, lines, content))

    if include_host:
        findings.extend(scan_host_exposure(listeners=host_listeners, tailscale_runner=tailscale_runner))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file_path, f.line, f.rule_id))
    return ScanReport(
        target=str(root),
        scanned_files=scanned_files,
        host_checked=include_host,
        findings=findings,
    )
