# ies-baseline

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-IES_Baseline_Security_Scanner-1423b8?style=flat-square&logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/ies-baseline-security-scanner) [![Live Browser Checkup](https://img.shields.io/badge/Browser_Demo-Zero_Login_%7C_0_Egress-1fc27a?style=flat-square)](https://inception-engine-systems.github.io/ies-baseline/) [![License](https://img.shields.io/badge/License-Apache_2.0-0e7c4b?style=flat-square)](LICENSE)

**Zero-telemetry offline security scanner for AI-era applications, agent tooling, host listeners, CI supply chains, and post-quantum readiness.**

Built by **Inception Engine Systems** for founders and engineers who want instant clarity without shipping source code, secrets, or telemetry to a third-party cloud.

- **GitHub Actions Marketplace:** https://github.com/marketplace/actions/ies-baseline-security-scanner
- **Live Browser Checkup (Zero Login, 100% Client-Side):** https://inception-engine-systems.github.io/ies-baseline/
- **Zero-Clone Terminal Run (`uvx`):** `uvx --from git+https://github.com/Inception-Engine-Systems/ies-baseline ies-baseline scan . --host`

## Why ies-baseline

Traditional SAST tools miss the five blind spots that dominate modern AI-assisted codebases:

1. **AI & Vibe-Coded App Flaws**: Unauthenticated FastAPI, Express, and Next.js mutation routes, hardcoded LLM keys, `eval`/`exec` and SQL string interpolation, wildcard CORS, and unverified webhook handlers.
2. **MCP & Agent Tool Hygiene**: `.mcp.json` and `claude_desktop_config.json` servers exposing unrestricted shell or filesystem roots on `0.0.0.0`, unpinned `npx -y` packages, static bearer tokens, and missing prompt-injection guards.
3. **Host & Local Dev Port Exposure (`--host`)**: Local listeners bound to `0.0.0.0` or `::` on high-risk dev and AI ports (`9222`, `9224`, `11434`, `6379`, `5432`, `2375`), plus stale offline peers if the `tailscale` CLI is installed.
4. **Secrets & CI Workflow Supply Chain**: AWS, Stripe, OpenAI, Anthropic, GitHub PATs, PEM private keys, high-entropy credential assignments, unpinned GitHub Actions (`uses: org/repo@main`), and `pull_request_target` injection paths.
5. **Post-Quantum Cryptography (PQC) & TLS Agility**: Legacy RSA-1024/2048 keys, MD5/SHA-1 digests, and non-PQ TLS/SSH configurations flagged for NIST FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) readiness.

## Zero-Egress Guarantee

- Pure Python 3.11+ standard library, zero runtime dependencies.
- Zero network calls, zero telemetry, zero phone-home behavior.
- Runs identically on a developer laptop, air-gapped build runner, or GitHub Actions CI.

## Quick Start

```bash
# Scan a repository and print terminal summary
python3 -m ies_baseline scan ./my-app

# Include host socket and local dev port checks
python3 -m ies_baseline scan ./my-app --host

# Export SARIF 2.1.0, JSON, and Dual-Lens HTML reports
python3 -m ies_baseline scan ./my-app \
  --sarif baseline.sarif \
  --json baseline.json \
  --html baseline-report.html
```

## Dual-Lens Reporting

`--html` generates a standalone offline HTML report with two synchronized perspectives:

- **Founder & Executive Summary**: Plain-English risk posture, exposure score, and top business priorities without cryptic compiler jargon.
- **Engineer Remediation Checklist**: Exact file, line number, rule ID, and concrete patch guidance, alongside SARIF 2.1.0 output for GitHub Code Scanning.

## GitHub Action Usage

```yaml
- name: Run ies-baseline
  uses: Inception-Engine-Systems/ies-baseline@v0.1.0
  with:
    path: "."
    sarif-file: "ies-baseline.sarif"
    html-file: "ies-baseline.html"
```

## License

Apache-2.0 - see [LICENSE](LICENSE).
