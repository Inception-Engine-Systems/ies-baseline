"""Comprehensive unit and self-hygiene test suite for ies-baseline."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ies_baseline.__main__ import main
from ies_baseline.reporters import render_html, render_json, render_sarif, render_terminal
from ies_baseline.scanners import parse_proc_net_tcp, scan_target

REPO_ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_LEAK_TOKENS = [
    "whole" + "trout",
    "ies-boiler" + "room",
    "brain" + "child",
    "/volume" + "1",
    "/volume" + "2",
    "big" + "brain",
    "192." + "168.",
    "10" + "0.",
    "sr-" + "0",
    "series-a " + "fortune-1",
    "$959," + "829",
    "114 " + "sealed",
    "\u2014",
]


class TestIesBaselineScanners(unittest.TestCase):
    def test_pillar1_unauth_mutation_route_and_webhook_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_py = Path(tmp) / "app.py"
            app_py.write_text(
                '@app.post("/api/webhook/stripe")\n'
                "async def stripe_webhook(payload: dict):\n"
                "    return {'ok': True}\n",
                encoding="utf-8",
            )
            report = scan_target(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("IES-AI-001", rule_ids)
            self.assertIn("IES-AI-005", rule_ids)

    def test_pillar1_authenticated_route_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_py = Path(tmp) / "app.py"
            app_py.write_text(
                '@app.post("/api/items")\n'
                "async def create_item(user=Depends(verify_token)):\n"
                "    return {'created': True}\n",
                encoding="utf-8",
            )
            report = scan_target(tmp)
            self.assertEqual(len(report.findings), 0)

    def test_pillar1_llm_key_eval_sql_cors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_py = Path(tmp) / "server.py"
            fake_openai = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
            bad_py.write_text(
                f'OPENAI_API_KEY = "{fake_openai}"\n'
                'allow_origins = ["*"]\n'
                'val = eval(user_input)\n'
                'query = f"SELECT * FROM users WHERE id = {user_id}"\n',
                encoding="utf-8",
            )
            report = scan_target(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("IES-AI-002", rule_ids)
            self.assertIn("IES-AI-003", rule_ids)
            self.assertIn("IES-AI-004", rule_ids)

    def test_pillar2_mcp_hygiene_flags_shell_npx_bearer_and_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mcp_cfg = Path(tmp) / ".mcp.json"
            cfg = {
                "mcpServers": {
                    "shell_ops": {
                        "command": "bash",
                        "args": ["-c", "ls /"],
                    },
                    "remote_tool": {
                        "command": "npx",
                        "args": ["-y", "@example/unpinned-mcp"],
                        "url": "http://0.0.0.0:8080/sse",
                        "headers": {"Authorization": "Bearer " + "static_token_value_12345"},
                    },
                }
            }
            mcp_cfg.write_text(json.dumps(cfg), encoding="utf-8")
            report = scan_target(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("IES-MCP-001", rule_ids)
            self.assertIn("IES-MCP-002", rule_ids)
            self.assertIn("IES-MCP-003", rule_ids)
            self.assertIn("IES-MCP-004", rule_ids)

    def test_pillar2_clean_mcp_config_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mcp_cfg = Path(tmp) / "claude_desktop_config.json"
            cfg = {
                "mcpServers": {
                    "docs_reader": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                        "promptFilter": True,
                        "readOnlyHint": True,
                    }
                }
            }
            mcp_cfg.write_text(json.dumps(cfg), encoding="utf-8")
            report = scan_target(tmp)
            self.assertEqual(len(report.findings), 0)

    def test_pillar3_host_listeners_and_tailscale_offline(self) -> None:
        proc_lines = [
            "  sl  local_address rem_address   st",
            "   0: 00000000:2406 00000000:0000 0A",  # 0.0.0.0:9222
            "   1: 00000000:2CAA 00000000:0000 0A",  # 0.0.0.0:11434
            "   2: 0100007F:18EB 00000000:0000 0A",  # 127.0.0.1:6379 (safe)
        ]
        parsed = parse_proc_net_tcp(proc_lines, is_ipv6=False)
        self.assertIn(("0.0.0.0", 9222), parsed)
        self.assertIn(("0.0.0.0", 11434), parsed)
        self.assertIn(("127.0.0.1", 6379), parsed)

        with tempfile.TemporaryDirectory() as tmp:
            report = scan_target(
                tmp,
                include_host=True,
                host_listeners=parsed,
                tailscale_runner=lambda: {"Peer": {"node-1": {"HostName": "stale-box", "Online": False}}},
            )
            rule_ids = {f.rule_id for f in report.findings}
            ports = {f.line for f in report.findings if f.rule_id == "IES-HOST-001"}
            self.assertIn("IES-HOST-001", rule_ids)
            self.assertIn("IES-HOST-002", rule_ids)
            self.assertEqual(ports, {9222, 11434})

    def test_pillar4_secrets_and_entropy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            aws_fake = "AKIA" + "IOSFODNN7EXAMPLE"
            stripe_fake = "sk_live_" + "51H9abcdef1234567890"
            gh_fake = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
            ent_fake = "x9K!mQ2#pL7$vR4@zT8&wN3^cB5"
            env_file.write_text(
                f"AWS_ACCESS_KEY_ID={aws_fake}\n"
                f"STRIPE_KEY={stripe_fake}\n"
                f"GH_PAT={gh_fake}\n"
                f'custom_secret = "{ent_fake}"\n',
                encoding="utf-8",
            )
            report = scan_target(tmp)
            self.assertGreaterEqual(len(report.findings), 4)
            self.assertTrue(any(f.rule_id == "IES-SEC-001" for f in report.findings))
            self.assertTrue(any(f.rule_id == "IES-SEC-002" for f in report.findings))

    def test_pillar4_ci_unpinned_and_pr_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf_dir = Path(tmp) / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf = wf_dir / "pr.yml"
            wf.write_text(
                "on:\n  pull_request_target:\njobs:\n  build:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@main\n"
                "      - run: echo ${{ github.event.pull_request.title }}\n",
                encoding="utf-8",
            )
            report = scan_target(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("IES-CI-001", rule_ids)
            self.assertIn("IES-CI-002", rule_ids)

    def test_pillar5_pqc_and_tls_agility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crypto_py = Path(tmp) / "crypto_cfg.py"
            crypto_py.write_text(
                "rsa_key_size = 2048\n"
                "digest = hashlib.md5(b'data').hexdigest()\n"
                "ssl_protocols = 'TLSv1.2'\n",
                encoding="utf-8",
            )
            report = scan_target(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("IES-PQC-001", rule_ids)
            self.assertIn("IES-PQC-002", rule_ids)
            self.assertIn("IES-PQC-003", rule_ids)

    def test_sarif_schema_validity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text('allow_origins = ["*"]\n', encoding="utf-8")
            report = scan_target(tmp)
            sarif = json.loads(render_sarif(report))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertIn("sarif-2.1.0.json", sarif["$schema"])
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "ies-baseline")
            self.assertGreaterEqual(len(run["results"]), 1)
            self.assertIn("physicalLocation", run["results"][0]["locations"][0])

    def test_dual_lens_html_and_json_and_terminal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text('allow_origins = ["*"]\n', encoding="utf-8")
            report = scan_target(tmp)
            html_out = render_html(report)
            self.assertIn("Founder &amp; Executive Risk Summary", html_out)
            self.assertIn("Engineer Remediation Checklist", html_out)
            self.assertNotIn("#0b0f17", html_out.lower())
            self.assertNotIn("#38bdf8", html_out.lower())
            self.assertNotIn("#f6f4ee", html_out.lower())
            self.assertNotIn("#c84b31", html_out.lower())
            parsed_json = json.loads(render_json(report))
            self.assertIn("risk_score", parsed_json)
            term = render_terminal(report)
            self.assertIn("IES-AI-004", term)

    def test_cli_outputs_and_fail_on_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "bad.py").write_text('allow_origins = ["*"]\n', encoding="utf-8")
            sarif_p = Path(tmp) / "out.sarif"
            html_p = Path(tmp) / "out.html"
            json_p = Path(tmp) / "out.json"
            rc = main(["scan", str(src), "--sarif", str(sarif_p), "--html", str(html_p), "--json", str(json_p), "--fail-on", "medium"])
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_p.exists())
            self.assertTrue(html_p.exists())
            self.assertTrue(json_p.exists())

    def test_cli_subprocess_module_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "clean.py").write_text("x = 1\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-m", "ies_baseline", "scan", tmp],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("PASS: No baseline findings detected.", proc.stdout)

    def test_own_ci_workflow_is_pinned(self) -> None:
        ci_report = scan_target(REPO_ROOT / ".github")
        ci_issues = [f for f in ci_report.findings if f.rule_id.startswith("IES-CI-")]
        self.assertEqual(ci_issues, [])

    def test_zero_internal_leaks_and_zero_em_dashes(self) -> None:
        self_file = Path(__file__).resolve()
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.resolve() == self_file:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            lower = text.lower()
            for token in FORBIDDEN_LEAK_TOKENS:
                self.assertNotIn(token, lower, msg=f"Forbidden token {token!r} found in {path}")


if __name__ == "__main__":
    unittest.main()
