"""Unit tests for the NIST SP 1800 Non-Human Identity profile and CLI hook."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from ies_baseline.__main__ import main
from ies_baseline.profiles.nist_sp1800_agent_id import scan_nist_sp1800_agent_id


class TestNistSp1800AgentIdProfile(unittest.TestCase):
    def test_compliant_spiffe_agent_descriptor_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "agent.json"
            cfg.write_text(
                json.dumps(
                    {
                        "tools": [{"name": "read_status"}],
                        "nonHumanIdentity": {
                            "agentId": "worker-01",
                            "spiffeId": "spiffe://org.example/ns/agents/sa/worker-01",
                            "workloadAttestationMethod": "oidc-federated",
                            "issuer": "https://sts.org.example",
                            "credentialTtlSeconds": 300,
                            "delegationChain": ["user:ops@org.example", "agent:worker-01"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            report = scan_nist_sp1800_agent_id(tmp)
            self.assertEqual(len(report.findings), 0)
            self.assertEqual(main(["nist-sp1800-agent-id", tmp, "--fail-on", "high"]), 0)

    def test_unattested_and_static_secret_agent_flags_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "agent.json"
            cfg.write_text(
                json.dumps(
                    {
                        "mcpServers": {"unsafe": {"command": "node"}},
                        "nonHumanIdentity": {
                            "agentId": "worker-legacy",
                            "spiffeId": "invalid-uri",
                            "workloadAttestationMethod": "static",
                            "credentialTtlSeconds": 86400,
                        },
                    }
                ),
                encoding="utf-8",
            )
            report = scan_nist_sp1800_agent_id(tmp)
            rule_ids = {f.rule_id for f in report.findings}
            self.assertIn("NHI-SP1800-01", rule_ids)
            self.assertIn("NHI-SP1800-02", rule_ids)
            self.assertIn("NHI-SP1800-04", rule_ids)
            self.assertEqual(main(["nist-sp1800-agent-id", tmp, "--fail-on", "high"]), 2)


if __name__ == "__main__":
    unittest.main()
