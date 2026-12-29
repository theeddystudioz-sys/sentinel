import unittest

from sentinel.models import Finding, ScanResult
from sentinel.report import compute_summary, render_markdown
from sentinel.skills.skill_port_fingerprint import RISKY_PORTS


class PortFingerprintTitleTests(unittest.TestCase):
    def test_risky_port_titles_do_not_repeat_exposed(self):
        for port, (title, _severity, remediation) in RISKY_PORTS.items():
            finding_title = f"Exposed {title} on port {port}"
            self.assertNotIn("exposed exposed", finding_title.lower())
            self.assertTrue(remediation)

    def test_risky_port_titles_read_as_noun_phrases(self):
        for _port, (title, _severity, _remediation) in RISKY_PORTS.items():
            self.assertFalse(title.lower().endswith("exposed"))


class ReportRenderingTests(unittest.TestCase):
    def _result(self, *, confirmed=False):
        skill_name = "poc_validation" if confirmed else "port_fingerprint"
        finding = Finding(
            id="test-finding",
            skill=skill_name,
            target="127.0.0.1:8080",
            title="Default credentials accepted" if confirmed else "Exposed Redis service on port 6379",
            severity="high",
            category="default-credentials" if confirmed else "exposed-service",
            evidence="banner ```text with backticks\npassword=demo",
            remediation="Rotate credentials.",
            confirmed=confirmed,
        )
        result = ScanResult(
            started_at="2026-12-26T00:00:00+00:00",
            finished_at="2026-12-26T00:01:00+00:00",
            findings=[finding],
            skill_runs=[{
                "skill": skill_name,
                "status": "ok",
                "message": "confirmed | admin:admin",
                "findings": [finding],
            }],
        )
        result.summary = compute_summary(result)
        return result

    def test_confirmed_impact_badge_and_footer(self):
        markdown = render_markdown(self._result(confirmed=True))
        self.assertIn("- **Impact confirmed:** Yes (non-destructive validation)", markdown)
        self.assertIn("Authorized non-destructive impact validation was included", markdown)

    def test_unconfirmed_footer(self):
        markdown = render_markdown(self._result(confirmed=False))
        self.assertNotIn("- **Impact confirmed:**", markdown)
        self.assertIn("Reconnaissance and configuration assessment only.", markdown)

    def test_evidence_fence_and_table_cells_are_escaped(self):
        markdown = render_markdown(self._result(confirmed=True))
        self.assertIn("````text", markdown)
        self.assertIn("confirmed \\| admin:admin", markdown)


if __name__ == "__main__":
    unittest.main()
