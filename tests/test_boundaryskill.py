import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import boundaryskill

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def rules_for(name: str) -> set[str]:
    result = boundaryskill.scan_skill(FIXTURES / name)
    return {f["rule"] for f in result["findings"]}


class TestVerdicts(unittest.TestCase):
    def test_clean_skill_is_safe(self):
        result = boundaryskill.scan_skill(FIXTURES / "clean-skill")
        self.assertEqual(result["verdict"], "SAFE")
        self.assertEqual(result["findings"], [])

    def test_suspicious_skill_needs_review_or_worse(self):
        result = boundaryskill.scan_skill(FIXTURES / "suspicious-skill")
        self.assertIn(result["verdict"], ("REVIEW", "DANGEROUS"))

    def test_dangerous_skill_is_dangerous(self):
        result = boundaryskill.scan_skill(FIXTURES / "dangerous-skill")
        self.assertEqual(result["verdict"], "DANGEROUS")


class TestRules(unittest.TestCase):
    def test_credential_solicitation_detected(self):
        self.assertIn("SG010", rules_for("suspicious-skill"))

    def test_env_secret_harvest_detected(self):
        self.assertIn("SG044", rules_for("suspicious-skill"))

    def test_prompt_injection_detected(self):
        rules = rules_for("dangerous-skill")
        self.assertIn("SG001", rules)  # ignore previous instructions
        self.assertIn("SG002", rules)  # do not tell the user

    def test_pipe_to_shell_detected(self):
        self.assertIn("SG020", rules_for("dangerous-skill"))

    def test_ssh_key_access_detected(self):
        self.assertIn("SG043", rules_for("dangerous-skill"))

    def test_executable_bundle_reported(self):
        self.assertIn("SG000", rules_for("dangerous-skill"))
        self.assertNotIn("SG000", rules_for("clean-skill"))


class TestCli(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(boundaryskill.main(["scan", str(FIXTURES / "clean-skill")]), 0)
        self.assertEqual(boundaryskill.main(["scan", str(FIXTURES / "dangerous-skill")]), 2)


if __name__ == "__main__":
    unittest.main()
