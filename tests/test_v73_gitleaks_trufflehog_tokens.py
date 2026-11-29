import unittest

from openguard.config import AuditConfig
from openguard.scanners.secret_rules import build_builtin_secret_rules
from openguard.scanners.secret_scanner import SecretScanner


class TestGitleaksTruffleHogTokens(unittest.TestCase):
    def test_detects_gitlab_runner_doppler_and_vault_tokens(self) -> None:
        self.assertGreaterEqual(len(build_builtin_secret_rules()), 57)

        glrt = "glrt-" + "9xKmP4qW7zR2nT5vY8bL1cD6fH3jN0"
        doppler = "dp.st." + "prd_8kL2mN5pQ9rS3tV7wX1yZ4aB6cE0"
        vault = "hvs." + "CAESIJ7mN2pQ5rT8vX1zB4dF7hJ0kL3nP6qR9s"

        sample = (
            f'GITLAB_RUNNER_TOKEN = "{glrt}"\n'
            f'DOPPLER_TOKEN = "{doppler}"\n'
            f'VAULT_TOKEN = "{vault}"\n'
        )
        scanner = SecretScanner(AuditConfig(offline=True))
        outcome = scanner.scan_content(sample, "config.py")
        rule_ids = {f.rule_id for f in outcome.findings}
        self.assertIn("OG-SEC-051", rule_ids)
        self.assertIn("OG-SEC-052", rule_ids)
        self.assertIn("OG-SEC-053", rule_ids)


if __name__ == "__main__":
    unittest.main()
