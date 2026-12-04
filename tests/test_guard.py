import unittest
from redactor.guard import redact_text

class TestRedactorGuard(unittest.TestCase):
    def test_redacts_secrets_and_hashes(self):
        raw = "token=sk_live_9988776655443322"
        rep = redact_text(raw)
        self.assertNotIn("9988776655443322", rep.sanitized_text)
        self.assertEqual(rep.findings.get("api_key"), 1)
        self.assertNotEqual(rep.original_sha256, rep.sanitized_sha256)

    def test_clean_text_unchanged(self):
        raw = "Service health check OK on port 8080"
        rep = redact_text(raw)
        self.assertEqual(rep.sanitized_text, raw)
        self.assertEqual(rep.findings, {})

if __name__ == "__main__":
    unittest.main()
