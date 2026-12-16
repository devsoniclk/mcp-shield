"""Tests for the secret patterns and the proxy's redaction."""

from mcp_shield.detectors.secrets import SecretDetector

_FAKE_AWS_KEY = "AKIA" + "A" * 16
_FAKE_GITHUB_PAT = "ghp_" + "A" * 36
_FAKE_OPENAI_KEY = "sk-" + "A" * 40


class TestSecretPatterns:
    def test_uri_patterns_stay_linear_on_hostile_input(self):
        import time

        det = SecretDetector()
        hostile = "postgres://" + "a:" * 100_000  # 200 KB, no "@"
        start = time.perf_counter()
        det.detect_call("tool", {}, hostile)
        # Quadratic backtracking took about 2.5 s on 80 KB, so 200 KB would take
        # well over 10 s.
        assert time.perf_counter() - start < 1.0

    def test_uri_with_colon_in_password(self):
        det = SecretDetector()
        assert det.detect_schema("tool", "mysql://root:pa:ss@db.local/app", {}).has_findings

    def test_uri_without_credentials_is_clean(self):
        det = SecretDetector()
        assert not det.detect_schema("tool", "postgres://db.example.com/mydb", {}).has_findings

    def test_encrypted_private_key(self):
        det = SecretDetector()
        assert det.detect_schema("tool", "-----BEGIN ENCRYPTED PRIVATE KEY-----", {}).has_findings


class TestRedaction:
    def _redact(self, text):
        from mcp_shield.policy import Policy
        from mcp_shield.proxy import MCPProxy

        return MCPProxy(server_cmd=["true"], policy=Policy())._redact_secrets(text)

    def test_every_detected_secret_is_redacted(self):
        samples = [
            "xoxb-1234567890-abcdefABCDEF",
            "github_pat_" + "A" * 30,
            "glpat-" + "a" * 20,
            "postgresql://admin:hunter2pass@db.internal/app",
            "mongodb+srv://user:pw123456@cluster0.example.net/db",
            "Authorization: Bearer " + "a" * 30,
            "api_key=" + "k" * 20,
            _FAKE_AWS_KEY,
            _FAKE_GITHUB_PAT,
            _FAKE_OPENAI_KEY,
        ]
        det = SecretDetector()
        for sample in samples:
            redacted = self._redact(f"value: {sample} end")
            assert "[REDACTED: " in redacted, sample
            assert not det.detect_call("tool", {}, redacted).has_findings, redacted

    def test_private_key_body_is_removed(self):
        block = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"
        redacted = self._redact(f"before\n{block}\nafter")
        assert "b3BlbnNzaC1rZXktdjEAAAAA" not in redacted
        assert redacted.startswith("before\n") and redacted.endswith("\nafter")

    def test_redaction_can_be_turned_off(self):
        from mcp_shield.policy import Policy
        from mcp_shield.proxy import MCPProxy

        proxy = MCPProxy(server_cmd=["true"], policy=Policy(redact_secrets=False))
        assert proxy._redact_secrets(_FAKE_AWS_KEY) == _FAKE_AWS_KEY
