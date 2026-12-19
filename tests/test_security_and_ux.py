"""Static security, hygiene, and UX verification tests across the repository."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SOURCE_FILES = [
    REPO_ROOT / "bigiq_counts.py",
    REPO_ROOT / "bigiq_diff.py",
    *sorted((REPO_ROOT / "bigiq_client").glob("*.py")),
]

# Patterns that must never appear hardcoded in production source code
SECRET_PATTERNS = [
    re.compile(r'password\s*=\s*["\'][^"\']{4,}["\']', re.IGNORECASE),
    re.compile(r'X-F5-Auth-Token["\']\s*:\s*["\']eyJ', re.IGNORECASE),
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
]


class TestSecurityAndHygiene:
    def test_no_hardcoded_secrets_in_source_files(self) -> None:
        for path in SOURCE_FILES:
            text = path.read_text(encoding="utf-8")
            for pattern in SECRET_PATTERNS:
                match = pattern.search(text)
                assert match is None, f"Potential hardcoded secret in {path.name}: {match.group(0)}"

    def test_env_example_contains_blank_passwords_only(self) -> None:
        env_example = REPO_ROOT / ".env.example"
        assert env_example.is_file()
        for line in env_example.read_text(encoding="utf-8").splitlines():
            stripped = line.strip().lstrip("#").strip()
            if stripped.startswith(("BIGIQ_PASSWORD=", "BIGIQ_OLD_PASSWORD=", "BIGIQ_NEW_PASSWORD=")):
                _, val = stripped.split("=", 1)
                assert val.strip() == "", f"Non-empty password in .env.example: {line}"

    def test_ssl_verification_defaults_to_secure(self) -> None:
        from bigiq_client import BigIQConfig, resolve_ssl_verify

        cfg = BigIQConfig(host="hxbigiq-as-1p", username="admin", password="pw")
        assert cfg.verify_ssl is True
        assert resolve_ssl_verify() is True

    def test_no_real_dotenv_committed(self) -> None:
        assert not (REPO_ROOT / ".env").exists(), ".env file should not exist in repo workspace"
