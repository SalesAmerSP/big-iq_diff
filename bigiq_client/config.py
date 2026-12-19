"""Configuration, credential resolution, TLS/SSL options, and CLI arg helpers."""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Union

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Defaults (Customer Migration Environment)
# ---------------------------------------------------------------------------

DEFAULT_OLD_HOST = "hxbigiq-as-1p"
DEFAULT_NEW_HOST = "bigiq02-d.ashburn"
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_READ_TIMEOUT = 60.0
DEFAULT_PAGE_SIZE = 200
DEFAULT_WORKERS = 8
MAX_RECOMMENDED_WORKERS = 16
DEFAULT_MAX_RETRIES = 4
DEFAULT_RETRY_BACKOFF = 1.0
DEFAULT_PROACTIVE_REFRESH_MARGIN = 45.0

_TRUTHY = {"1", "true", "yes", "on"}


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None or not val.strip():
        return default
    return val.strip().lower() in _TRUTHY


def _env_int(name: str, default: int) -> int:
    val = os.environ.get(name)
    if val is None or not val.strip():
        return default
    try:
        return int(val.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got '{val}'") from exc


def _env_float(name: str, default: float) -> float:
    val = os.environ.get(name)
    if val is None or not val.strip():
        return default
    try:
        return float(val.strip())
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be a number, got '{val}'") from exc


def load_dotenv_file(
    path: Optional[Union[str, Path]] = None,
    *,
    override: bool = False,
) -> dict[str, str]:
    """Load KEY=VALUE pairs from a .env file into os.environ without extra deps.

    Existing environment variables are preserved unless override=True.
    """
    env_path = Path(path) if path is not None else Path.cwd() / ".env"
    loaded: dict[str, str] = {}
    if not env_path.is_file():
        return loaded

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        loaded[key] = value
        if override or key not in os.environ:
            os.environ[key] = value
    return loaded


@dataclass
class BigIQConfig:
    """Validated connection and execution settings for a single BIG-IQ target."""

    host: str
    username: str
    password: str = field(repr=False)
    login_provider: Optional[str] = None
    verify_ssl: Union[bool, str] = True
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    read_timeout: float = DEFAULT_READ_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES
    retry_backoff: float = DEFAULT_RETRY_BACKOFF
    workers: int = DEFAULT_WORKERS
    page_size: int = DEFAULT_PAGE_SIZE
    proactive_refresh_margin: float = DEFAULT_PROACTIVE_REFRESH_MARGIN
    label: str = ""

    def __post_init__(self) -> None:
        self.host = self.host.strip().rstrip("/")
        if not self.host:
            raise ValueError("BIG-IQ host must not be empty")
        self.username = self.username.strip()
        if not self.username:
            raise ValueError(f"BIG-IQ username for '{self.host}' must not be empty")
        if self.password is None:
            raise ValueError(f"BIG-IQ password for '{self.host}' must not be None")

        # Omit loginProviderName when blank/None per BIG-IQ local auth spec
        if self.login_provider is not None:
            cleaned_provider = self.login_provider.strip()
            self.login_provider = cleaned_provider if cleaned_provider else None

        if self.workers < 1:
            raise ValueError(f"workers must be >= 1, got {self.workers}")
        if self.workers > MAX_RECOMMENDED_WORKERS:
            logger.warning(
                "Configured workers=%d exceeds recommended maximum (%d) for BIG-IQ "
                "httpd/restjavad stability; watch for HTTP 429/503 throttling.",
                self.workers,
                MAX_RECOMMENDED_WORKERS,
            )

        if self.page_size < 1:
            raise ValueError(f"page_size must be >= 1, got {self.page_size}")
        if self.connect_timeout <= 0:
            raise ValueError(f"connect_timeout must be > 0, got {self.connect_timeout}")
        if self.read_timeout <= 0:
            raise ValueError(f"read_timeout must be > 0, got {self.read_timeout}")
        if self.max_retries < 0:
            raise ValueError(f"max_retries must be >= 0, got {self.max_retries}")

        if isinstance(self.verify_ssl, str):
            ca_path = Path(self.verify_ssl)
            if not ca_path.exists():
                raise FileNotFoundError(f"CA bundle path does not exist: {ca_path}")

        if not self.label:
            self.label = self.display_host

    @property
    def base_url(self) -> str:
        """Full scheme + host[:port] base URL (defaults to https://)."""
        if self.host.startswith(("https://", "http://")):
            return self.host.rstrip("/")
        return f"https://{self.host}"

    @property
    def display_host(self) -> str:
        """Human-friendly hostname without scheme prefix."""
        for prefix in ("https://", "http://"):
            if self.host.startswith(prefix):
                return self.host[len(prefix) :].rstrip("/")
        return self.host

    @property
    def timeout_tuple(self) -> tuple[float, float]:
        """Requests-compatible (connect_timeout, read_timeout) tuple."""
        return (self.connect_timeout, self.read_timeout)


def resolve_ssl_verify(
    *,
    insecure: bool = False,
    ca_bundle: Optional[str] = None,
) -> Union[bool, str]:
    """Resolve SSL verification setting from CLI args and environment variables.

    Precedence:
    1. Explicit --insecure flag -> False (with warning)
    2. Explicit --ca-bundle flag -> path string (validated to exist)
    3. BIGIQ_CA_BUNDLE env var -> path string (validated to exist)
    4. BIGIQ_INSECURE env var -> False (with warning)
    5. Default -> True (system CA store)
    """
    if insecure:
        return False

    bundle = (ca_bundle or "").strip() or os.environ.get("BIGIQ_CA_BUNDLE", "").strip()
    if bundle:
        bundle_path = Path(bundle).expanduser()
        if not bundle_path.exists():
            raise FileNotFoundError(f"CA bundle file not found: {bundle_path}")
        return str(bundle_path)

    if _env_bool("BIGIQ_INSECURE", default=False):
        return False

    return True


def resolve_credentials(
    *,
    role: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    login_provider: Optional[str] = None,
    host: str = "",
    prompt: bool = True,
) -> tuple[str, str, Optional[str]]:
    """Resolve (username, password, login_provider) from CLI -> role env -> shared env -> getpass.

    Args:
        role: Optional target role ("old" or "new") to check BIGIQ_OLD_* / BIGIQ_NEW_* first.
        username: Explicit CLI username override.
        password: Explicit CLI password override.
        login_provider: Explicit CLI loginProviderName override.
        host: Target hostname (shown in interactive prompts and error messages).
        prompt: If True and stdin is a TTY, interactively prompt for missing username/password.
    """
    role_prefix = f"BIGIQ_{role.upper()}_" if role in {"old", "new"} else None

    def _pick(cli_val: Optional[str], suffix: str) -> Optional[str]:
        if cli_val is not None and cli_val != "":
            return cli_val
        if role_prefix:
            role_env = os.environ.get(f"{role_prefix}{suffix}")
            if role_env is not None and role_env != "":
                return role_env
        shared_env = os.environ.get(f"BIGIQ_{suffix}")
        if shared_env is not None and shared_env != "":
            return shared_env
        return None

    resolved_user = _pick(username, "USERNAME")
    resolved_pass = _pick(password, "PASSWORD")
    resolved_provider = _pick(login_provider, "LOGIN_PROVIDER")

    target_desc = host or (f"{role} BIG-IQ" if role else "BIG-IQ")
    can_prompt = prompt and sys.stdin is not None and sys.stdin.isatty()

    if not resolved_user:
        if can_prompt:
            entered = input(f"BIG-IQ username for {target_desc} [admin]: ").strip()
            resolved_user = entered or "admin"
        else:
            env_hint = f"{role_prefix}USERNAME or BIGIQ_USERNAME" if role_prefix else "BIGIQ_USERNAME"
            raise ValueError(
                f"Missing BIG-IQ username for {target_desc}. "
                f"Set --username, {env_hint}, or run interactively."
            )

    if resolved_pass is None or resolved_pass == "":
        if can_prompt:
            resolved_pass = getpass.getpass(
                f"BIG-IQ password for {resolved_user}@{target_desc}: "
            )
            if not resolved_pass:
                raise ValueError(f"Empty password entered for {resolved_user}@{target_desc}.")
        else:
            env_hint = f"{role_prefix}PASSWORD or BIGIQ_PASSWORD" if role_prefix else "BIGIQ_PASSWORD"
            raise ValueError(
                f"Missing BIG-IQ password for {resolved_user}@{target_desc}. "
                f"Set {env_hint} or run interactively for a secure password prompt."
            )

    if resolved_provider is not None:
        resolved_provider = resolved_provider.strip() or None

    return resolved_user, resolved_pass, resolved_provider


def build_config(
    *,
    host: str,
    role: Optional[str] = None,
    label: str = "",
    username: Optional[str] = None,
    password: Optional[str] = None,
    login_provider: Optional[str] = None,
    insecure: bool = False,
    ca_bundle: Optional[str] = None,
    connect_timeout: Optional[float] = None,
    read_timeout: Optional[float] = None,
    workers: Optional[int] = None,
    page_size: Optional[int] = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_backoff: float = DEFAULT_RETRY_BACKOFF,
    prompt: bool = True,
) -> BigIQConfig:
    """Build a validated BigIQConfig combining CLI args, env vars, and optional getpass."""
    resolved_user, resolved_pass, resolved_provider = resolve_credentials(
        role=role,
        username=username,
        password=password,
        login_provider=login_provider,
        host=host,
        prompt=prompt,
    )
    verify_ssl = resolve_ssl_verify(insecure=insecure, ca_bundle=ca_bundle)

    eff_connect_timeout = (
        connect_timeout
        if connect_timeout is not None
        else _env_float("BIGIQ_CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT)
    )
    eff_read_timeout = (
        read_timeout
        if read_timeout is not None
        else _env_float("BIGIQ_TIMEOUT", DEFAULT_READ_TIMEOUT)
    )
    eff_workers = (
        workers if workers is not None else _env_int("BIGIQ_WORKERS", DEFAULT_WORKERS)
    )
    eff_page_size = (
        page_size
        if page_size is not None
        else _env_int("BIGIQ_PAGE_SIZE", DEFAULT_PAGE_SIZE)
    )

    return BigIQConfig(
        host=host,
        username=resolved_user,
        password=resolved_pass,
        login_provider=resolved_provider,
        verify_ssl=verify_ssl,
        connect_timeout=eff_connect_timeout,
        read_timeout=eff_read_timeout,
        max_retries=max_retries,
        retry_backoff=retry_backoff,
        workers=eff_workers,
        page_size=eff_page_size,
        label=label or role or "",
    )


def add_connection_args(parser: argparse.ArgumentParser) -> None:
    """Add standard BIG-IQ authentication, TLS, and performance CLI arguments."""
    auth_group = parser.add_argument_group("Authentication & TLS")
    auth_group.add_argument(
        "-u",
        "--username",
        default=None,
        help="BIG-IQ username (env: BIGIQ_USERNAME / BIGIQ_OLD_USERNAME / BIGIQ_NEW_USERNAME).",
    )
    auth_group.add_argument(
        "--old-username",
        default=None,
        help="Optional username override for Old BIG-IQ (env: BIGIQ_OLD_USERNAME).",
    )
    auth_group.add_argument(
        "--new-username",
        default=None,
        help="Optional username override for New BIG-IQ (env: BIGIQ_NEW_USERNAME).",
    )
    auth_group.add_argument(
        "--login-provider",
        default=None,
        help=(
            "BIG-IQ loginProviderName (omit for local accounts; set exact provider "
            "name for AD/LDAP/RADIUS/TACACS+ or explicit local/tmos). Env: BIGIQ_LOGIN_PROVIDER."
        ),
    )
    auth_group.add_argument(
        "--old-login-provider",
        default=None,
        help="Optional loginProviderName override for Old BIG-IQ (env: BIGIQ_OLD_LOGIN_PROVIDER).",
    )
    auth_group.add_argument(
        "--new-login-provider",
        default=None,
        help="Optional loginProviderName override for New BIG-IQ (env: BIGIQ_NEW_LOGIN_PROVIDER).",
    )
    auth_group.add_argument(
        "--ca-bundle",
        default=None,
        help="Path to custom CA certificate bundle PEM file (env: BIGIQ_CA_BUNDLE).",
    )
    auth_group.add_argument(
        "-k",
        "--insecure",
        action="store_true",
        default=False,
        help="Disable TLS certificate verification (for self-signed certs; logs a warning).",
    )
    auth_group.add_argument(
        "--no-prompt",
        action="store_true",
        default=False,
        help="Disable interactive credential prompts (fail fast if env/CLI credentials are missing).",
    )

    perf_group = parser.add_argument_group("Performance & Reliability")
    perf_group.add_argument(
        "--workers",
        type=int,
        default=None,
        help=f"Max concurrent worker threads per BIG-IQ for nested rule calls (default: {DEFAULT_WORKERS}).",
    )
    perf_group.add_argument(
        "--page-size",
        type=int,
        default=None,
        help=f"OData $top page size for paginated pulls (default: {DEFAULT_PAGE_SIZE}).",
    )
    perf_group.add_argument(
        "--timeout",
        type=float,
        default=None,
        help=f"HTTP read timeout in seconds (default: {DEFAULT_READ_TIMEOUT:g}).",
    )
    perf_group.add_argument(
        "--connect-timeout",
        type=float,
        default=None,
        help=f"HTTP connect timeout in seconds (default: {DEFAULT_CONNECT_TIMEOUT:g}).",
    )
    perf_group.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file to load before reading environment variables.",
    )
    perf_group.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=False,
        help="Enable verbose debug logging to stderr.",
    )
