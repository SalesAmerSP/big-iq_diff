"""Thread-safe HTTP client for F5 BIG-IQ Centralized Management REST APIs.

Implements:
- JWT token login (/mgmt/shared/authn/login) with optional loginProviderName
- X-F5-Auth-Token authentication header
- Proactive & reactive 401 token refresh via /mgmt/shared/authn/exchange
  with transparent fallback to full re-login (per F5 KB K04452074)
- Connection pooling via requests.Session + HTTPAdapter
- Exponential backoff with jitter and Retry-After handling for 429/5xx/network errors
- Automatic https://localhost link rewriting
- OData $top/$skip/$select/$filter pagination and fast $top=1 counting
"""

from __future__ import annotations

import email.utils
import logging
import random
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, Iterator, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter

from bigiq_client.config import BigIQConfig
from bigiq_client.models import (
    BigIQDeviceInfo,
    ENDPOINT_DEVICE_INFO,
    ENDPOINT_EXCHANGE,
    ENDPOINT_LOGIN,
    ENDPOINT_SYS_VERSION_FALLBACK,
)

logger = logging.getLogger(__name__)

RETRYABLE_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
DEFAULT_ACCESS_TOKEN_TIMEOUT = 300.0
DEFAULT_REFRESH_TOKEN_TIMEOUT = 36000.0
MAX_RETRY_AFTER_SECONDS = 60.0


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class BigIQError(Exception):
    """Base exception for all BIG-IQ client errors."""


class BigIQAuthError(BigIQError):
    """Authentication or token refresh error."""


class BigIQConnectionError(BigIQError):
    """Network, TLS, or timeout error after exhausting retries."""


class BigIQAPIError(BigIQError):
    """Non-2xx HTTP response returned by BIG-IQ REST API."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int,
        url: str,
        response_text: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.url = url
        self.response_text = response_text


# ---------------------------------------------------------------------------
# URL & Header Helpers
# ---------------------------------------------------------------------------


def rewrite_bigiq_link(link: str, base_url: str) -> str:
    """Rewrite a BIG-IQ API path or https://localhost link against target base_url."""
    cleaned = link.strip()
    base = base_url.rstrip("/")
    if not cleaned:
        return base

    if cleaned.startswith(("http://", "https://")):
        parts = urlsplit(cleaned)
        path = parts.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        if parts.query:
            return f"{base}{path}?{parts.query}"
        return f"{base}{path}"

    if not cleaned.startswith("/"):
        cleaned = "/" + cleaned
    return f"{base}{cleaned}"


def append_odata_params(url: str, params: Optional[dict[str, Any]]) -> str:
    """Append OData query parameters preserving literal '$' and ',' characters."""
    if not params:
        return url

    parts = urlsplit(url)
    existing = dict(parse_qsl(parts.query, keep_blank_values=True))
    for key, val in params.items():
        if val is not None:
            existing[str(key)] = str(val)

    encoded = urlencode(existing, safe="$,:'()")
    base = f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme else parts.path
    return f"{base}?{encoded}" if encoded else base


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    """Parse HTTP Retry-After header (seconds or HTTP-date) clamped to [0, 60]."""
    if not value:
        return None
    cleaned = value.strip()
    try:
        seconds = float(cleaned)
        return max(0.0, min(seconds, MAX_RETRY_AFTER_SECONDS))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(delta, MAX_RETRY_AFTER_SECONDS))
    except (TypeError, ValueError):
        return None


def _extract_error_message(response: requests.Response) -> str:
    """Extract human-readable error message from a BIG-IQ JSON/text error body."""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            msg = payload.get("message") or payload.get("error") or payload.get("errorMessage")
            if msg:
                return str(msg)
    except ValueError:
        pass
    text = (response.text or "").strip()
    if len(text) > 300:
        text = text[:300] + "..."
    return text or response.reason or f"HTTP {response.status_code}"


def _compute_token_expiry(
    token_obj: dict[str, Any],
    default_timeout: float,
    now_mono: float,
) -> tuple[float, float]:
    """Compute (expires_at_monotonic, lifetime_seconds) from a BIG-IQ token object."""
    raw_timeout = token_obj.get("timeout")
    if isinstance(raw_timeout, (int, float)) and raw_timeout > 0:
        lifetime = float(raw_timeout)
        return now_mono + lifetime, lifetime

    exp_micros = token_obj.get("expirationMicros")
    if isinstance(exp_micros, (int, float)) and exp_micros > 0:
        delta = (float(exp_micros) / 1_000_000.0) - time.time()
        if 0.0 < delta <= 86400.0:
            return now_mono + delta, delta

    return now_mono + default_timeout, default_timeout


# ---------------------------------------------------------------------------
# BigIQClient
# ---------------------------------------------------------------------------


class BigIQClient:
    """Thread-safe REST client for a single F5 BIG-IQ Centralized Management host."""

    def __init__(self, config: BigIQConfig) -> None:
        self.config = config
        self.base_url = config.base_url

        self.session = requests.Session()
        pool_size = max(16, config.workers + 4)
        adapter = HTTPAdapter(
            pool_connections=pool_size,
            pool_maxsize=pool_size,
            max_retries=0,  # Retries handled explicitly with Retry-After & jitter
        )
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update(
            {
                "Content-Type": "application/json",
                "Accept": "application/json",
            }
        )
        self.session.verify = config.verify_ssl

        if config.verify_ssl is False:
            logger.warning(
                "TLS certificate verification is DISABLED for BIG-IQ host '%s' (--insecure). "
                "Use --ca-bundle <pem> in production where possible.",
                config.display_host,
            )
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # Thread-safe token lifecycle state
        self._auth_lock = threading.Lock()
        self._access_token: Optional[str] = None
        self._refresh_token: Optional[str] = None
        self._token_expires_at: float = 0.0
        self._token_lifetime: float = DEFAULT_ACCESS_TOKEN_TIMEOUT
        self._refresh_expires_at: float = 0.0

    def __enter__(self) -> BigIQClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP session and connection pool."""
        self.session.close()

    # -----------------------------------------------------------------------
    # Authentication & Token Refresh
    # -----------------------------------------------------------------------

    def _effective_refresh_margin(self) -> float:
        margin = self.config.proactive_refresh_margin
        if margin <= 0:
            return 0.0
        if self._token_lifetime < margin * 2.0:
            return self._token_lifetime * 0.15
        return margin

    def _is_token_fresh(self) -> bool:
        if not self._access_token:
            return False
        return time.monotonic() < (self._token_expires_at - self._effective_refresh_margin())

    def login(self) -> dict[str, Any]:
        """Authenticate via POST /mgmt/shared/authn/login and cache access/refresh tokens."""
        with self._auth_lock:
            return self._login_locked()

    def _login_locked(self) -> dict[str, Any]:
        url = rewrite_bigiq_link(ENDPOINT_LOGIN, self.base_url)
        payload: dict[str, Any] = {
            "username": self.config.username,
            "password": self.config.password,
        }
        # Omit loginProviderName unless explicitly configured (local accounts fail on wrong provider)
        if self.config.login_provider:
            payload["loginProviderName"] = self.config.login_provider

        logger.debug(
            "Authenticating to BIG-IQ %s as user '%s' (provider=%s)",
            self.config.display_host,
            self.config.username,
            self.config.login_provider or "<default/local>",
        )

        try:
            response = self.session.post(
                url,
                json=payload,
                timeout=self.config.timeout_tuple,
            )
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
            raise BigIQConnectionError(
                f"Failed to connect to BIG-IQ '{self.config.display_host}' during login: {exc}"
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise BigIQConnectionError(
                f"HTTP error connecting to BIG-IQ '{self.config.display_host}' during login: {exc}"
            ) from exc

        if response.status_code != 200:
            err_msg = _extract_error_message(response)
            hint = ""
            if "loginProviderName" in err_msg:
                hint = (
                    " (Hint: omit --login-provider for local BIG-IQ accounts, or specify the "
                    "exact provider name configured under System > User Management > Authentication Providers.)"
                )
            raise BigIQAuthError(
                f"BIG-IQ login failed on '{self.config.display_host}' "
                f"(HTTP {response.status_code}): {err_msg}{hint}"
            )

        try:
            data = response.json()
        except ValueError as exc:
            raise BigIQAuthError(
                f"BIG-IQ login on '{self.config.display_host}' returned invalid JSON"
            ) from exc

        token_obj = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token_obj, dict) or not token_obj.get("token"):
            raise BigIQAuthError(
                f"BIG-IQ login response on '{self.config.display_host}' did not include token.token"
            )

        now_mono = time.monotonic()
        self._access_token = str(token_obj["token"])
        self._token_expires_at, self._token_lifetime = _compute_token_expiry(
            token_obj, DEFAULT_ACCESS_TOKEN_TIMEOUT, now_mono
        )

        refresh_obj = data.get("refreshToken") if isinstance(data, dict) else None
        if isinstance(refresh_obj, dict) and refresh_obj.get("token"):
            self._refresh_token = str(refresh_obj["token"])
            self._refresh_expires_at, _ = _compute_token_expiry(
                refresh_obj, DEFAULT_REFRESH_TOKEN_TIMEOUT, now_mono
            )
        else:
            self._refresh_token = None
            self._refresh_expires_at = 0.0

        logger.debug(
            "Authenticated to %s (access token lifetime=%.0fs, refresh_token=%s)",
            self.config.display_host,
            self._token_lifetime,
            "present" if self._refresh_token else "absent",
        )
        return data

    def refresh_access_token(self) -> bool:
        """Exchange refresh token via POST /mgmt/shared/authn/exchange for a fresh 5-min access token."""
        with self._auth_lock:
            return self._exchange_token_locked()

    def _exchange_token_locked(self) -> bool:
        if not self._refresh_token:
            return False
        if self._refresh_expires_at and time.monotonic() >= (self._refresh_expires_at - 10.0):
            logger.debug(
                "Refresh token for %s is near/past 10-hour expiry; will fall back to full login",
                self.config.display_host,
            )
            return False

        url = rewrite_bigiq_link(ENDPOINT_EXCHANGE, self.base_url)
        payload = {"refreshToken": {"token": self._refresh_token}}

        logger.debug("Refreshing access token on %s via %s", self.config.display_host, ENDPOINT_EXCHANGE)
        try:
            response = self.session.post(
                url,
                json=payload,
                timeout=self.config.timeout_tuple,
            )
        except requests.exceptions.RequestException as exc:
            logger.warning(
                "Token exchange failed on %s (%s); will fall back to full re-login",
                self.config.display_host,
                exc,
            )
            return False

        if response.status_code != 200:
            logger.debug(
                "Token exchange on %s returned HTTP %d (%s); will fall back to full re-login",
                self.config.display_host,
                response.status_code,
                _extract_error_message(response),
            )
            return False

        try:
            data = response.json()
        except ValueError:
            return False

        token_obj = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token_obj, dict) or not token_obj.get("token"):
            return False

        now_mono = time.monotonic()
        self._access_token = str(token_obj["token"])
        self._token_expires_at, self._token_lifetime = _compute_token_expiry(
            token_obj, DEFAULT_ACCESS_TOKEN_TIMEOUT, now_mono
        )

        # Update refresh token if BIG-IQ returns one, otherwise retain existing 10h refresh token
        refresh_obj = data.get("refreshToken") if isinstance(data, dict) else None
        if isinstance(refresh_obj, dict) and refresh_obj.get("token"):
            self._refresh_token = str(refresh_obj["token"])
            self._refresh_expires_at, _ = _compute_token_expiry(
                refresh_obj, DEFAULT_REFRESH_TOKEN_TIMEOUT, now_mono
            )

        logger.debug(
            "Successfully refreshed access token on %s (lifetime=%.0fs)",
            self.config.display_host,
            self._token_lifetime,
        )
        return True

    def _ensure_valid_token(self, *, failed_token: Optional[str] = None) -> str:
        """Return a valid access token, coordinating proactive/reactive refresh across threads."""
        if failed_token is None and self._is_token_fresh():
            return self._access_token  # type: ignore[return-value]

        with self._auth_lock:
            # Double-check after acquiring lock: another thread may have already rotated the token
            if failed_token is not None:
                if self._access_token and self._access_token != failed_token:
                    return self._access_token
            elif self._is_token_fresh():
                return self._access_token  # type: ignore[return-value]

            # Try fast refresh-token exchange first, fall back to full login
            if self._refresh_token and self._exchange_token_locked():
                return self._access_token  # type: ignore[return-value]

            self._login_locked()
            return self._access_token  # type: ignore[return-value]

    # -----------------------------------------------------------------------
    # Core HTTP Request Engine with Retries & 401 Recovery
    # -----------------------------------------------------------------------

    def request(
        self,
        method: str,
        path_or_url: str,
        *,
        params: Optional[dict[str, Any]] = None,
        json_body: Optional[dict[str, Any]] = None,
        retry: bool = True,
    ) -> dict[str, Any]:
        """Execute an authenticated BIG-IQ REST request with retries and 401 recovery."""
        url = rewrite_bigiq_link(path_or_url, self.base_url)
        url = append_odata_params(url, params)

        max_attempts = (self.config.max_retries + 1) if retry else 1
        auth_retried = False

        for attempt in range(max_attempts):
            token = self._ensure_valid_token()
            headers = {"X-F5-Auth-Token": token}

            try:
                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    headers=headers,
                    json=json_body,
                    timeout=self.config.timeout_tuple,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
                if attempt + 1 < max_attempts:
                    delay = self._backoff_delay(attempt)
                    logger.warning(
                        "Transient network error on %s %s (%s); retrying in %.2fs (%d/%d)",
                        method.upper(),
                        url,
                        exc,
                        delay,
                        attempt + 1,
                        max_attempts - 1,
                    )
                    time.sleep(delay)
                    continue
                raise BigIQConnectionError(
                    f"Request {method.upper()} {url} failed after {max_attempts} attempt(s): {exc}"
                ) from exc
            except requests.exceptions.RequestException as exc:
                raise BigIQConnectionError(
                    f"HTTP client error for {method.upper()} {url}: {exc}"
                ) from exc

            # Reactive 401 recovery: rotate token via exchange -> fallback login, retry once
            if response.status_code == 401:
                if not auth_retried:
                    auth_retried = True
                    logger.info(
                        "Received HTTP 401 from %s on %s; refreshing BIG-IQ auth token and retrying",
                        self.config.display_host,
                        url,
                    )
                    new_token = self._ensure_valid_token(failed_token=token)
                    try:
                        response = self.session.request(
                            method=method.upper(),
                            url=url,
                            headers={"X-F5-Auth-Token": new_token},
                            json=json_body,
                            timeout=self.config.timeout_tuple,
                        )
                    except (
                        requests.exceptions.ConnectionError,
                        requests.exceptions.Timeout,
                    ) as exc:
                        if attempt + 1 < max_attempts:
                            time.sleep(self._backoff_delay(attempt))
                            continue
                        raise BigIQConnectionError(
                            f"Request {method.upper()} {url} failed after 401 retry: {exc}"
                        ) from exc

                if response.status_code == 401:
                    raise BigIQAuthError(
                        f"HTTP 401 Unauthorized from '{self.config.display_host}' on {url} "
                        f"after token refresh: {_extract_error_message(response)}"
                    )

            # Retryable throttling / transient server errors (429, 500, 502, 503, 504)
            if response.status_code in RETRYABLE_STATUS_CODES:
                if attempt + 1 < max_attempts:
                    retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                    delay = retry_after if retry_after is not None else self._backoff_delay(attempt)
                    logger.warning(
                        "HTTP %d from %s on %s; retrying in %.2fs (%d/%d)",
                        response.status_code,
                        self.config.display_host,
                        url,
                        delay,
                        attempt + 1,
                        max_attempts - 1,
                    )
                    time.sleep(delay)
                    continue

            if not (200 <= response.status_code < 300):
                err_msg = _extract_error_message(response)
                raise BigIQAPIError(
                    f"BIG-IQ API error on '{self.config.display_host}' "
                    f"({method.upper()} {url}) HTTP {response.status_code}: {err_msg}",
                    status_code=response.status_code,
                    url=url,
                    response_text=response.text[:1000] if response.text else "",
                )

            if response.status_code == 204 or not response.content:
                return {}

            try:
                parsed = response.json()
            except ValueError as exc:
                raise BigIQAPIError(
                    f"Invalid JSON response from '{self.config.display_host}' on {url}",
                    status_code=response.status_code,
                    url=url,
                    response_text=response.text[:500] if response.text else "",
                ) from exc

            return parsed if isinstance(parsed, dict) else {"items": parsed}

        raise BigIQConnectionError(f"Request {method.upper()} {url} exhausted retries")

    def _backoff_delay(self, attempt: int) -> float:
        return self.config.retry_backoff * (2**attempt) + random.uniform(0.0, 0.5)

    def get(
        self,
        path_or_url: str,
        *,
        params: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Perform an authenticated HTTP GET request."""
        return self.request("GET", path_or_url, params=params)

    # -----------------------------------------------------------------------
    # Device Info, Fast Counting, and Pagination
    # -----------------------------------------------------------------------

    def get_device_info(self) -> BigIQDeviceInfo:
        """Query BIG-IQ hostname, version, and build metadata."""
        try:
            data = self.get(ENDPOINT_DEVICE_INFO)
            return BigIQDeviceInfo.from_api(data, host=self.config.display_host)
        except BigIQAPIError as primary_exc:
            logger.debug(
                "Primary device-info endpoint failed on %s (%s); trying %s",
                self.config.display_host,
                primary_exc,
                ENDPOINT_SYS_VERSION_FALLBACK,
            )
            data = self.get(ENDPOINT_SYS_VERSION_FALLBACK)
            return BigIQDeviceInfo.from_api(data, host=self.config.display_host)

    def get_collection_count(
        self,
        path_or_url: str,
        *,
        use_select: bool = True,
    ) -> int:
        """Fast count for a BIG-IQ collection using ?$top=1&$select=id reading totalItems."""
        params: dict[str, Any] = {"$top": 1}
        if use_select:
            params["$select"] = "id"

        try:
            data = self.get(path_or_url, params=params)
        except BigIQAPIError as exc:
            if use_select and exc.status_code == 400:
                logger.debug(
                    "Endpoint %s rejected $select=id (HTTP 400); retrying count with $top=1 only",
                    path_or_url,
                )
                data = self.get(path_or_url, params={"$top": 1})
            else:
                raise

        total_items = data.get("totalItems")
        if isinstance(total_items, int) and not isinstance(total_items, bool):
            return total_items
        items = data.get("items")
        if isinstance(items, list):
            return len(items)
        return 0

    def iter_pages(
        self,
        path_or_url: str,
        *,
        page_size: Optional[int] = None,
        select: Optional[str] = None,
        filter_expr: Optional[str] = None,
    ) -> Iterator[tuple[list[dict[str, Any]], Optional[int]]]:
        """Paginate through a BIG-IQ collection yielding (page_items, total_items)."""
        eff_page_size = page_size or self.config.page_size
        base_target = rewrite_bigiq_link(path_or_url, self.base_url)

        skip = 0
        total_fetched = 0
        next_url: Optional[str] = None
        visited_urls: set[str] = set()
        active_select = select

        while True:
            if next_url is not None:
                request_url = next_url
                params: Optional[dict[str, Any]] = None
            else:
                request_url = base_target
                params = {"$top": eff_page_size, "$skip": skip}
                if active_select:
                    params["$select"] = active_select
                if filter_expr:
                    params["$filter"] = filter_expr

            full_request_url = append_odata_params(request_url, params)
            if full_request_url in visited_urls:
                logger.warning(
                    "Pagination loop guard triggered on %s (repeated URL); stopping.",
                    full_request_url,
                )
                break
            visited_urls.add(full_request_url)

            try:
                data = self.get(request_url, params=params)
            except BigIQAPIError as exc:
                if active_select and skip == 0 and next_url is None and exc.status_code == 400:
                    logger.debug(
                        "Endpoint %s rejected $select=%s (HTTP 400); retrying without $select",
                        base_target,
                        active_select,
                    )
                    active_select = None
                    visited_urls.discard(full_request_url)
                    continue
                raise

            raw_items = data.get("items")
            page_items = (
                [item for item in raw_items if isinstance(item, dict)]
                if isinstance(raw_items, list)
                else []
            )
            raw_total = data.get("totalItems")
            total_items = (
                raw_total
                if isinstance(raw_total, int) and not isinstance(raw_total, bool)
                else None
            )

            total_fetched += len(page_items)
            yield page_items, total_items

            if len(page_items) == 0:
                break
            if total_items is not None and total_fetched >= total_items:
                break

            raw_next_link = data.get("nextLink")
            if isinstance(raw_next_link, str) and raw_next_link.strip():
                candidate_next = rewrite_bigiq_link(raw_next_link, self.base_url)
                if candidate_next in visited_urls:
                    logger.warning(
                        "nextLink repeated previously fetched URL (%s); stopping pagination.",
                        candidate_next,
                    )
                    break
                next_url = candidate_next
            else:
                if len(page_items) < eff_page_size:
                    break
                skip += eff_page_size
                next_url = None

    def get_all_items(
        self,
        path_or_url: str,
        *,
        page_size: Optional[int] = None,
        select: Optional[str] = None,
        filter_expr: Optional[str] = None,
        progress_cb: Optional[Callable[[int, Optional[int]], None]] = None,
    ) -> list[dict[str, Any]]:
        """Fetch all items across all pages of a BIG-IQ collection."""
        all_items: list[dict[str, Any]] = []
        for page_items, total_items in self.iter_pages(
            path_or_url,
            page_size=page_size,
            select=select,
            filter_expr=filter_expr,
        ):
            all_items.extend(page_items)
            if progress_cb is not None:
                progress_cb(len(all_items), total_items)
        return all_items
