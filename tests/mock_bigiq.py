"""Realistic local mock F5 BIG-IQ HTTP server (v8.3.0 & v8.4.2.3) for testing.

Simulates:
- POST /mgmt/shared/authn/login (with optional loginProviderName validation)
- POST /mgmt/shared/authn/exchange (5-min access token refresh via 10h refreshToken)
- X-F5-Auth-Token validation & HTTP 401 ('invalid registered claims')
- GET /mgmt/shared/identified-devices/config/device-info & /mgmt/tm/sys/version fallback
- OData $top, $skip, $select, $filter, totalItems, and https://localhost nextLink rewriting
- All 6 BIG-IQ working-config / managed-devices collections + nested /rules sub-collections
- Fault injection: transient 429/503 with Retry-After, mid-pull 401 expiry, per-endpoint errors
"""

from __future__ import annotations

import copy
import json
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit


@dataclass
class RecordedRequest:
    method: str
    path: str
    raw_query: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    body: Any = None


@dataclass
class MockBigIQDataset:
    """In-memory BIG-IQ CM inventory served by MockBigIQServer."""

    hostname: str
    version: str
    build: str
    management_address: str = "10.0.0.10"
    machine_id: str = "bigiq-machine-001"
    policies: list[dict[str, Any]] = field(default_factory=list)
    rule_lists: list[dict[str, Any]] = field(default_factory=list)
    policy_rules: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    rule_list_rules: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    address_lists: list[dict[str, Any]] = field(default_factory=list)
    port_lists: list[dict[str, Any]] = field(default_factory=list)
    managed_devices: list[dict[str, Any]] = field(default_factory=list)


class MockBigIQServer:
    """Threaded local HTTP mock BIG-IQ server with full request recording and fault injection."""

    def __init__(
        self,
        dataset: MockBigIQDataset,
        *,
        username: str = "admin",
        password: str = "secret123",
        expected_login_provider: Optional[str] = None,
        reject_invalid_login_provider: bool = True,
        access_token_timeout: int = 300,
        refresh_token_timeout: int = 36000,
        emit_next_link: bool = True,
        include_total_items: bool = True,
        device_info_status: int = 200,
        fail_exchange: bool = False,
        reject_select_paths: Optional[set[str]] = None,
        transient_errors: Optional[dict[str, list[tuple[int, Optional[str]]]]] = None,
        permanent_errors: Optional[dict[str, tuple[int, str]]] = None,
        expire_token_after_n_authed_requests: Optional[int] = None,
    ) -> None:
        self.dataset = dataset
        self.username = username
        self.password = password
        self.expected_login_provider = expected_login_provider
        self.reject_invalid_login_provider = reject_invalid_login_provider
        self.access_token_timeout = access_token_timeout
        self.refresh_token_timeout = refresh_token_timeout
        self.emit_next_link = emit_next_link
        self.include_total_items = include_total_items
        self.device_info_status = device_info_status
        self.fail_exchange = fail_exchange
        self.reject_select_paths: set[str] = set(reject_select_paths or set())
        self.transient_errors: dict[str, list[tuple[int, Optional[str]]]] = {
            k: list(v) for k, v in (transient_errors or {}).items()
        }
        self.permanent_errors: dict[str, tuple[int, str]] = dict(permanent_errors or {})
        self.expire_token_after_n_authed_requests = expire_token_after_n_authed_requests

        self._lock = threading.Lock()
        self.requests: list[RecordedRequest] = []
        self.login_count = 0
        self.exchange_count = 0
        self._token_seq = 0
        self._valid_access_tokens: set[str] = set()
        self._valid_refresh_tokens: set[str] = set()
        self._authed_request_count = 0

        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        assert self._httpd is not None, "Server not started"
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> MockBigIQServer:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Silence stdout/stderr noise during tests

            def do_GET(self) -> None:
                parent._handle_request(self, "GET")

            def do_POST(self) -> None:
                parent._handle_request(self, "POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def __enter__(self) -> MockBigIQServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()

    def revoke_all_access_tokens(self) -> None:
        """Simulate mid-pull access token expiration on the BIG-IQ server."""
        with self._lock:
            self._valid_access_tokens.clear()

    def revoke_all_refresh_tokens(self) -> None:
        """Simulate 10-hour refresh token expiration on the BIG-IQ server."""
        with self._lock:
            self._valid_refresh_tokens.clear()

    def _send_json(
        self,
        handler: BaseHTTPRequestHandler,
        status: int,
        payload: dict[str, Any],
        extra_headers: Optional[dict[str, str]] = None,
    ) -> None:
        raw = json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                handler.send_header(k, v)
        handler.end_headers()
        handler.wfile.write(raw)

    def _issue_access_token_locked(self) -> tuple[str, int]:
        self._token_seq += 1
        token = f"tok-{self.dataset.hostname}-{self._token_seq}"
        self._valid_access_tokens.add(token)
        exp_micros = int((time.time() + self.access_token_timeout) * 1_000_000)
        return token, exp_micros

    def _issue_refresh_token_locked(self) -> tuple[str, int]:
        self._token_seq += 1
        token = f"ref-{self.dataset.hostname}-{self._token_seq}"
        self._valid_refresh_tokens.add(token)
        exp_micros = int((time.time() + self.refresh_token_timeout) * 1_000_000)
        return token, exp_micros

    def _handle_request(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed = urlsplit(handler.path)
        path = parsed.path
        raw_query = parsed.query
        query = parse_qs(raw_query, keep_blank_values=True)

        body: Any = None
        content_len = int(handler.headers.get("Content-Length", "0") or "0")
        if content_len > 0:
            raw_body = handler.rfile.read(content_len)
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except ValueError:
                body = raw_body.decode("utf-8", errors="replace")

        rec = RecordedRequest(
            method=method,
            path=path,
            raw_query=raw_query,
            query=query,
            headers={k: v for k, v in handler.headers.items()},
            body=body,
        )
        with self._lock:
            self.requests.append(rec)

        # 1. Login endpoint
        if method == "POST" and path == "/mgmt/shared/authn/login":
            self._handle_login(handler, body)
            return

        # 2. Refresh token exchange endpoint
        if method == "POST" and path == "/mgmt/shared/authn/exchange":
            self._handle_exchange(handler, body)
            return

        # 3. Validate X-F5-Auth-Token on all other endpoints
        auth_token = handler.headers.get("X-F5-Auth-Token")
        with self._lock:
            is_valid = bool(auth_token and auth_token in self._valid_access_tokens)
            if is_valid and self.expire_token_after_n_authed_requests is not None:
                self._authed_request_count += 1
                if self._authed_request_count == self.expire_token_after_n_authed_requests:
                    # Expire the current token right before serving this request
                    self._valid_access_tokens.discard(auth_token)
                    is_valid = False

        if not is_valid:
            self._send_json(
                handler,
                401,
                {"code": 401, "message": "Authentication failed: invalid registered claims"},
            )
            return

        # 4. Fault injection: transient errors (consumed per match)
        transient_hit: Optional[tuple[int, Optional[str]]] = None
        with self._lock:
            for pattern, queue in self.transient_errors.items():
                if pattern in path and queue:
                    transient_hit = queue.pop(0)
                    break
        if transient_hit is not None:
            status_code, retry_after = transient_hit
            extra = {"Retry-After": retry_after} if retry_after is not None else None
            self._send_json(
                handler,
                status_code,
                {"code": status_code, "message": f"Injected transient HTTP {status_code}"},
                extra_headers=extra,
            )
            return

        # 5. Fault injection: permanent errors
        for pattern, (status_code, err_msg) in self.permanent_errors.items():
            if pattern in path:
                self._send_json(handler, status_code, {"code": status_code, "message": err_msg})
                return

        # 6. Device info endpoints
        if path == "/mgmt/shared/identified-devices/config/device-info":
            if self.device_info_status != 200:
                self._send_json(
                    handler,
                    self.device_info_status,
                    {"code": self.device_info_status, "message": "device-info unavailable"},
                )
                return
            self._send_json(
                handler,
                200,
                {
                    "hostname": self.dataset.hostname,
                    "version": self.dataset.version,
                    "build": self.dataset.build,
                    "product": "BIG-IQ",
                    "machineId": self.dataset.machine_id,
                    "managementAddress": self.dataset.management_address,
                },
            )
            return

        if path == "/mgmt/tm/sys/version":
            self._send_json(
                handler,
                200,
                {
                    "kind": "tm:sys:version:versionstats",
                    "entries": {
                        "https://localhost/mgmt/tm/sys/version/0": {
                            "nestedStats": {
                                "entries": {
                                    "Version": {"description": self.dataset.version},
                                    "Build": {"description": self.dataset.build},
                                    "Product": {"description": "BIG-IQ"},
                                }
                            }
                        }
                    },
                },
            )
            return

        # 7. Check $select rejection fault injection
        if "$select" in query:
            for pattern in self.reject_select_paths:
                if pattern in path:
                    self._send_json(
                        handler,
                        400,
                        {"code": 400, "message": "$select parameter is not supported on this endpoint"},
                    )
                    return

        # 8. Collection routing
        if path == "/mgmt/cm/firewall/working-config/policies":
            self._serve_collection(handler, path, self.dataset.policies, query)
            return
        if path == "/mgmt/cm/firewall/working-config/rule-lists":
            self._serve_collection(handler, path, self.dataset.rule_lists, query)
            return
        if path == "/mgmt/cm/firewall/working-config/address-lists":
            self._serve_collection(handler, path, self.dataset.address_lists, query)
            return
        if path == "/mgmt/cm/firewall/working-config/port-lists":
            self._serve_collection(handler, path, self.dataset.port_lists, query)
            return
        if path == "/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices":
            self._serve_collection(handler, path, self.dataset.managed_devices, query)
            return

        # Nested policy rules: /mgmt/cm/firewall/working-config/policies/{id}/rules
        if path.startswith("/mgmt/cm/firewall/working-config/policies/") and path.endswith("/rules"):
            parts = path.strip("/").split("/")
            # mgmt / cm / firewall / working-config / policies / {id} / rules
            if len(parts) == 7:
                policy_id = parts[5]
                if policy_id in self.dataset.policy_rules:
                    self._serve_collection(handler, path, self.dataset.policy_rules[policy_id], query)
                    return

        # Nested rule-list rules: /mgmt/cm/firewall/working-config/rule-lists/{id}/rules
        if path.startswith("/mgmt/cm/firewall/working-config/rule-lists/") and path.endswith("/rules"):
            parts = path.strip("/").split("/")
            if len(parts) == 7:
                rl_id = parts[5]
                if rl_id in self.dataset.rule_list_rules:
                    self._serve_collection(handler, path, self.dataset.rule_list_rules[rl_id], query)
                    return

        self._send_json(handler, 404, {"code": 404, "message": f"Not found: {path}"})

    def _handle_login(self, handler: BaseHTTPRequestHandler, body: Any) -> None:
        if not isinstance(body, dict):
            self._send_json(handler, 400, {"code": 400, "message": "Invalid login payload"})
            return

        user = body.get("username")
        pw = body.get("password")
        provider = body.get("loginProviderName")

        if self.reject_invalid_login_provider:
            if self.expected_login_provider is None and provider is not None:
                if provider not in {"local", "tmos"}:
                    self._send_json(
                        handler,
                        400,
                        {"code": 400, "message": f"loginProviderName is invalid: {provider}"},
                    )
                    return
            elif self.expected_login_provider is not None and provider != self.expected_login_provider:
                self._send_json(
                    handler,
                    400,
                    {"code": 400, "message": f"loginProviderName is invalid: {provider}"},
                )
                return

        if user != self.username or pw != self.password:
            self._send_json(handler, 401, {"code": 401, "message": "Authentication failed."})
            return

        with self._lock:
            self.login_count += 1
            access_tok, access_exp = self._issue_access_token_locked()
            refresh_tok, refresh_exp = self._issue_refresh_token_locked()

        self._send_json(
            handler,
            200,
            {
                "username": user,
                "loginReference": {
                    "link": f"https://localhost/mgmt/shared/authn/providers/local/{user}"
                },
                "token": {
                    "token": access_tok,
                    "type": "Bearer",
                    "expirationMicros": access_exp,
                    "timeout": self.access_token_timeout,
                    "address": "127.0.0.1",
                },
                "refreshToken": {
                    "token": refresh_tok,
                    "type": "REFRESH",
                    "expirationMicros": refresh_exp,
                    "timeout": self.refresh_token_timeout,
                    "address": "127.0.0.1",
                },
            },
        )

    def _handle_exchange(self, handler: BaseHTTPRequestHandler, body: Any) -> None:
        with self._lock:
            self.exchange_count += 1
        if self.fail_exchange or not isinstance(body, dict):
            self._send_json(handler, 401, {"code": 401, "message": "Refresh token expired or invalid"})
            return

        ref_obj = body.get("refreshToken")
        ref_tok = ref_obj.get("token") if isinstance(ref_obj, dict) else None

        with self._lock:
            if not ref_tok or ref_tok not in self._valid_refresh_tokens:
                self._send_json(handler, 401, {"code": 401, "message": "Refresh token invalid"})
                return
            access_tok, access_exp = self._issue_access_token_locked()

        self._send_json(
            handler,
            200,
            {
                "token": {
                    "token": access_tok,
                    "type": "Bearer",
                    "expirationMicros": access_exp,
                    "timeout": self.access_token_timeout,
                    "address": "127.0.0.1",
                }
            },
        )

    def _serve_collection(
        self,
        handler: BaseHTTPRequestHandler,
        path: str,
        items: list[dict[str, Any]],
        query: dict[str, list[str]],
    ) -> None:
        # Optional simple $filter support: field eq 'value'
        filtered = list(items)
        if "$filter" in query and query["$filter"]:
            expr = query["$filter"][0].strip()
            if " eq " in expr:
                lhs, rhs = expr.split(" eq ", 1)
                field_name = lhs.strip()
                expected = rhs.strip().strip("'\"")
                filtered = [x for x in filtered if str(x.get(field_name, "")) == expected]

        total = len(filtered)
        top = int(query["$top"][0]) if "$top" in query and query["$top"] else total or 200
        skip = int(query["$skip"][0]) if "$skip" in query and query["$skip"] else 0

        page = copy.deepcopy(filtered[skip : skip + top])

        # Optional $select projection
        select_str = query["$select"][0] if "$select" in query and query["$select"] else None
        if select_str:
            fields = {f.strip() for f in select_str.split(",") if f.strip()}
            page = [{k: v for k, v in item.items() if k in fields} for item in page]

        envelope: dict[str, Any] = {
            "kind": "cm:firewall:collectionstate",
            "selfLink": f"https://localhost{path}?$top={top}&$skip={skip}",
            "currentItemCount": len(page),
            "itemsPerPage": top,
            "pageIndex": (skip // max(1, top)) + 1,
            "startIndex": skip + 1 if page else 0,
            "items": page,
        }
        if self.include_total_items:
            envelope["totalItems"] = total
            envelope["totalPages"] = (total + max(1, top) - 1) // max(1, top) if total else 0

        next_skip = skip + top
        if self.emit_next_link and next_skip < total:
            next_qs = f"$top={top}&$skip={next_skip}"
            if select_str:
                next_qs += f"&$select={select_str}"
            envelope["nextLink"] = f"https://localhost{path}?{next_qs}"

        self._send_json(handler, 200, envelope)


# ---------------------------------------------------------------------------
# Realistic Paired Migration Datasets: Old BIG-IQ 8.3.0 vs New BIG-IQ 8.4.2.3
# ---------------------------------------------------------------------------


def build_migration_datasets() -> tuple[MockBigIQDataset, MockBigIQDataset]:
    """Build realistic paired Old (8.3.0) and New (8.4.2.3) BIG-IQ datasets.

    Covers:
    - Cross-BIG-IQ UUID / selfLink / machineId / generation / lastUpdateMicros differences
    - 8.3.0 vs 8.4.2.3 schema drift (extra empty default keys, scalar vs object addresses/ports)
    - Identical objects, modified objects, missing-on-new, missing-on-old across all 6 types
    - Rule-list references inside policies resolved by UUID -> fullPath
    - Rule ordering changes (swapped positions inside a policy)
    - Nested policy rules and rule-list rules
    """
    # --- Address-Lists ---
    old_addr_lists = [
        {
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "old-al-corp-1111",
            "name": "corp_internal_nets",
            "partition": "Common",
            "fullPath": "/Common/corp_internal_nets",
            "description": "Internal RFC1918 subnets",
            "addresses": ["10.0.0.0/8", "172.16.0.0/12"],
            "addressRanges": [{"start": "192.168.100.1", "end": "192.168.100.50"}],
            "addressListReferences": [],
            "generation": 3,
            "lastUpdateMicros": 1700000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-corp-1111",
        },
        {
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "old-al-dmz-2222",
            "name": "dmz_servers",
            "partition": "Common",
            "fullPath": "/Common/dmz_servers",
            "description": "DMZ web servers",
            "addresses": ["198.51.100.10", "198.51.100.11"],
            "addressListReferences": [
                {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-corp-1111"}
            ],
            "generation": 5,
            "lastUpdateMicros": 1700000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-dmz-2222",
        },
        {
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "old-al-legacy-3333",
            "name": "legacy_partner_vpn",
            "partition": "Common",
            "fullPath": "/Common/legacy_partner_vpn",
            "description": "Only on Old BIG-IQ",
            "addresses": ["203.0.113.0/24"],
            "generation": 1,
            "lastUpdateMicros": 1700000002000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-legacy-3333",
        },
    ]

    new_addr_lists = [
        {
            # Semantically IDENTICAL to old-al-corp-1111 despite different UUID, order,
            # object-wrapped addresses, and 8.4.2.3 empty default fields!
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "new-al-corp-aaaa",
            "name": "corp_internal_nets",
            "partition": "Common",
            "fullPath": "/Common/corp_internal_nets",
            "description": "Internal RFC1918 subnets",
            "addresses": [{"address": "172.16.0.0/12"}, {"address": "10.0.0.0/8"}],
            "addressRanges": [{"start": "192.168.100.1", "end": "192.168.100.50"}],
            "addressListReferences": [],
            "fqdns": [],
            "geo": [],
            "subPath": "",
            "generation": 9,
            "lastUpdateMicros": 1720000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-corp-aaaa",
        },
        {
            # MODIFIED: added 198.51.100.12
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "new-al-dmz-bbbb",
            "name": "dmz_servers",
            "partition": "Common",
            "fullPath": "/Common/dmz_servers",
            "description": "DMZ web servers",
            "addresses": ["198.51.100.10", "198.51.100.11", "198.51.100.12"],
            "addressListReferences": [
                {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-corp-aaaa"}
            ],
            "generation": 12,
            "lastUpdateMicros": 1720000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-dmz-bbbb",
        },
        {
            # Only on New BIG-IQ (missing on Old)
            "kind": "cm:firewall:working-config:address-lists:addressliststate",
            "id": "new-al-ashburn-cccc",
            "name": "ashburn_cloud_egress",
            "partition": "Common",
            "fullPath": "/Common/ashburn_cloud_egress",
            "description": "Only on New BIG-IQ",
            "addresses": ["192.0.2.0/24"],
            "generation": 1,
            "lastUpdateMicros": 1720000002000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-ashburn-cccc",
        },
    ]

    # --- Port-Lists ---
    old_port_lists = [
        {
            "kind": "cm:firewall:working-config:port-lists:portliststate",
            "id": "old-pl-web-1111",
            "name": "web_ports",
            "partition": "Common",
            "fullPath": "/Common/web_ports",
            "description": "Standard web ports",
            "ports": ["80", "443"],
            "portRanges": [{"start": 8080, "end": 8090}],
            "generation": 2,
            "lastUpdateMicros": 1700000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/old-pl-web-1111",
        },
        {
            "kind": "cm:firewall:working-config:port-lists:portliststate",
            "id": "old-pl-db-2222",
            "name": "db_ports",
            "partition": "Common",
            "fullPath": "/Common/db_ports",
            "description": "Database ports",
            "ports": ["5432"],
            "generation": 1,
            "lastUpdateMicros": 1700000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/old-pl-db-2222",
        },
        {
            "kind": "cm:firewall:working-config:port-lists:portliststate",
            "id": "old-pl-telnet-3333",
            "name": "legacy_telnet_ports",
            "partition": "Common",
            "fullPath": "/Common/legacy_telnet_ports",
            "description": "Deprecated",
            "ports": ["23"],
            "generation": 1,
            "lastUpdateMicros": 1700000002000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/old-pl-telnet-3333",
        },
    ]

    new_port_lists = [
        {
            # Semantically IDENTICAL to old-pl-web-1111 (reordered, object/int ports, empty portListReferences)
            "kind": "cm:firewall:working-config:port-lists:portliststate",
            "id": "new-pl-web-aaaa",
            "name": "web_ports",
            "partition": "Common",
            "fullPath": "/Common/web_ports",
            "description": "Standard web ports",
            "ports": [{"port": 443}, "80"],
            "portRanges": [{"start": 8080, "end": 8090}],
            "portListReferences": [],
            "generation": 8,
            "lastUpdateMicros": 1720000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/new-pl-web-aaaa",
        },
        {
            # MODIFIED: added port 3306
            "kind": "cm:firewall:working-config:port-lists:portliststate",
            "id": "new-pl-db-bbbb",
            "name": "db_ports",
            "partition": "Common",
            "fullPath": "/Common/db_ports",
            "description": "Database ports",
            "ports": ["5432", "3306"],
            "generation": 4,
            "lastUpdateMicros": 1720000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/new-pl-db-bbbb",
        },
    ]

    # --- Rule-Lists ---
    old_rule_lists = [
        {
            "kind": "cm:firewall:working-config:rule-lists:ruleliststate",
            "id": "old-rl-web-1111",
            "name": "allow_web_tiers",
            "partition": "Common",
            "fullPath": "/Common/allow_web_tiers",
            "description": "Reusable HTTP/HTTPS allow rules",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/old-rl-web-1111/rules",
                "isSubcollection": True,
            },
            "generation": 2,
            "lastUpdateMicros": 1700000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/old-rl-web-1111",
        },
        {
            "kind": "cm:firewall:working-config:rule-lists:ruleliststate",
            "id": "old-rl-oldonly-2222",
            "name": "legacy_admin_rules",
            "partition": "Common",
            "fullPath": "/Common/legacy_admin_rules",
            "description": "Old-only rule-list",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/old-rl-oldonly-2222/rules",
                "isSubcollection": True,
            },
            "generation": 1,
            "lastUpdateMicros": 1700000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/old-rl-oldonly-2222",
        },
    ]

    new_rule_lists = [
        {
            # Identical semantically
            "kind": "cm:firewall:working-config:rule-lists:ruleliststate",
            "id": "new-rl-web-aaaa",
            "name": "allow_web_tiers",
            "partition": "Common",
            "fullPath": "/Common/allow_web_tiers",
            "description": "Reusable HTTP/HTTPS allow rules",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/new-rl-web-aaaa/rules",
                "isSubcollection": True,
            },
            "generation": 7,
            "lastUpdateMicros": 1720000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/new-rl-web-aaaa",
        },
        {
            # New-only rule-list
            "kind": "cm:firewall:working-config:rule-lists:ruleliststate",
            "id": "new-rl-newonly-bbbb",
            "name": "ashburn_zero_trust",
            "partition": "Common",
            "fullPath": "/Common/ashburn_zero_trust",
            "description": "New-only rule-list",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/new-rl-newonly-bbbb/rules",
                "isSubcollection": True,
            },
            "generation": 1,
            "lastUpdateMicros": 1720000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/new-rl-newonly-bbbb",
        },
    ]

    # --- Policies ---
    old_policies = [
        {
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "old-pol-perim-1111",
            "name": "corp_perimeter_policy",
            "partition": "Common",
            "fullPath": "/Common/corp_perimeter_policy",
            "description": "Perimeter AFM policy",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-perim-1111/rules",
                "isSubcollection": True,
            },
            "generation": 4,
            "lastUpdateMicros": 1700000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-perim-1111",
        },
        {
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "old-pol-internal-2222",
            "name": "internal_east_west",
            "partition": "Common",
            "fullPath": "/Common/internal_east_west",
            "description": "Internal policy v1",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-internal-2222/rules",
                "isSubcollection": True,
            },
            "generation": 2,
            "lastUpdateMicros": 1700000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-internal-2222",
        },
        {
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "old-pol-decomm-3333",
            "name": "decommissioned_dc_policy",
            "partition": "Common",
            "fullPath": "/Common/decommissioned_dc_policy",
            "description": "Missing on New",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-decomm-3333/rules",
                "isSubcollection": True,
            },
            "generation": 1,
            "lastUpdateMicros": 1700000002000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-decomm-3333",
        },
    ]

    new_policies = [
        {
            # Semantically IDENTICAL to old-pol-perim-1111
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "new-pol-perim-aaaa",
            "name": "corp_perimeter_policy",
            "partition": "Common",
            "fullPath": "/Common/corp_perimeter_policy",
            "description": "Perimeter AFM policy",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-perim-aaaa/rules",
                "isSubcollection": True,
            },
            "subPath": "",
            "generation": 11,
            "lastUpdateMicros": 1720000000000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-perim-aaaa",
        },
        {
            # MODIFIED description
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "new-pol-internal-bbbb",
            "name": "internal_east_west",
            "partition": "Common",
            "fullPath": "/Common/internal_east_west",
            "description": "Internal policy v2 (Ashburn updated)",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-internal-bbbb/rules",
                "isSubcollection": True,
            },
            "generation": 5,
            "lastUpdateMicros": 1720000001000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-internal-bbbb",
        },
        {
            # Only on New (Missing on Old)
            "kind": "cm:firewall:working-config:policies:policystate",
            "id": "new-pol-ashburn-cccc",
            "name": "ashburn_edge_policy",
            "partition": "Common",
            "fullPath": "/Common/ashburn_edge_policy",
            "description": "New DC edge policy",
            "rulesReference": {
                "link": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-ashburn-cccc/rules",
                "isSubcollection": True,
            },
            "generation": 1,
            "lastUpdateMicros": 1720000002000000,
            "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-ashburn-cccc",
        },
    ]

    # --- Nested Policy Rules ---
    old_policy_rules = {
        "old-pol-perim-1111": [
            {
                # Identical rule (UUID references differ between old/new -> must normalize!)
                "id": "old-r-101",
                "name": "allow_https_dmz",
                "description": "Permit TLS to DMZ",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "log": True,
                "source": {
                    "addresses": [{"address": "10.0.0.0/8"}],
                    "addressListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-corp-1111"}
                    ],
                },
                "destination": {
                    "addressListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/old-al-dmz-2222"}
                    ],
                    "ports": [{"port": "443"}],
                    "portListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/port-lists/old-pl-web-1111"}
                    ],
                },
                "generation": 1,
                "lastUpdateMicros": 1700000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-perim-1111/rules/old-r-101",
            },
            {
                # Identical rule-list reference entry (different rule-list UUID!)
                "id": "old-r-102",
                "name": "web_tier_ref",
                "order": 2,
                "status": "enabled",
                "ruleListReference": {
                    "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/old-rl-web-1111"
                },
                "generation": 1,
                "lastUpdateMicros": 1700000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-perim-1111/rules/old-r-102",
            },
            {
                # Attribute MODIFIED on New (action accept -> drop, log False -> True)
                "id": "old-r-103",
                "name": "block_ssh_external",
                "description": "Deny external SSH",
                "order": 3,
                "action": "reject",
                "status": "enabled",
                "ipProtocol": "tcp",
                "log": False,
                "destination": {"ports": [{"port": "22"}]},
                "generation": 1,
                "lastUpdateMicros": 1700000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/old-pol-perim-1111/rules/old-r-103",
            },
        ],
        "old-pol-internal-2222": [
            # Order swapped on New! rule_alpha is pos 1 on Old, pos 2 on New; rule_beta is pos 2 on Old, pos 1 on New
            {
                "id": "old-r-201",
                "name": "rule_alpha",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "8443"}]},
                "generation": 1,
                "lastUpdateMicros": 1700000000000000,
            },
            {
                "id": "old-r-202",
                "name": "rule_beta",
                "order": 2,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "udp",
                "destination": {"ports": [{"port": "53"}]},
                "generation": 1,
                "lastUpdateMicros": 1700000000000000,
            },
        ],
        "old-pol-decomm-3333": [
            # Missing on New (parent policy also missing on New)
            {
                "id": "old-r-301",
                "name": "legacy_drop_all",
                "order": 1,
                "action": "drop",
                "status": "enabled",
                "ipProtocol": "any",
            },
        ],
    }

    new_policy_rules = {
        "new-pol-perim-aaaa": [
            {
                # Semantically IDENTICAL to old-r-101!
                "id": "new-r-aaa",
                "name": "allow_https_dmz",
                "description": "Permit TLS to DMZ",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "log": True,
                "source": {
                    "addresses": ["10.0.0.0/8"],
                    "addressRanges": [],
                    "addressListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-corp-aaaa"}
                    ],
                    "geo": [],
                    "fqdns": [],
                },
                "destination": {
                    "addressListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/new-al-dmz-bbbb"}
                    ],
                    "ports": [443],
                    "portListReferences": [
                        {"link": "https://localhost/mgmt/cm/firewall/working-config/port-lists/new-pl-web-aaaa"}
                    ],
                },
                "icmp": [],
                "generation": 5,
                "lastUpdateMicros": 1720000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-perim-aaaa/rules/new-r-aaa",
            },
            {
                # Semantically IDENTICAL rule-list reference entry!
                "id": "new-r-bbb",
                "name": "web_tier_ref",
                "order": 2,
                "status": "enabled",
                "ruleListReference": {
                    "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/new-rl-web-aaaa"
                },
                "generation": 4,
                "lastUpdateMicros": 1720000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-perim-aaaa/rules/new-r-bbb",
            },
            {
                # Attribute MODIFIED: action reject -> drop, log False -> True
                "id": "new-r-ccc",
                "name": "block_ssh_external",
                "description": "Deny external SSH",
                "order": 3,
                "action": "drop",
                "status": "enabled",
                "ipProtocol": "tcp",
                "log": True,
                "destination": {"ports": [{"port": "22"}]},
                "generation": 3,
                "lastUpdateMicros": 1720000000000000,
                "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/new-pol-perim-aaaa/rules/new-r-ccc",
            },
        ],
        "new-pol-internal-bbbb": [
            # SWAPPED ORDER: rule_beta is now pos 1, rule_alpha is now pos 2!
            {
                "id": "new-r-202",
                "name": "rule_beta",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "udp",
                "destination": {"ports": [{"port": "53"}]},
                "generation": 2,
                "lastUpdateMicros": 1720000000000000,
            },
            {
                "id": "new-r-201",
                "name": "rule_alpha",
                "order": 2,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "8443"}]},
                "generation": 2,
                "lastUpdateMicros": 1720000000000000,
            },
        ],
        "new-pol-ashburn-cccc": [
            # Missing on Old
            {
                "id": "new-r-301",
                "name": "ashburn_allow_edge",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "443"}]},
            },
        ],
    }

    # --- Nested Rule-List Rules ---
    old_rule_list_rules = {
        "old-rl-web-1111": [
            {
                "id": "old-rlr-1",
                "name": "allow_http",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "80"}]},
            },
            {
                "id": "old-rlr-2",
                "name": "allow_https",
                "order": 2,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "443"}]},
            },
        ],
        "old-rl-oldonly-2222": [
            {
                "id": "old-rlr-3",
                "name": "legacy_rdp",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "3389"}]},
            },
        ],
    }

    new_rule_list_rules = {
        "new-rl-web-aaaa": [
            {
                "id": "new-rlr-1",
                "name": "allow_http",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "80"}]},
            },
            {
                "id": "new-rlr-2",
                "name": "allow_https",
                "order": 2,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "443"}]},
            },
        ],
        "new-rl-newonly-bbbb": [
            {
                "id": "new-rlr-3",
                "name": "zt_allow_mtls",
                "order": 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "tcp",
                "destination": {"ports": [{"port": "8443"}]},
            },
            {
                "id": "new-rlr-4",
                "name": "zt_deny_all",
                "order": 2,
                "action": "drop",
                "status": "enabled",
                "ipProtocol": "any",
            },
        ],
    }

    # --- Managed Devices ---
    old_devices = [
        {
            # Semantically IDENTICAL despite completely different machineId/uuid/trustDomainGuid/timestamps
            "address": "10.1.10.21",
            "managementAddress": "10.1.10.21",
            "hostname": "bigip-ash-01.corp.local",
            "version": "17.1.1.3",
            "build": "0.0.5",
            "product": "BIG-IP",
            "edition": "Point Release 3",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-ash-01.corp.local",
            "machineId": "old-dev-uuid-1111",
            "uuid": "old-dev-uuid-1111",
            "trustDomainGuid": "old-trust-1111",
            "groupName": "cm-bigip-allBigIpDevices",
            "configSyncState": "In Sync",
            "generation": 12,
            "lastUpdateMicros": 1700000000000000,
            "selfLink": "https://localhost/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices/old-dev-uuid-1111",
        },
        {
            # MODIFIED on New: upgraded BIG-IP version 15.1.8 -> 17.1.1.3
            "address": "10.1.10.22",
            "managementAddress": "10.1.10.22",
            "hostname": "bigip-ash-02.corp.local",
            "version": "15.1.8",
            "build": "0.0.7",
            "product": "BIG-IP",
            "edition": "Final",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-ash-02.corp.local",
            "machineId": "old-dev-uuid-2222",
            "uuid": "old-dev-uuid-2222",
            "trustDomainGuid": "old-trust-2222",
            "groupName": "cm-bigip-allBigIpDevices",
            "generation": 8,
            "lastUpdateMicros": 1700000001000000,
            "selfLink": "https://localhost/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices/old-dev-uuid-2222",
        },
        {
            # Missing on New (old DC BIG-IP)
            "address": "10.9.9.99",
            "managementAddress": "10.9.9.99",
            "hostname": "bigip-legacy-01.corp.local",
            "version": "15.1.8",
            "build": "0.0.7",
            "product": "BIG-IP",
            "edition": "Final",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-legacy-01.corp.local",
            "machineId": "old-dev-uuid-3333",
            "uuid": "old-dev-uuid-3333",
            "groupName": "cm-bigip-allBigIpDevices",
            "generation": 3,
            "lastUpdateMicros": 1700000002000000,
        },
    ]

    new_devices = [
        {
            # Semantically IDENTICAL to old-dev-uuid-1111
            "address": "10.1.10.21",
            "managementAddress": "10.1.10.21",
            "hostname": "bigip-ash-01.corp.local",
            "version": "17.1.1.3",
            "build": "0.0.5",
            "product": "BIG-IP",
            "edition": "Point Release 3",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-ash-01.corp.local",
            "machineId": "new-dev-uuid-aaaa",
            "uuid": "new-dev-uuid-aaaa",
            "trustDomainGuid": "new-trust-aaaa",
            "groupName": "cm-bigip-allBigIpDevices",
            "configSyncState": "Changes Pending",
            "errors": [],
            "generation": 29,
            "lastUpdateMicros": 1720000000000000,
            "selfLink": "https://localhost/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices/new-dev-uuid-aaaa",
        },
        {
            # MODIFIED version & build & edition
            "address": "10.1.10.22",
            "managementAddress": "10.1.10.22",
            "hostname": "bigip-ash-02.corp.local",
            "version": "17.1.1.3",
            "build": "0.0.5",
            "product": "BIG-IP",
            "edition": "Point Release 3",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-ash-02.corp.local",
            "machineId": "new-dev-uuid-bbbb",
            "uuid": "new-dev-uuid-bbbb",
            "trustDomainGuid": "new-trust-bbbb",
            "groupName": "cm-bigip-allBigIpDevices",
            "generation": 4,
            "lastUpdateMicros": 1720000001000000,
            "selfLink": "https://localhost/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices/new-dev-uuid-bbbb",
        },
        {
            # Missing on Old (newly added BIG-IP on New BIG-IQ)
            "address": "10.2.20.50",
            "managementAddress": "10.2.20.50",
            "hostname": "bigip-ash-03.corp.local",
            "version": "17.1.1.3",
            "build": "0.0.5",
            "product": "BIG-IP",
            "edition": "Point Release 3",
            "state": "ACTIVE",
            "mcpDeviceName": "/Common/bigip-ash-03.corp.local",
            "machineId": "new-dev-uuid-cccc",
            "uuid": "new-dev-uuid-cccc",
            "groupName": "cm-bigip-allBigIpDevices",
            "generation": 1,
            "lastUpdateMicros": 1720000002000000,
        },
    ]

    old_ds = MockBigIQDataset(
        hostname="hxbigiq-as-1p",
        version="8.3.0",
        build="0.0.1234",
        management_address="10.0.1.10",
        machine_id="bigiq-old-machine-830",
        policies=old_policies,
        rule_lists=old_rule_lists,
        policy_rules=old_policy_rules,
        rule_list_rules=old_rule_list_rules,
        address_lists=old_addr_lists,
        port_lists=old_port_lists,
        managed_devices=old_devices,
    )

    new_ds = MockBigIQDataset(
        hostname="bigiq02-d.ashburn",
        version="8.4.2.3",
        build="0.0.5678",
        management_address="10.0.2.10",
        machine_id="bigiq-new-machine-8423",
        policies=new_policies,
        rule_lists=new_rule_lists,
        policy_rules=new_policy_rules,
        rule_list_rules=new_rule_list_rules,
        address_lists=new_addr_lists,
        port_lists=new_port_lists,
        managed_devices=new_devices,
    )

    return old_ds, new_ds


def build_large_scale_dataset(
    *,
    num_policies: int = 35,
    rules_per_policy: int = 12,
    num_rule_lists: int = 20,
    rules_per_rule_list: int = 10,
    num_address_lists: int = 45,
    num_port_lists: int = 30,
    num_devices: int = 15,
) -> MockBigIQDataset:
    """Build a large multi-page BIG-IQ dataset for concurrency and pagination stress testing."""
    policies: list[dict[str, Any]] = []
    policy_rules: dict[str, list[dict[str, Any]]] = {}
    for i in range(num_policies):
        pid = f"pol-uuid-{i:04d}"
        policies.append(
            {
                "id": pid,
                "name": f"policy_{i:04d}",
                "partition": "Common",
                "fullPath": f"/Common/policy_{i:04d}",
                "description": f"Scale policy {i}",
                "rulesReference": {
                    "link": f"https://localhost/mgmt/cm/firewall/working-config/policies/{pid}/rules",
                    "isSubcollection": True,
                },
            }
        )
        policy_rules[pid] = [
            {
                "id": f"pr-{i:04d}-{r:03d}",
                "name": f"rule_{r:03d}",
                "order": r + 1,
                "action": "accept" if r % 2 == 0 else "drop",
                "status": "enabled",
                "ipProtocol": "tcp",
            }
            for r in range(rules_per_policy)
        ]

    rule_lists: list[dict[str, Any]] = []
    rule_list_rules: dict[str, list[dict[str, Any]]] = {}
    for i in range(num_rule_lists):
        rid = f"rl-uuid-{i:04d}"
        rule_lists.append(
            {
                "id": rid,
                "name": f"rule_list_{i:04d}",
                "partition": "Common",
                "fullPath": f"/Common/rule_list_{i:04d}",
                "description": f"Scale rule-list {i}",
                "rulesReference": {
                    "link": f"https://localhost/mgmt/cm/firewall/working-config/rule-lists/{rid}/rules",
                    "isSubcollection": True,
                },
            }
        )
        rule_list_rules[rid] = [
            {
                "id": f"rlr-{i:04d}-{r:03d}",
                "name": f"rl_rule_{r:03d}",
                "order": r + 1,
                "action": "accept",
                "status": "enabled",
                "ipProtocol": "udp",
            }
            for r in range(rules_per_rule_list)
        ]

    address_lists = [
        {
            "id": f"al-uuid-{i:04d}",
            "name": f"addr_list_{i:04d}",
            "partition": "Common",
            "fullPath": f"/Common/addr_list_{i:04d}",
            "addresses": [f"10.{(i // 250) % 255}.{i % 250}.0/24"],
        }
        for i in range(num_address_lists)
    ]

    port_lists = [
        {
            "id": f"pl-uuid-{i:04d}",
            "name": f"port_list_{i:04d}",
            "partition": "Common",
            "fullPath": f"/Common/port_list_{i:04d}",
            "ports": [str(1000 + i)],
        }
        for i in range(num_port_lists)
    ]

    managed_devices = [
        {
            "machineId": f"dev-uuid-{i:04d}",
            "hostname": f"bigip-scale-{i:03d}.corp.local",
            "managementAddress": f"10.50.0.{i + 1}",
            "address": f"10.50.0.{i + 1}",
            "version": "17.1.1.3",
            "product": "BIG-IP",
            "state": "ACTIVE",
        }
        for i in range(num_devices)
    ]

    return MockBigIQDataset(
        hostname="hxbigiq-scale-test",
        version="8.3.0",
        build="0.0.9999",
        policies=policies,
        rule_lists=rule_lists,
        policy_rules=policy_rules,
        rule_list_rules=rule_list_rules,
        address_lists=address_lists,
        port_lists=port_lists,
        managed_devices=managed_devices,
    )
