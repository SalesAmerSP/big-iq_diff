"""Comprehensive unit & integration tests for bigiq_client/ against local MockBigIQServer.

Covers:
- API accuracy audit against docs/bigiq_api_spec.md (BIG-IQ 8.3.0 & 8.4.2.3)
- Auth login, optional loginProviderName, X-F5-Auth-Token, proactive & reactive 401 refresh
- Refresh token exchange (/mgmt/shared/authn/exchange) and fallback to full re-login
- Thread-safe concurrent 401 recovery across worker threads
- Multi-page OData pagination ($top/$skip and https://localhost nextLink), empty collections, $select fallback
- Transient HTTP 429 (with Retry-After) and 503 retries
- Large-scale concurrent nested rule fetching & fast counts
- Partial error resilience, snapshot save/load round-trip, UUID map & device deduplication
- Config validation, credential precedence, and SSL/security checks
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

import pytest

from bigiq_client import (
    ALL_RESOURCES,
    BigIQAPIError,
    BigIQAuthError,
    BigIQClient,
    BigIQConfig,
    BigIQConnectionError,
    BigIQFetcher,
    ENDPOINT_ADDRESS_LISTS,
    ENDPOINT_DEVICE_INFO,
    ENDPOINT_EXCHANGE,
    ENDPOINT_LOGIN,
    ENDPOINT_MANAGED_DEVICES,
    ENDPOINT_POLICIES,
    ENDPOINT_PORT_LISTS,
    ENDPOINT_RULE_LISTS,
    ENDPOINT_SYS_VERSION_FALLBACK,
    ManagedDevice,
    append_odata_params,
    counts_from_snapshot,
    deduplicate_device_keys,
    load_dotenv_file,
    load_snapshot_pair,
    resolve_credentials,
    resolve_ssl_verify,
    rewrite_bigiq_link,
    save_snapshot_pair,
)
from tests.mock_bigiq import (
    MockBigIQDataset,
    MockBigIQServer,
    build_large_scale_dataset,
    build_migration_datasets,
)


def _make_config(base_url: str, **overrides) -> BigIQConfig:
    defaults = dict(
        host=base_url,
        username="admin",
        password="secret123",
        verify_ssl=False,
        connect_timeout=5.0,
        read_timeout=10.0,
        max_retries=3,
        retry_backoff=0.05,
        workers=6,
        page_size=200,
    )
    defaults.update(overrides)
    return BigIQConfig(**defaults)


# ---------------------------------------------------------------------------
# 1. API Spec Accuracy Audit
# ---------------------------------------------------------------------------


class TestAPISpecAccuracy:
    """Verify bigiq_client endpoint constants strictly match docs/bigiq_api_spec.md."""

    def test_verified_endpoints(self) -> None:
        assert ENDPOINT_LOGIN == "/mgmt/shared/authn/login"
        assert ENDPOINT_EXCHANGE == "/mgmt/shared/authn/exchange"
        assert ENDPOINT_DEVICE_INFO == "/mgmt/shared/identified-devices/config/device-info"
        assert ENDPOINT_SYS_VERSION_FALLBACK == "/mgmt/tm/sys/version"
        assert ENDPOINT_POLICIES == "/mgmt/cm/firewall/working-config/policies"
        assert ENDPOINT_RULE_LISTS == "/mgmt/cm/firewall/working-config/rule-lists"
        assert ENDPOINT_ADDRESS_LISTS == "/mgmt/cm/firewall/working-config/address-lists"
        assert ENDPOINT_PORT_LISTS == "/mgmt/cm/firewall/working-config/port-lists"
        assert (
            ENDPOINT_MANAGED_DEVICES
            == "/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices"
        )
        assert len(ALL_RESOURCES) == 6

    def test_localhost_link_rewriting(self) -> None:
        base = "https://hxbigiq-as-1p"
        rewritten = rewrite_bigiq_link(
            "https://localhost/mgmt/cm/firewall/working-config/policies/abc/rules?$top=50&$skip=50",
            base,
        )
        assert (
            rewritten
            == "https://hxbigiq-as-1p/mgmt/cm/firewall/working-config/policies/abc/rules?$top=50&$skip=50"
        )
        assert (
            rewrite_bigiq_link("/mgmt/cm/firewall/working-config/policies", base)
            == "https://hxbigiq-as-1p/mgmt/cm/firewall/working-config/policies"
        )

    def test_odata_params_preserve_literal_dollar_and_commas(self) -> None:
        url = append_odata_params(
            "https://bigiq02-d.ashburn/mgmt/cm/firewall/working-config/policies",
            {"$top": 200, "$skip": 0, "$select": "id,name,fullPath"},
        )
        assert "$top=200" in url
        assert "$skip=0" in url
        assert "$select=id,name,fullPath" in url
        assert "%24" not in url


# ---------------------------------------------------------------------------
# 2. Authentication, Token Exchange & Mid-Pull 401 Recovery
# ---------------------------------------------------------------------------


class TestAuthenticationAndTokenLifecycle:
    def test_login_omits_login_provider_by_default_and_sends_auth_header(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(old_ds) as srv:
            cfg = _make_config(srv.base_url)
            with BigIQClient(cfg) as client:
                info = client.get_device_info()

            assert info.hostname == "hxbigiq-as-1p"
            assert info.version == "8.3.0"

            login_reqs = [r for r in srv.requests if r.path == ENDPOINT_LOGIN]
            assert len(login_reqs) == 1
            assert "loginProviderName" not in login_reqs[0].body
            assert login_reqs[0].body["username"] == "admin"

            info_reqs = [r for r in srv.requests if r.path == ENDPOINT_DEVICE_INFO]
            assert len(info_reqs) == 1
            assert info_reqs[0].headers.get("X-F5-Auth-Token", "").startswith("tok-hxbigiq-as-1p-")

    def test_login_includes_explicit_login_provider(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(old_ds, expected_login_provider="corp-ad-ldap") as srv:
            cfg = _make_config(srv.base_url, login_provider="corp-ad-ldap")
            with BigIQClient(cfg) as client:
                client.login()
            login_reqs = [r for r in srv.requests if r.path == ENDPOINT_LOGIN]
            assert login_reqs[0].body["loginProviderName"] == "corp-ad-ldap"

    def test_login_invalid_provider_and_bad_password_give_clean_auth_error(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(old_ds) as srv:
            bad_prov_cfg = _make_config(srv.base_url, login_provider="nonexistent-ldap")
            with BigIQClient(bad_prov_cfg) as client:
                with pytest.raises(BigIQAuthError) as exc_info:
                    client.login()
                assert "loginProviderName" in str(exc_info.value)

            bad_pw_cfg = _make_config(srv.base_url, password="wrong-password")
            with BigIQClient(bad_pw_cfg) as client:
                with pytest.raises(BigIQAuthError) as exc_info:
                    client.login()
                assert "401" in str(exc_info.value)

    def test_proactive_token_refresh_via_exchange(self) -> None:
        old_ds, _ = build_migration_datasets()
        # Short 1-second access token forces proactive refresh after brief sleep
        with MockBigIQServer(old_ds, access_token_timeout=1) as srv:
            cfg = _make_config(srv.base_url, proactive_refresh_margin=0.5)
            with BigIQClient(cfg) as client:
                client.login()
                first_token = client._access_token
                time.sleep(0.95)
                info = client.get_device_info()
                second_token = client._access_token

            assert info.version == "8.3.0"
            assert first_token != second_token
            assert srv.login_count == 1
            assert srv.exchange_count >= 1

    def test_reactive_mid_pull_401_uses_exchange_and_retries_transparently(self) -> None:
        old_ds, _ = build_migration_datasets()
        # Expire access token automatically on the 3rd authenticated request
        with MockBigIQServer(old_ds, expire_token_after_n_authed_requests=3) as srv:
            cfg = _make_config(srv.base_url, workers=1, page_size=2)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(client, workers=1, page_size=2)
                snap = fetcher.fetch_snapshot()

            assert snap.errors == []
            assert len(snap.policies) == 3
            assert len(snap.rule_lists) == 2
            assert len(snap.rules) == 9
            assert srv.login_count == 1
            assert srv.exchange_count >= 1

    def test_reactive_mid_pull_401_falls_back_to_full_relogin_when_exchange_fails(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(
            old_ds,
            expire_token_after_n_authed_requests=2,
            fail_exchange=True,
        ) as srv:
            cfg = _make_config(srv.base_url, workers=2)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(client, workers=2)
                snap = fetcher.fetch_snapshot()

            assert snap.errors == []
            assert len(snap.policies) == 3
            assert len(snap.managed_devices) == 3
            assert srv.exchange_count >= 1
            assert srv.login_count >= 2  # Initial login + transparent fallback re-login

    def test_concurrent_401_recovery_is_thread_safe_without_stampede(self) -> None:
        ds = build_large_scale_dataset(num_policies=16, rules_per_policy=3, num_rule_lists=8, rules_per_rule_list=2)
        with MockBigIQServer(ds, expire_token_after_n_authed_requests=5) as srv:
            cfg = _make_config(srv.base_url, workers=8)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(client, workers=8)
                counts = fetcher.fetch_fast_counts()

            assert counts.errors == []
            assert counts.firewall_policies == 16
            assert counts.firewall_rule_lists == 8
            assert counts.firewall_rules_in_policies == 48
            assert counts.firewall_rules_in_rule_lists == 16
            assert counts.firewall_rules_total == 64
            # Lock deduplication ensures only 1 exchange rotated the expired token
            assert srv.exchange_count == 1
            assert srv.login_count == 1


# ---------------------------------------------------------------------------
# 3. Pagination, Empty Collections, Fallbacks & Transient Retries
# ---------------------------------------------------------------------------


class TestPaginationAndRetries:
    def test_multipage_pagination_via_next_link_and_skip_without_next_link(self) -> None:
        ds = build_large_scale_dataset(num_address_lists=25, num_policies=2, rules_per_policy=1, num_rule_lists=0, num_port_lists=0, num_devices=0)

        # Case A: server emits https://localhost nextLink
        with MockBigIQServer(ds, emit_next_link=True) as srv:
            cfg = _make_config(srv.base_url, page_size=7)
            with BigIQClient(cfg) as client:
                items = client.get_all_items(ENDPOINT_ADDRESS_LISTS, page_size=7)
            assert len(items) == 25
            al_reqs = [r for r in srv.requests if r.path == ENDPOINT_ADDRESS_LISTS]
            assert len(al_reqs) == 4  # 7 + 7 + 7 + 4

        # Case B: server omits nextLink (client must advance via $skip)
        with MockBigIQServer(ds, emit_next_link=False) as srv:
            cfg = _make_config(srv.base_url, page_size=7)
            with BigIQClient(cfg) as client:
                items = client.get_all_items(ENDPOINT_ADDRESS_LISTS, page_size=7)
            assert len(items) == 25
            al_reqs = [r for r in srv.requests if r.path == ENDPOINT_ADDRESS_LISTS]
            assert len(al_reqs) == 4
            assert al_reqs[1].query["$skip"] == ["7"]
            assert al_reqs[2].query["$skip"] == ["14"]

    def test_empty_collections_and_zero_counts(self) -> None:
        empty_ds = MockBigIQDataset(hostname="empty-bigiq", version="8.4.2.3", build="0.0.1")
        with MockBigIQServer(empty_ds) as srv:
            cfg = _make_config(srv.base_url)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(client)
                counts = fetcher.fetch_fast_counts()
                snap = fetcher.fetch_snapshot()

            assert counts.errors == []
            assert counts.firewall_policies == 0
            assert counts.firewall_rule_lists == 0
            assert counts.firewall_rules_total == 0
            assert counts.firewall_rules_in_policies == 0
            assert counts.firewall_rules_in_rule_lists == 0
            assert counts.firewall_address_lists == 0
            assert counts.firewall_port_lists == 0
            assert counts.managed_devices == 0
            assert snap.rules == []

    def test_transient_429_with_retry_after_and_503_recover(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(
            old_ds,
            transient_errors={
                ENDPOINT_POLICIES: [(429, "0.05"), (503, None)],
                ENDPOINT_ADDRESS_LISTS: [(502, None)],
            },
        ) as srv:
            cfg = _make_config(srv.base_url, max_retries=4, retry_backoff=0.02)
            with BigIQClient(cfg) as client:
                policies = client.get_all_items(ENDPOINT_POLICIES)
                addr_lists = client.get_all_items(ENDPOINT_ADDRESS_LISTS)

            assert len(policies) == 3
            assert len(addr_lists) == 3
            pol_reqs = [r for r in srv.requests if r.path == ENDPOINT_POLICIES]
            assert len(pol_reqs) == 3  # 429 -> 503 -> 200

    def test_select_http_400_and_device_info_fallback(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(
            old_ds,
            device_info_status=404,
            reject_select_paths={ENDPOINT_POLICIES, ENDPOINT_PORT_LISTS},
        ) as srv:
            cfg = _make_config(srv.base_url)
            with BigIQClient(cfg) as client:
                info = client.get_device_info()
                port_count = client.get_collection_count(ENDPOINT_PORT_LISTS)
                policies = client.get_all_items(ENDPOINT_POLICIES, select="id,name")

            assert info.version == "8.3.0"
            assert port_count == 3
            assert len(policies) == 3

    def test_unreachable_host_raises_connection_error(self) -> None:
        # Port 1 on loopback refuses immediately
        cfg = _make_config(
            "http://127.0.0.1:1",
            connect_timeout=1.0,
            read_timeout=1.0,
            max_retries=0,
        )
        with BigIQClient(cfg) as client:
            with pytest.raises(BigIQConnectionError):
                client.login()


# ---------------------------------------------------------------------------
# 4. Large-Scale Concurrent Nested Rule Fetching & Partial Error Resilience
# ---------------------------------------------------------------------------


class TestLargeScaleAndResilience:
    def test_large_scale_concurrent_fast_counts_and_full_snapshot(self) -> None:
        ds = build_large_scale_dataset(
            num_policies=35,
            rules_per_policy=12,
            num_rule_lists=20,
            rules_per_rule_list=10,
            num_address_lists=45,
            num_port_lists=30,
            num_devices=15,
        )
        progress_events: list[tuple[str, int, int | None]] = []

        with MockBigIQServer(ds) as srv:
            cfg = _make_config(srv.base_url, workers=8, page_size=10)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(
                    client,
                    workers=8,
                    page_size=10,
                    progress_cb=lambda st, c, t, _d: progress_events.append((st, c, t)),
                )
                counts = fetcher.fetch_fast_counts()
                snap = fetcher.fetch_snapshot()

            # Verify fast count accuracy
            assert counts.errors == []
            assert counts.firewall_policies == 35
            assert counts.firewall_rule_lists == 20
            assert counts.firewall_rules_in_policies == 35 * 12
            assert counts.firewall_rules_in_rule_lists == 20 * 10
            assert counts.firewall_rules_total == 620
            assert counts.firewall_address_lists == 45
            assert counts.firewall_port_lists == 30
            assert counts.managed_devices == 15

            # Verify fast count used $top=1&$select=id on top-level collections
            top_al_count_reqs = [
                r
                for r in srv.requests
                if r.path == ENDPOINT_ADDRESS_LISTS and r.query.get("$top") == ["1"]
            ]
            assert len(top_al_count_reqs) == 1
            assert top_al_count_reqs[0].query.get("$select") == ["id"]

            # Verify full snapshot pulled all 620 rules with exact 1-based positions per parent
            assert snap.errors == []
            assert len(snap.policies) == 35
            assert len(snap.rule_lists) == 20
            assert len(snap.rules) == 620
            pol0_rules = [
                r for r in snap.rules if r.parent_type == "policy" and r.parent_full_path == "/Common/policy_0000"
            ]
            assert [r.position for r in pol0_rules] == list(range(1, 13))
            assert [r.name for r in pol0_rules] == [f"rule_{i:03d}" for i in range(12)]
            assert len(progress_events) > 0

    def test_partial_error_resilience_in_fast_counts_and_snapshot(self) -> None:
        old_ds, _ = build_migration_datasets()
        with MockBigIQServer(
            old_ds,
            permanent_errors={
                "/policies/old-pol-internal-2222/rules": (500, "restjavad worker failed"),
            },
        ) as srv:
            cfg = _make_config(srv.base_url, max_retries=0)
            with BigIQClient(cfg) as client:
                fetcher = BigIQFetcher(client)
                counts = fetcher.fetch_fast_counts()
                snap = fetcher.fetch_snapshot()

            # Should NOT crash; records partial error and still collects all other counts/objects
            assert len(counts.errors) == 1
            assert "internal_east_west" in counts.errors[0]
            assert counts.firewall_policies == 3
            assert counts.firewall_rules_in_policies == 4  # 3 + 1 (excluding failed 2-rule policy)
            assert counts.firewall_rules_in_rule_lists == 3

            assert len(snap.errors) == 1
            assert len(snap.policies) == 3
            assert len(snap.rules) == 7  # 9 total - 2 from failed policy

    def test_snapshot_pair_roundtrip_uuid_map_and_device_dedup(self, tmp_path: Path) -> None:
        old_ds, new_ds = build_migration_datasets()
        with MockBigIQServer(old_ds) as old_srv, MockBigIQServer(new_ds) as new_srv:
            with BigIQClient(_make_config(old_srv.base_url)) as oc:
                old_snap = BigIQFetcher(oc).fetch_snapshot(label="Old BIG-IQ")
            with BigIQClient(_make_config(new_srv.base_url)) as nc:
                new_snap = BigIQFetcher(nc).fetch_snapshot(label="New BIG-IQ")

        save_snapshot_pair(old_snap, new_snap, tmp_path)
        loaded_old, loaded_new = load_snapshot_pair(tmp_path)

        assert loaded_old.host == old_snap.host
        assert loaded_old.device_info is not None and loaded_old.device_info.version == "8.3.0"
        assert loaded_new.device_info is not None and loaded_new.device_info.version == "8.4.2.3"
        assert len(loaded_old.rules) == len(old_snap.rules) == 9
        assert len(loaded_new.rules) == len(new_snap.rules) == 10

        # Offline counts from snapshot match live counts
        offline_old_counts = counts_from_snapshot(loaded_old)
        assert offline_old_counts.from_snapshot is True
        assert offline_old_counts.firewall_policies == 3
        assert offline_old_counts.firewall_rules_in_policies == 6
        assert offline_old_counts.firewall_rules_in_rule_lists == 3
        assert offline_old_counts.firewall_rules_total == 9

        # UUID map resolves cross-object links independently per BIG-IQ
        old_umap = loaded_old.build_uuid_map()
        new_umap = loaded_new.build_uuid_map()
        assert old_umap["old-al-corp-1111"] == "/Common/corp_internal_nets"
        assert new_umap["new-al-corp-aaaa"] == "/Common/corp_internal_nets"
        assert old_umap["old-dev-uuid-1111"] == "bigip-ash-01.corp.local"
        assert new_umap["new-dev-uuid-aaaa"] == "bigip-ash-01.corp.local"

        # Duplicate hostname disambiguation
        d1 = ManagedDevice(machine_id="m1", hostname="dup.corp.local", management_address="10.0.0.1")
        d2 = ManagedDevice(machine_id="m2", hostname="dup.corp.local", management_address="10.0.0.2")
        deduped = deduplicate_device_keys([d1, d2])
        assert set(deduped.keys()) == {"dup.corp.local (10.0.0.1)", "dup.corp.local (10.0.0.2)"}


# ---------------------------------------------------------------------------
# 5. Config, Credentials, SSL & Security Checks
# ---------------------------------------------------------------------------


class TestConfigAndSecurity:
    def test_password_redacted_in_repr_and_ssl_warning(self, caplog: pytest.LogCaptureFixture, tmp_path: Path) -> None:
        cfg = BigIQConfig(host="hxbigiq-as-1p", username="admin", password="super-secret-value")
        assert "super-secret-value" not in repr(cfg)
        assert cfg.verify_ssl is True
        assert cfg.base_url == "https://hxbigiq-as-1p"

        # Custom CA bundle validation
        ca_file = tmp_path / "corp-ca.pem"
        ca_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n", encoding="utf-8")
        assert resolve_ssl_verify(ca_bundle=str(ca_file)) == str(ca_file)
        with pytest.raises(FileNotFoundError):
            resolve_ssl_verify(ca_bundle=str(tmp_path / "missing-ca.pem"))

        # Insecure mode logs warning
        with caplog.at_level(logging.WARNING):
            insecure_cfg = BigIQConfig(host="hxbigiq-as-1p", username="admin", password="pw", verify_ssl=False)
            client = BigIQClient(insecure_cfg)
            client.close()
        assert any("DISABLED" in rec.message for rec in caplog.records)

    def test_credential_precedence_and_dotenv(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        for var in [
            "BIGIQ_USERNAME",
            "BIGIQ_PASSWORD",
            "BIGIQ_LOGIN_PROVIDER",
            "BIGIQ_OLD_USERNAME",
            "BIGIQ_OLD_PASSWORD",
            "BIGIQ_OLD_LOGIN_PROVIDER",
        ]:
            monkeypatch.delenv(var, raising=False)

        env_file = tmp_path / ".env"
        env_file.write_text(
            'BIGIQ_USERNAME=shared_user\nBIGIQ_PASSWORD="shared_pass"\nBIGIQ_OLD_USERNAME=old_user\n',
            encoding="utf-8",
        )
        load_dotenv_file(env_file)

        u, p, prov = resolve_credentials(role="old", prompt=False)
        assert (u, p, prov) == ("old_user", "shared_pass", None)

        u2, p2, prov2 = resolve_credentials(
            role="old", username="cli_user", login_provider="tmos", prompt=False
        )
        assert (u2, p2, prov2) == ("cli_user", "shared_pass", "tmos")

        monkeypatch.delenv("BIGIQ_PASSWORD", raising=False)
        with pytest.raises(ValueError, match="Missing BIG-IQ password"):
            resolve_credentials(role="old", username="admin", prompt=False)
