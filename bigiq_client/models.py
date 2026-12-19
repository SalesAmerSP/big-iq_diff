"""Data models, verified BIG-IQ REST endpoint constants, and snapshot helpers.

All endpoints and field mappings follow docs/bigiq_api_spec.md for
F5 BIG-IQ Centralized Management v8.3.0 and v8.4.2.3.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

# ---------------------------------------------------------------------------
# Verified BIG-IQ REST API Endpoint Constants (v8.3.0 & v8.4.2.3)
# ---------------------------------------------------------------------------

ENDPOINT_LOGIN = "/mgmt/shared/authn/login"
ENDPOINT_EXCHANGE = "/mgmt/shared/authn/exchange"
ENDPOINT_LOGIN_PROVIDERS = "/mgmt/cm/system/authn/providers/login"
ENDPOINT_DEVICE_INFO = "/mgmt/shared/identified-devices/config/device-info"
ENDPOINT_SYS_VERSION_FALLBACK = "/mgmt/tm/sys/version"

ENDPOINT_POLICIES = "/mgmt/cm/firewall/working-config/policies"
ENDPOINT_RULE_LISTS = "/mgmt/cm/firewall/working-config/rule-lists"
ENDPOINT_ADDRESS_LISTS = "/mgmt/cm/firewall/working-config/address-lists"
ENDPOINT_PORT_LISTS = "/mgmt/cm/firewall/working-config/port-lists"
ENDPOINT_MANAGED_DEVICES = (
    "/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices"
)
ENDPOINT_MACHINEID_RESOLVER = "/mgmt/cm/system/machineid-resolver"

# ---------------------------------------------------------------------------
# Canonical Resource Identifiers & CLI Aliases
# ---------------------------------------------------------------------------

RESOURCE_POLICIES = "policies"
RESOURCE_RULE_LISTS = "rule_lists"
RESOURCE_RULES = "rules"
RESOURCE_ADDRESS_LISTS = "address_lists"
RESOURCE_PORT_LISTS = "port_lists"
RESOURCE_MANAGED_DEVICES = "managed_devices"

ALL_RESOURCES: tuple[str, ...] = (
    RESOURCE_POLICIES,
    RESOURCE_RULE_LISTS,
    RESOURCE_RULES,
    RESOURCE_ADDRESS_LISTS,
    RESOURCE_PORT_LISTS,
    RESOURCE_MANAGED_DEVICES,
)

RESOURCE_DISPLAY_NAMES: dict[str, str] = {
    RESOURCE_POLICIES: "Firewall Policies",
    RESOURCE_RULE_LISTS: "Firewall Rule-Lists",
    RESOURCE_RULES: "Firewall Rules",
    RESOURCE_ADDRESS_LISTS: "Firewall Address-Lists",
    RESOURCE_PORT_LISTS: "Firewall Port-Lists",
    RESOURCE_MANAGED_DEVICES: "Managed Devices",
}

_RESOURCE_ALIASES: dict[str, str] = {
    "policies": RESOURCE_POLICIES,
    "policy": RESOURCE_POLICIES,
    "firewall-policies": RESOURCE_POLICIES,
    "firewall_policies": RESOURCE_POLICIES,
    "rule_lists": RESOURCE_RULE_LISTS,
    "rule-lists": RESOURCE_RULE_LISTS,
    "rulelists": RESOURCE_RULE_LISTS,
    "rule-list": RESOURCE_RULE_LISTS,
    "firewall-rule-lists": RESOURCE_RULE_LISTS,
    "firewall_rule_lists": RESOURCE_RULE_LISTS,
    "rules": RESOURCE_RULES,
    "rule": RESOURCE_RULES,
    "firewall-rules": RESOURCE_RULES,
    "firewall_rules": RESOURCE_RULES,
    "address_lists": RESOURCE_ADDRESS_LISTS,
    "address-lists": RESOURCE_ADDRESS_LISTS,
    "addresslists": RESOURCE_ADDRESS_LISTS,
    "address-list": RESOURCE_ADDRESS_LISTS,
    "firewall-address-lists": RESOURCE_ADDRESS_LISTS,
    "firewall_address_lists": RESOURCE_ADDRESS_LISTS,
    "port_lists": RESOURCE_PORT_LISTS,
    "port-lists": RESOURCE_PORT_LISTS,
    "portlists": RESOURCE_PORT_LISTS,
    "port-list": RESOURCE_PORT_LISTS,
    "firewall-port-lists": RESOURCE_PORT_LISTS,
    "firewall_port_lists": RESOURCE_PORT_LISTS,
    "managed_devices": RESOURCE_MANAGED_DEVICES,
    "managed-devices": RESOURCE_MANAGED_DEVICES,
    "devices": RESOURCE_MANAGED_DEVICES,
    "device": RESOURCE_MANAGED_DEVICES,
}

SNAPSHOT_SCHEMA_VERSION = "1.0"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_resource_name(name: str) -> str:
    """Normalize a resource name or CLI alias to its canonical identifier."""
    cleaned = name.strip().lower()
    if cleaned in _RESOURCE_ALIASES:
        return _RESOURCE_ALIASES[cleaned]
    valid = ", ".join(ALL_RESOURCES)
    raise ValueError(f"Unknown resource type '{name}'. Valid values: {valid}")


def canonical_full_path(item: dict[str, Any]) -> str:
    """Compute canonical path key for BIG-IQ firewall working-config objects."""
    full_path = item.get("fullPath")
    if isinstance(full_path, str) and full_path.strip():
        return full_path.strip()

    name = str(item.get("name") or "").strip()
    partition = str(item.get("partition") or "").strip()
    sub_path = str(item.get("subPath") or "").strip().strip("/")

    if partition and name:
        if sub_path:
            return f"/{partition}/{sub_path}/{name}"
        return f"/{partition}/{name}"
    if name:
        return name
    return str(item.get("id") or "")


def canonical_rule_key(parent_type: str, parent_full_path: str, rule_name: str) -> str:
    """Compute canonical key for a nested firewall rule with parent context."""
    return f"{parent_type}:{parent_full_path}::{rule_name}"


def canonical_device_key(item: dict[str, Any]) -> str:
    """Compute cross-BIG-IQ-safe canonical key for a managed BIG-IP device.

    Prefers normalized hostname, falling back to managementAddress / address
    rather than BIG-IQ instance-local machineId/uuid.
    """
    hostname = str(item.get("hostname") or "").strip().lower()
    if hostname:
        return hostname
    mgmt_addr = str(item.get("managementAddress") or "").strip().lower()
    if mgmt_addr:
        return mgmt_addr
    addr = str(item.get("address") or "").strip().lower()
    if addr:
        return addr
    mcp = str(item.get("mcpDeviceName") or "").strip().lower()
    if mcp:
        return mcp
    return str(item.get("machineId") or item.get("uuid") or item.get("id") or "")


def extract_rules_link(item: dict[str, Any], parent_endpoint: str) -> str:
    """Extract nested rules sub-collection link from rulesReference or construct fallback."""
    rules_ref = item.get("rulesReference")
    if isinstance(rules_ref, dict):
        link = rules_ref.get("link")
        if isinstance(link, str) and link.strip():
            return link.strip()
    obj_id = str(item.get("id") or "").strip()
    if obj_id:
        return f"{parent_endpoint.rstrip('/')}/{obj_id}/rules"
    return ""


# ---------------------------------------------------------------------------
# Resource Models
# ---------------------------------------------------------------------------


@dataclass
class BigIQDeviceInfo:
    """Metadata describing a BIG-IQ Centralized Management instance."""

    host: str
    hostname: str = ""
    version: str = ""
    build: str = ""
    product: str = "BIG-IQ"
    machine_id: str = ""
    management_address: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_api(cls, data: dict[str, Any], host: str) -> BigIQDeviceInfo:
        """Build BigIQDeviceInfo from /mgmt/shared/identified-devices/config/device-info
        or /mgmt/tm/sys/version fallback payload.
        """
        version = str(data.get("version") or "")
        build = str(data.get("build") or "")
        product = str(data.get("product") or "BIG-IQ")
        hostname = str(data.get("hostname") or "")

        # Handle /mgmt/tm/sys/version nestedStats fallback shape if needed
        if not version and isinstance(data.get("entries"), dict):
            for entry in data["entries"].values():
                if not isinstance(entry, dict):
                    continue
                nested = entry.get("nestedStats", {}).get("entries", {})
                if isinstance(nested, dict):
                    version = str(nested.get("Version", {}).get("description") or version)
                    build = str(nested.get("Build", {}).get("description") or build)
                    product = str(nested.get("Product", {}).get("description") or product)
                    break

        return cls(
            host=host,
            hostname=hostname or host,
            version=version,
            build=build,
            product=product,
            machine_id=str(data.get("machineId") or ""),
            management_address=str(
                data.get("managementAddress") or data.get("address") or ""
            ),
            raw=dict(data),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "hostname": self.hostname,
            "version": self.version,
            "build": self.build,
            "product": self.product,
            "machine_id": self.machine_id,
            "management_address": self.management_address,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BigIQDeviceInfo:
        return cls(
            host=str(data.get("host") or ""),
            hostname=str(data.get("hostname") or ""),
            version=str(data.get("version") or ""),
            build=str(data.get("build") or ""),
            product=str(data.get("product") or "BIG-IQ"),
            machine_id=str(data.get("machine_id") or ""),
            management_address=str(data.get("management_address") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class FirewallPolicy:
    """Firewall policy from /mgmt/cm/firewall/working-config/policies."""

    id: str
    name: str
    partition: str = ""
    full_path: str = ""
    description: str = ""
    rules_link: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        return self.full_path or canonical_full_path(self.raw)

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> FirewallPolicy:
        return cls(
            id=str(item.get("id") or ""),
            name=str(item.get("name") or ""),
            partition=str(item.get("partition") or ""),
            full_path=canonical_full_path(item),
            description=str(item.get("description") or ""),
            rules_link=extract_rules_link(item, ENDPOINT_POLICIES),
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "partition": self.partition,
            "full_path": self.full_path,
            "description": self.description,
            "rules_link": self.rules_link,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallPolicy:
        return cls(
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            partition=str(data.get("partition") or ""),
            full_path=str(data.get("full_path") or ""),
            description=str(data.get("description") or ""),
            rules_link=str(data.get("rules_link") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class FirewallRuleList:
    """Firewall rule-list from /mgmt/cm/firewall/working-config/rule-lists."""

    id: str
    name: str
    partition: str = ""
    full_path: str = ""
    description: str = ""
    rules_link: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        return self.full_path or canonical_full_path(self.raw)

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> FirewallRuleList:
        return cls(
            id=str(item.get("id") or ""),
            name=str(item.get("name") or ""),
            partition=str(item.get("partition") or ""),
            full_path=canonical_full_path(item),
            description=str(item.get("description") or ""),
            rules_link=extract_rules_link(item, ENDPOINT_RULE_LISTS),
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "partition": self.partition,
            "full_path": self.full_path,
            "description": self.description,
            "rules_link": self.rules_link,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallRuleList:
        return cls(
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            partition=str(data.get("partition") or ""),
            full_path=str(data.get("full_path") or ""),
            description=str(data.get("description") or ""),
            rules_link=str(data.get("rules_link") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class FirewallRule:
    """Nested firewall rule under either a policy or a rule-list."""

    id: str
    name: str
    parent_type: str  # "policy" or "rule-list"
    parent_id: str
    parent_full_path: str
    position: int  # 1-based ordinal evaluation position within parent
    order: Optional[int] = None
    action: str = ""
    status: str = ""
    ip_protocol: str = ""
    description: str = ""
    is_rule_list_ref: bool = False
    rule_list_ref_link: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        return canonical_rule_key(self.parent_type, self.parent_full_path, self.name)

    @classmethod
    def from_api(
        cls,
        item: dict[str, Any],
        *,
        parent_type: str,
        parent_id: str,
        parent_full_path: str,
        position: int,
    ) -> FirewallRule:
        rule_list_ref = item.get("ruleListReference")
        ref_link = ""
        if isinstance(rule_list_ref, dict):
            ref_link = str(rule_list_ref.get("link") or "")

        status = str(item.get("status") or "")
        if not status and "enabled" in item:
            status = "enabled" if item.get("enabled") else "disabled"

        raw_order = item.get("order")
        order_val: Optional[int] = None
        if isinstance(raw_order, int) and not isinstance(raw_order, bool):
            order_val = raw_order
        elif isinstance(raw_order, str) and raw_order.isdigit():
            order_val = int(raw_order)

        name = str(item.get("name") or item.get("id") or f"rule_{position}")

        return cls(
            id=str(item.get("id") or ""),
            name=name,
            parent_type=parent_type,
            parent_id=parent_id,
            parent_full_path=parent_full_path,
            position=position,
            order=order_val,
            action=str(item.get("action") or ""),
            status=status,
            ip_protocol=str(item.get("ipProtocol") or ""),
            description=str(item.get("description") or ""),
            is_rule_list_ref=bool(ref_link),
            rule_list_ref_link=ref_link,
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "parent_type": self.parent_type,
            "parent_id": self.parent_id,
            "parent_full_path": self.parent_full_path,
            "position": self.position,
            "order": self.order,
            "action": self.action,
            "status": self.status,
            "ip_protocol": self.ip_protocol,
            "description": self.description,
            "is_rule_list_ref": self.is_rule_list_ref,
            "rule_list_ref_link": self.rule_list_ref_link,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallRule:
        return cls(
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            parent_type=str(data.get("parent_type") or ""),
            parent_id=str(data.get("parent_id") or ""),
            parent_full_path=str(data.get("parent_full_path") or ""),
            position=int(data.get("position") or 0),
            order=data.get("order"),
            action=str(data.get("action") or ""),
            status=str(data.get("status") or ""),
            ip_protocol=str(data.get("ip_protocol") or ""),
            description=str(data.get("description") or ""),
            is_rule_list_ref=bool(data.get("is_rule_list_ref", False)),
            rule_list_ref_link=str(data.get("rule_list_ref_link") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class FirewallAddressList:
    """Firewall address-list from /mgmt/cm/firewall/working-config/address-lists."""

    id: str
    name: str
    partition: str = ""
    full_path: str = ""
    description: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        return self.full_path or canonical_full_path(self.raw)

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> FirewallAddressList:
        return cls(
            id=str(item.get("id") or ""),
            name=str(item.get("name") or ""),
            partition=str(item.get("partition") or ""),
            full_path=canonical_full_path(item),
            description=str(item.get("description") or ""),
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "partition": self.partition,
            "full_path": self.full_path,
            "description": self.description,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallAddressList:
        return cls(
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            partition=str(data.get("partition") or ""),
            full_path=str(data.get("full_path") or ""),
            description=str(data.get("description") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class FirewallPortList:
    """Firewall port-list from /mgmt/cm/firewall/working-config/port-lists."""

    id: str
    name: str
    partition: str = ""
    full_path: str = ""
    description: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        return self.full_path or canonical_full_path(self.raw)

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> FirewallPortList:
        return cls(
            id=str(item.get("id") or ""),
            name=str(item.get("name") or ""),
            partition=str(item.get("partition") or ""),
            full_path=canonical_full_path(item),
            description=str(item.get("description") or ""),
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "partition": self.partition,
            "full_path": self.full_path,
            "description": self.description,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FirewallPortList:
        return cls(
            id=str(data.get("id") or ""),
            name=str(data.get("name") or ""),
            partition=str(data.get("partition") or ""),
            full_path=str(data.get("full_path") or ""),
            description=str(data.get("description") or ""),
            raw=dict(data.get("raw") or {}),
        )


@dataclass
class ManagedDevice:
    """Managed BIG-IP device from /mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices."""

    machine_id: str
    hostname: str = ""
    management_address: str = ""
    address: str = ""
    version: str = ""
    build: str = ""
    product: str = ""
    edition: str = ""
    state: str = ""
    mcp_device_name: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def canonical_key(self) -> str:
        if self.hostname.strip():
            return self.hostname.strip().lower()
        if self.management_address.strip():
            return self.management_address.strip().lower()
        if self.address.strip():
            return self.address.strip().lower()
        if self.mcp_device_name.strip():
            return self.mcp_device_name.strip().lower()
        return self.machine_id

    @classmethod
    def from_api(cls, item: dict[str, Any]) -> ManagedDevice:
        return cls(
            machine_id=str(
                item.get("machineId") or item.get("uuid") or item.get("id") or ""
            ),
            hostname=str(item.get("hostname") or ""),
            management_address=str(item.get("managementAddress") or ""),
            address=str(item.get("address") or ""),
            version=str(item.get("version") or ""),
            build=str(item.get("build") or ""),
            product=str(item.get("product") or ""),
            edition=str(item.get("edition") or ""),
            state=str(item.get("state") or ""),
            mcp_device_name=str(item.get("mcpDeviceName") or ""),
            raw=dict(item),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "machine_id": self.machine_id,
            "hostname": self.hostname,
            "management_address": self.management_address,
            "address": self.address,
            "version": self.version,
            "build": self.build,
            "product": self.product,
            "edition": self.edition,
            "state": self.state,
            "mcp_device_name": self.mcp_device_name,
            "raw": self.raw,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ManagedDevice:
        return cls(
            machine_id=str(data.get("machine_id") or ""),
            hostname=str(data.get("hostname") or ""),
            management_address=str(data.get("management_address") or ""),
            address=str(data.get("address") or ""),
            version=str(data.get("version") or ""),
            build=str(data.get("build") or ""),
            product=str(data.get("product") or ""),
            edition=str(data.get("edition") or ""),
            state=str(data.get("state") or ""),
            mcp_device_name=str(data.get("mcp_device_name") or ""),
            raw=dict(data.get("raw") or {}),
        )


def deduplicate_device_keys(devices: list[ManagedDevice]) -> dict[str, ManagedDevice]:
    """Index managed devices by canonical key, disambiguating duplicate hostnames with IP."""
    counts: dict[str, int] = {}
    for dev in devices:
        key = dev.canonical_key
        counts[key] = counts.get(key, 0) + 1

    indexed: dict[str, ManagedDevice] = {}
    for dev in devices:
        key = dev.canonical_key
        if counts.get(key, 0) > 1:
            ip = dev.management_address or dev.address or dev.machine_id
            disambiguated = f"{key} ({ip})" if ip else key
            # Guard against extreme case of identical hostname+IP
            if disambiguated in indexed and dev.machine_id:
                disambiguated = f"{disambiguated} [{dev.machine_id}]"
            indexed[disambiguated] = dev
        else:
            indexed[key] = dev
    return indexed


# ---------------------------------------------------------------------------
# Counts & Snapshot Containers
# ---------------------------------------------------------------------------


@dataclass
class CollectionCounts:
    """Fast-count summary for all 6 required BIG-IQ resource categories."""

    host: str
    label: str = ""
    device_info: Optional[BigIQDeviceInfo] = None
    collected_at: str = field(default_factory=utc_now_iso)
    elapsed_seconds: float = 0.0
    firewall_policies: Optional[int] = None
    firewall_rule_lists: Optional[int] = None
    firewall_rules_total: Optional[int] = None
    firewall_rules_in_policies: Optional[int] = None
    firewall_rules_in_rule_lists: Optional[int] = None
    firewall_address_lists: Optional[int] = None
    firewall_port_lists: Optional[int] = None
    managed_devices: Optional[int] = None
    policy_rule_counts: dict[str, int] = field(default_factory=dict)
    rule_list_rule_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    from_snapshot: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "label": self.label,
            "device_info": self.device_info.to_dict() if self.device_info else None,
            "collected_at": self.collected_at,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "counts": {
                "firewall_policies": self.firewall_policies,
                "firewall_rule_lists": self.firewall_rule_lists,
                "firewall_rules_total": self.firewall_rules_total,
                "firewall_rules_in_policies": self.firewall_rules_in_policies,
                "firewall_rules_in_rule_lists": self.firewall_rules_in_rule_lists,
                "firewall_address_lists": self.firewall_address_lists,
                "firewall_port_lists": self.firewall_port_lists,
                "managed_devices": self.managed_devices,
            },
            "policy_rule_counts": self.policy_rule_counts,
            "rule_list_rule_counts": self.rule_list_rule_counts,
            "errors": self.errors,
            "from_snapshot": self.from_snapshot,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CollectionCounts:
        counts = data.get("counts") or data
        dev_info_data = data.get("device_info")
        return cls(
            host=str(data.get("host") or ""),
            label=str(data.get("label") or ""),
            device_info=(
                BigIQDeviceInfo.from_dict(dev_info_data)
                if isinstance(dev_info_data, dict)
                else None
            ),
            collected_at=str(data.get("collected_at") or ""),
            elapsed_seconds=float(data.get("elapsed_seconds") or 0.0),
            firewall_policies=counts.get("firewall_policies"),
            firewall_rule_lists=counts.get("firewall_rule_lists"),
            firewall_rules_total=counts.get("firewall_rules_total"),
            firewall_rules_in_policies=counts.get("firewall_rules_in_policies"),
            firewall_rules_in_rule_lists=counts.get("firewall_rules_in_rule_lists"),
            firewall_address_lists=counts.get("firewall_address_lists"),
            firewall_port_lists=counts.get("firewall_port_lists"),
            managed_devices=counts.get("managed_devices"),
            policy_rule_counts=dict(data.get("policy_rule_counts") or {}),
            rule_list_rule_counts=dict(data.get("rule_list_rule_counts") or {}),
            errors=list(data.get("errors") or []),
            from_snapshot=bool(data.get("from_snapshot", False)),
        )


@dataclass
class BigIQSnapshot:
    """Complete JSON-serializable snapshot of a BIG-IQ instance's resources.

    Allows pulling large BIG-IQ environments once and running offline counts
    and diffs repeatedly without re-querying live BIG-IQ REST APIs.
    """

    host: str
    label: str = ""
    schema_version: str = SNAPSHOT_SCHEMA_VERSION
    collected_at: str = field(default_factory=utc_now_iso)
    elapsed_seconds: float = 0.0
    device_info: Optional[BigIQDeviceInfo] = None
    resources_included: list[str] = field(default_factory=lambda: list(ALL_RESOURCES))
    policies: list[FirewallPolicy] = field(default_factory=list)
    rule_lists: list[FirewallRuleList] = field(default_factory=list)
    rules: list[FirewallRule] = field(default_factory=list)
    address_lists: list[FirewallAddressList] = field(default_factory=list)
    port_lists: list[FirewallPortList] = field(default_factory=list)
    managed_devices: list[ManagedDevice] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def build_uuid_map(self) -> dict[str, str]:
        """Build per-instance UUID -> canonical path/key map for cross-object reference resolution."""
        uuid_map: dict[str, str] = {}
        for pol in self.policies:
            if pol.id:
                uuid_map[pol.id] = pol.canonical_key
        for rl in self.rule_lists:
            if rl.id:
                uuid_map[rl.id] = rl.canonical_key
        for al in self.address_lists:
            if al.id:
                uuid_map[al.id] = al.canonical_key
        for pl in self.port_lists:
            if pl.id:
                uuid_map[pl.id] = pl.canonical_key
        for dev in self.managed_devices:
            if dev.machine_id:
                uuid_map[dev.machine_id] = dev.canonical_key
            raw_uuid = str(dev.raw.get("uuid") or "")
            if raw_uuid:
                uuid_map[raw_uuid] = dev.canonical_key
        return uuid_map

    def to_counts(self) -> CollectionCounts:
        """Derive a CollectionCounts report offline from this snapshot."""
        included = set(self.resources_included) if self.resources_included else set(ALL_RESOURCES)

        policy_rule_counts: dict[str, int] = {
            p.canonical_key: 0 for p in self.policies
        }
        rule_list_rule_counts: dict[str, int] = {
            rl.canonical_key: 0 for rl in self.rule_lists
        }
        rules_in_policies = 0
        rules_in_rule_lists = 0

        for rule in self.rules:
            if rule.parent_type == "policy":
                rules_in_policies += 1
                policy_rule_counts[rule.parent_full_path] = (
                    policy_rule_counts.get(rule.parent_full_path, 0) + 1
                )
            elif rule.parent_type == "rule-list":
                rules_in_rule_lists += 1
                rule_list_rule_counts[rule.parent_full_path] = (
                    rule_list_rule_counts.get(rule.parent_full_path, 0) + 1
                )

        has_rules = RESOURCE_RULES in included
        return CollectionCounts(
            host=self.host,
            label=self.label,
            device_info=self.device_info,
            collected_at=self.collected_at,
            elapsed_seconds=self.elapsed_seconds,
            firewall_policies=len(self.policies) if RESOURCE_POLICIES in included else None,
            firewall_rule_lists=(
                len(self.rule_lists) if RESOURCE_RULE_LISTS in included else None
            ),
            firewall_rules_total=(
                rules_in_policies + rules_in_rule_lists if has_rules else None
            ),
            firewall_rules_in_policies=rules_in_policies if has_rules else None,
            firewall_rules_in_rule_lists=rules_in_rule_lists if has_rules else None,
            firewall_address_lists=(
                len(self.address_lists) if RESOURCE_ADDRESS_LISTS in included else None
            ),
            firewall_port_lists=(
                len(self.port_lists) if RESOURCE_PORT_LISTS in included else None
            ),
            managed_devices=(
                len(self.managed_devices) if RESOURCE_MANAGED_DEVICES in included else None
            ),
            policy_rule_counts=policy_rule_counts if has_rules else {},
            rule_list_rule_counts=rule_list_rule_counts if has_rules else {},
            errors=list(self.errors),
            from_snapshot=True,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "host": self.host,
            "label": self.label,
            "collected_at": self.collected_at,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "device_info": self.device_info.to_dict() if self.device_info else None,
            "resources_included": list(self.resources_included),
            "policies": [p.to_dict() for p in self.policies],
            "rule_lists": [rl.to_dict() for rl in self.rule_lists],
            "rules": [r.to_dict() for r in self.rules],
            "address_lists": [al.to_dict() for al in self.address_lists],
            "port_lists": [pl.to_dict() for pl in self.port_lists],
            "managed_devices": [d.to_dict() for d in self.managed_devices],
            "errors": list(self.errors),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BigIQSnapshot:
        dev_info_data = data.get("device_info")
        return cls(
            schema_version=str(data.get("schema_version") or SNAPSHOT_SCHEMA_VERSION),
            host=str(data.get("host") or ""),
            label=str(data.get("label") or ""),
            collected_at=str(data.get("collected_at") or ""),
            elapsed_seconds=float(data.get("elapsed_seconds") or 0.0),
            device_info=(
                BigIQDeviceInfo.from_dict(dev_info_data)
                if isinstance(dev_info_data, dict)
                else None
            ),
            resources_included=list(data.get("resources_included") or ALL_RESOURCES),
            policies=[FirewallPolicy.from_dict(x) for x in (data.get("policies") or [])],
            rule_lists=[
                FirewallRuleList.from_dict(x) for x in (data.get("rule_lists") or [])
            ],
            rules=[FirewallRule.from_dict(x) for x in (data.get("rules") or [])],
            address_lists=[
                FirewallAddressList.from_dict(x)
                for x in (data.get("address_lists") or [])
            ],
            port_lists=[
                FirewallPortList.from_dict(x) for x in (data.get("port_lists") or [])
            ],
            managed_devices=[
                ManagedDevice.from_dict(x) for x in (data.get("managed_devices") or [])
            ],
            errors=list(data.get("errors") or []),
        )

    def save(self, path: Union[str, Path]) -> Path:
        """Atomically save snapshot as UTF-8 JSON to disk."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_suffix(target.suffix + ".tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp_path, target)
        return target

    @classmethod
    def load(cls, path: Union[str, Path]) -> BigIQSnapshot:
        """Load a BigIQSnapshot from a JSON file on disk."""
        source = Path(path)
        if not source.is_file():
            raise FileNotFoundError(f"Snapshot file not found: {source}")
        with source.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"Invalid snapshot JSON in {source}: expected object")
        return cls.from_dict(data)
