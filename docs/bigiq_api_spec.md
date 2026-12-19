# F5 BIG-IQ Centralized Management REST API Specification (v8.3.0 & v8.4.2.3)

This specification documents the verified F5 BIG-IQ Centralized Management iControl REST API endpoints, authentication lifecycle, pagination and performance strategies, resource schemas, and cross-instance normalization rules for migrating and comparing:

- **Old BIG-IQ:** `hxbigiq-as-1p` (BIG-IQ Centralized Management v8.3.0)
- **New BIG-IQ:** `bigiq02-d.ashburn` (BIG-IQ Centralized Management v8.4.2.3)

All REST calls target `https://<bigiq-host>/mgmt/...` over TLS (`Content-Type: application/json`, `Accept: application/json`).

---

## 1. Authentication & Token Lifecycle

BIG-IQ disables HTTP Basic Auth by default for REST clients and enforces JWT-based token authentication via `restjavad`.

### 1.1 Initial Login

- **Endpoint:** `POST /mgmt/shared/authn/login`
- **Headers:** `Content-Type: application/json`
- **Request Body:**
  ```json
  {
    "username": "admin",
    "password": "<password>",
    "loginProviderName": "<optional-provider>"
  }
  ```
- **`loginProviderName` Behavior (Important BIG-IQ Detail):**
  - For **local BIG-IQ accounts** (e.g., `admin`), **omit `loginProviderName`** by default (BIG-IQ resolves to its native local provider), or pass the explicitly configured value if provided by the operator (`"local"` or `"tmos"`, depending on local provider configuration). Passing an invalid `loginProviderName` returns an error such as `loginProviderName is invalid`.
  - For **external/remote accounts** (LDAP, Active Directory, RADIUS, TACACS+), pass the exact configured provider name from BIG-IQ System > User Management > Authentication Providers (discoverable via `GET /mgmt/cm/system/authn/providers/login`).
  - Client design requirement: `--login-provider` / `BIGIQ_LOGIN_PROVIDER` should default to `None` (omitted from the login payload unless explicitly specified by the user).

- **Response Body (200 OK):**
  ```json
  {
    "username": "admin",
    "loginReference": {
      "link": "https://localhost/mgmt/shared/authn/providers/local/admin"
    },
    "token": {
      "token": "eyJhbGciOiJSUzI1NiIs...",
      "type": "Bearer",
      "expirationMicros": 1711900000000000,
      "timeout": 300,
      "address": "127.0.0.1"
    },
    "refreshToken": {
      "token": "eyJhbGciOiJSUzI1NiIs...",
      "type": "REFRESH",
      "expirationMicros": 1711935700000000,
      "timeout": 36000,
      "address": "127.0.0.1"
    }
  }
  ```

### 1.2 Authenticated Requests

Include the access token on every subsequent API request:

```http
X-F5-Auth-Token: <token.token>
```

### 1.3 Fixed Token Timeouts & Refresh Flow (BIG-IQ vs BIG-IP Difference)

Per **F5 KB K04452074**, BIG-IQ token timeouts are **hardcoded and cannot be modified** (unlike BIG-IP, where `PATCH /mgmt/shared/authz/tokens/{token}` can extend timeout up to 36,000s):

| Token Type | Field in Login Response | Fixed Lifetime | Reset on Refresh? |
| :--- | :--- | :--- | :--- |
| **Access Token** | `token.token` | **5 minutes (300s)** | N/A (replaced on exchange) |
| **Refresh Token** | `refreshToken.token` | **10 hours (36,000s)** | **No** (absolute 10-hour window from initial login) |

- **Expired Access Token Error:** HTTP `401 Unauthorized` with message containing `invalid registered claims`.
- **Token Exchange (Refresh) Endpoint:** `POST /mgmt/shared/authn/exchange`
  ```json
  {
    "refreshToken": {
      "token": "<refreshToken.token>"
    }
  }
  ```
  Returns a fresh `token` object (new 5-minute access token) without re-sending username/password.
- **Required Client Auth Strategy for Long-Running Pulls:**
  1. **Proactive refresh:** Track `token.expirationMicros` (or `login_time + token.timeout`, defaulting to 300s). Refresh proactively via `/mgmt/shared/authn/exchange` when `< 45s` remain.
  2. **Reactive refresh on HTTP 401:** On `401`, acquire a `threading.Lock`, verify another worker thread has not already rotated the token (compare failed token against current token), then attempt `POST /mgmt/shared/authn/exchange`.
  3. **Fallback to full re-login:** If `/mgmt/shared/authn/exchange` fails (e.g., 10-hour refresh window elapsed or missing `refreshToken`), transparently execute `POST /mgmt/shared/authn/login` with stored credentials and retry the original request once.

### 1.4 BIG-IQ Version / Device Info Endpoint

To report the live BIG-IQ version in count and diff headers:
- **Primary:** `GET /mgmt/shared/identified-devices/config/device-info`
  - Key fields: `hostname`, `version` (e.g., `"8.3.0"`, `"8.4.2.3"`), `build`, `product` (`"BIG-IQ"`), `machineId`, `managementAddress`.
- **Fallback (if needed):** `GET /mgmt/tm/sys/version`

---

## 2. Verified Resource Endpoints (All 6 Required Types)

In BIG-IQ Centralized Management, Network Security (AFM) objects reside in the **working configuration** store under `/mgmt/cm/firewall/working-config/...` (the centralized source of truth before evaluation/deployment to managed BIG-IP devices). Note that `/mgmt/cm/security-shared/working-config/...` holds DoS, Bot Defense, IP Intelligence, and Anti-Fraud profiles — **not** firewall address-lists or port-lists.

| # | Resource Type | Verified Endpoint (GET) | Hierarchy / Notes |
| :-: | :--- | :--- | :--- |
| 1 | **Firewall Policies** | `/mgmt/cm/firewall/working-config/policies` | Top-level collection. Each item contains `id` and `rulesReference.link`. |
| 2 | **Firewall Rule-Lists** | `/mgmt/cm/firewall/working-config/rule-lists` | Top-level collection. Each item contains `id` and `rulesReference.link`. |
| 3 | **Firewall Rules** | **Nested sub-collections only:**<br>• `/mgmt/cm/firewall/working-config/policies/{policy-id}/rules`<br>• `/mgmt/cm/firewall/working-config/rule-lists/{rule-list-id}/rules` | **No global `/rules` collection exists.** Prefer following each parent's `rulesReference.link` (rewriting `https://localhost` to target host); fall back to constructing `/{policies\|rule-lists}/{id}/rules`. |
| 4 | **Firewall Address-Lists** | `/mgmt/cm/firewall/working-config/address-lists` | Top-level collection. May reference other address-lists via `addressListReferences`. |
| 5 | **Firewall Port-Lists** | `/mgmt/cm/firewall/working-config/port-lists` | Top-level collection. May reference other port-lists via `portListReferences`. |
| 6 | **Managed Devices** | `/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices` | All managed BIG-IP devices registered in BIG-IQ inventory. (Supplementary resolver for UUID lookups: `/mgmt/cm/system/machineid-resolver`.) |

> **Important `localhost` URL Rewriting Rule:** BIG-IQ populates `selfLink`, `nextLink`, `rulesReference.link`, and all `*Reference.link` fields with `https://localhost/mgmt/...`. Clients **must** strip the scheme and host (`https://localhost`) and resolve the path + query against the target BIG-IQ's `https://<host>` base URL.

---

## 3. Resource Schemas & Matching Keys

### 3.1 Firewall Policies (`/mgmt/cm/firewall/working-config/policies`)

- **Typical Response Item:**
  ```json
  {
    "kind": "cm:firewall:working-config:policies:policystate",
    "id": "7c4f3600-1234-abcd-ef01-9876543210ab",
    "name": "corp_perimeter_policy",
    "partition": "Common",
    "fullPath": "/Common/corp_perimeter_policy",
    "description": "Perimeter AFM policy",
    "rulesReference": {
      "link": "https://localhost/mgmt/cm/firewall/working-config/policies/7c4f3600-1234-abcd-ef01-9876543210ab/rules",
      "isSubcollection": true
    },
    "generation": 4,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/7c4f3600-1234-abcd-ef01-9876543210ab"
  }
  ```
- **Canonical Matching Key:** `fullPath` (fallback: `f"/{partition}/{name}"` if `partition` present, else `name`).
- **Semantic Fields to Compare:** `name`, `partition`, `fullPath`, `description`, `subPath` (if present), and any non-ephemeral policy metadata (actual rules are compared under Firewall Rules with parent context).

### 3.2 Firewall Rule-Lists (`/mgmt/cm/firewall/working-config/rule-lists`)

- **Typical Response Item:**
  ```json
  {
    "kind": "cm:firewall:working-config:rule-lists:ruleliststate",
    "id": "9f2a1100-5678-4321-abcd-112233445566",
    "name": "allow_web_tiers",
    "partition": "Common",
    "fullPath": "/Common/allow_web_tiers",
    "description": "Reusable HTTP/HTTPS allow rules",
    "rulesReference": {
      "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/9f2a1100-5678-4321-abcd-112233445566/rules",
      "isSubcollection": true
    },
    "generation": 2,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/9f2a1100-5678-4321-abcd-112233445566"
  }
  ```
- **Canonical Matching Key:** `fullPath` (fallback: `f"/{partition}/{name}"`).
- **Semantic Fields to Compare:** `name`, `partition`, `fullPath`, `description`, `subPath`.

### 3.3 Firewall Rules (`.../policies/{id}/rules` and `.../rule-lists/{id}/rules`)

Rules exist inside **two** parent scopes:
1. **Policy rules** (`parent_type = "policy"`): Can be either an **inline rule** (defining `action`, `source`, `destination`, `ipProtocol`, etc.) OR a **rule-list reference entry** (defining `ruleListReference.link` pointing to a rule-list UUID).
2. **Rule-list rules** (`parent_type = "rule-list"`): Individual firewall rules within a reusable rule-list.

- **Typical Inline Rule Item:**
  ```json
  {
    "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "name": "allow_https_dmz",
    "description": "Permit TLS to DMZ",
    "order": 1,
    "action": "accept",
    "status": "enabled",
    "ipProtocol": "tcp",
    "log": true,
    "source": {
      "addresses": [{"address": "10.0.0.0/8"}],
      "addressRanges": [],
      "addressListReferences": [
        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/3b82b..."}
      ],
      "ports": [],
      "portRanges": [],
      "portListReferences": [],
      "vlans": [],
      "geo": [],
      "fqdns": []
    },
    "destination": {
      "addresses": [],
      "addressListReferences": [
        {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/5c94d..."}
      ],
      "ports": [{"port": "443"}],
      "portListReferences": [
        {"link": "https://localhost/mgmt/cm/firewall/working-config/port-lists/4c93c..."}
      ]
    },
    "scheduleReference": {
      "link": "https://localhost/mgmt/cm/firewall/working-config/schedules/1a71a..."
    },
    "icmp": [],
    "generation": 1,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies/7c4f.../rules/a1b2..."
  }
  ```
- **Typical Rule-List Reference Entry (inside a Policy):**
  ```json
  {
    "id": "f9e8d7c6-...",
    "name": "web_tier_ref",
    "order": 2,
    "status": "enabled",
    "ruleListReference": {
      "link": "https://localhost/mgmt/cm/firewall/working-config/rule-lists/9f2a1100-5678-4321-abcd-112233445566"
    }
  }
  ```
- **Canonical Matching Key:** `(parent_type, parent_full_path, rule_name)` — e.g., `policy:/Common/corp_perimeter_policy::allow_https_dmz` or `rule-list:/Common/allow_web_tiers::allow_https`.
- **Rule Ordering (CRITICAL):** Firewall rule evaluation is **strictly ordered**. Capture each rule's 0-based/1-based ordinal position within its parent (`position` from array order in `items`, plus explicit `order` field if returned). Diffing must highlight:
  1. Rules missing on New or missing on Old (within each parent policy/rule-list).
  2. **Rule ordering drift** (same rule exists in same parent on both BIG-IQ instances, but at a different ordinal position).
  3. **Rule attribute differences** (`action`, `status`/`enabled`, `ipProtocol`, `log`, `description`, `source`, `destination`, `icmp`, `ruleListReference`, `scheduleReference`, `irule`).
- **Counting Guidance:** Report total firewall rules as `policy_rules + rule_list_rules`, AND display the explicit breakdown (`Policy rules` vs `Rule-list rules`). Note that if a parent policy or rule-list itself fails to query, record the error without aborting the entire report.

### 3.4 Firewall Address-Lists (`/mgmt/cm/firewall/working-config/address-lists`)

- **Typical Response Item:**
  ```json
  {
    "kind": "cm:firewall:working-config:address-lists:addressliststate",
    "id": "3b82b000-1111-2222-3333-444455556666",
    "name": "corp_internal_nets",
    "partition": "Common",
    "fullPath": "/Common/corp_internal_nets",
    "description": "Internal RFC1918 subnets",
    "addresses": ["10.0.0.0/8", "172.16.0.0/12"],
    "addressRanges": [{"start": "192.168.100.1", "end": "192.168.100.50"}],
    "addressListReferences": [
      {"link": "https://localhost/mgmt/cm/firewall/working-config/address-lists/8d91e..."}
    ],
    "fqdns": [{"name": "api.example.com"}],
    "geo": ["US"],
    "generation": 3,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/cm/firewall/working-config/address-lists/3b82b000-..."
  }
  ```
- **Canonical Matching Key:** `fullPath` (fallback: `f"/{partition}/{name}"`).
- **Semantic Fields:** `name`, `partition`, `fullPath`, `description`, `addresses`, `addressRanges`, `addressListReferences` (resolved to target `fullPath`), `fqdns`, `geo`. All member arrays are **order-insensitive sets** for diff comparison.

### 3.5 Firewall Port-Lists (`/mgmt/cm/firewall/working-config/port-lists`)

- **Typical Response Item:**
  ```json
  {
    "kind": "cm:firewall:working-config:port-lists:portliststate",
    "id": "4c93c000-1111-2222-3333-444455556666",
    "name": "web_ports",
    "partition": "Common",
    "fullPath": "/Common/web_ports",
    "description": "Standard web ports",
    "ports": ["80", "443"],
    "portRanges": [{"start": 8080, "end": 8090}],
    "portListReferences": [
      {"link": "https://localhost/mgmt/cm/firewall/working-config/port-lists/7a12f..."}
    ],
    "generation": 1,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/cm/firewall/working-config/port-lists/4c93c000-..."
  }
  ```
- **Canonical Matching Key:** `fullPath` (fallback: `f"/{partition}/{name}"`).
- **Semantic Fields:** `name`, `partition`, `fullPath`, `description`, `ports`, `portRanges`, `portListReferences` (resolved to target `fullPath`). All member arrays are **order-insensitive sets** for diff comparison.

### 3.6 Managed Devices (`/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices`)

- **Typical Response Item:**
  ```json
  {
    "address": "10.1.10.21",
    "managementAddress": "10.1.10.21",
    "hostname": "bigip-ash-01.corp.local",
    "version": "17.1.1.3",
    "build": "0.0.5",
    "product": "BIG-IP",
    "edition": "Point Release 3",
    "state": "ACTIVE",
    "mcpDeviceName": "/Common/bigip-ash-01.corp.local",
    "machineId": "4a1f8c90-aaaa-bbbb-cccc-1234567890ef",
    "uuid": "4a1f8c90-aaaa-bbbb-cccc-1234567890ef",
    "trustDomainGuid": "99887766-...",
    "groupName": "cm-bigip-allBigIpDevices",
    "generation": 12,
    "lastUpdateMicros": 1711900000000000,
    "selfLink": "https://localhost/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices/4a1f8c90-..."
  }
  ```
- **Canonical Matching Key (Cross-BIG-IQ Safe):** Do **not** match by `machineId` or `uuid` (which can differ or be regenerated when devices are re-discovered on a new BIG-IQ). Match by:
  1. `hostname.strip().lower()` (primary, when present)
  2. Fallback to `managementAddress` or `address` (when `hostname` is empty/missing).
  - Note: If two devices share a hostname across environments, disambiguate with `f"{hostname.lower()} ({managementAddress})"`.
- **Semantic Fields to Compare:** `hostname`, `managementAddress`, `address`, `version`, `build`, `product`, `edition`, `state`, `mcpDeviceName`, `chassisId` (if present), and discovered module metadata if present in `properties`.

---

## 4. Pagination, Fast Counting & Large-Dataset Performance

Large customer BIG-IQ environments can contain thousands of policies, rule-lists, address-lists, port-lists, and tens of thousands of nested firewall rules. Unpaginated pulls or unbounded concurrency can exhaust `restjavad` JVM heap (`java.lang.OutOfMemoryError`) or hit Apache `httpd` `max-clients` limits (defaulting as low as `10`), triggering `502`/`503`/`429` errors.

### 4.1 OData Query Parameters

BIG-IQ iControl REST supports OData query parameters (the leading `$` is mandatory):

| Parameter | Purpose | Example |
| :--- | :--- | :--- |
| `$top` | Page size (max items returned in this response) | `?$top=200` |
| `$skip` | Zero-based item offset for pagination | `?$top=200&$skip=200` |
| `$select` | Comma-separated subset of fields to return (reduces payload & JVM memory) | `?$select=id,name,partition,fullPath,rulesReference` |
| `$filter` | Simple filter expression (endpoint support varies; e.g., `partition eq 'Common'`) | `?$filter=partition eq 'Common'` |

### 4.2 Pagination Response Envelope

```json
{
  "kind": "...",
  "selfLink": "https://localhost/mgmt/cm/firewall/working-config/policies?$top=200&$skip=0",
  "currentItemCount": 200,
  "itemsPerPage": 200,
  "pageIndex": 1,
  "startIndex": 1,
  "totalItems": 1450,
  "totalPages": 8,
  "nextLink": "https://localhost/mgmt/cm/firewall/working-config/policies?$top=200&$skip=200",
  "items": [ ... ]
}
```

- **Pagination Loop Rules:**
  1. Request `GET <path>?$top=<page_size>&$skip=0` (recommended default `page_size = 200`; configurable via `--page-size`).
  2. Append `resp.get("items", [])`.
  3. Stop when:
     - `len(page_items) == 0`, OR
     - `totalItems` is present and `len(all_items) >= totalItems`, OR
     - `nextLink` is absent AND `len(page_items) < page_size`.
  4. Advance via `nextLink` (rewritten from `https://localhost`) if present, else increment `$skip += page_size`.
  5. **Safety guard:** Break if `nextLink` equals the current URL or `$skip` stops advancing to prevent infinite loops.

### 4.3 Fast Count Technique (`bigiq_counts.py`)

1. **Top-level collections** (`policies`, `rule-lists`, `address-lists`, `port-lists`, `managed devices`):
   - Call `GET <endpoint>?$top=1&$select=id` (fall back to `?$top=1` if `$select` returns HTTP 400).
   - Read `totalItems` directly from the JSON envelope (fallback: `len(items)` if `totalItems` is absent).
   - This requires **1 tiny HTTP request per collection** regardless of whether the collection has 10 or 50,000 objects.
2. **Firewall Rules (nested sub-collections):**
   - Paginate `policies` and `rule-lists` using minimal projection: `?$top=200&$select=id,name,partition,fullPath,rulesReference` (fallback without `$select` if rejected or if `id` is missing).
   - Using a bounded `ThreadPoolExecutor` (default `workers=8`), issue `GET <parent_rules_url>?$top=1&$select=id` for each policy and each rule-list and sum `totalItems` separately for `policy_rules` and `rule_list_rules`.
   - **Avoid `expandSubcollections=true`:** On large BIG-IQ datasets, expanding subcollections forces `restjavad` to serialize massive nested payloads in one shot and frequently causes timeouts or OOM failures.

### 4.4 Safe Concurrency, Connection Pooling & Retries

- **Concurrency:** Default `workers = 8` per BIG-IQ (safe sweet spot for default `httpd` `max-clients` and `restjavad` threads). Configurable via `--workers`; log a warning if `workers > 16`.
- **Connection Pooling:** Configure `requests.Session` with `HTTPAdapter(pool_connections=workers + 4, pool_maxsize=workers + 4)` to reuse TLS sessions across worker threads.
- **Timeouts:** Explicit `(connect_timeout, read_timeout)` tuple (e.g., `(10, 60)` default, configurable via `--timeout`).
- **Retry with Exponential Backoff + Jitter:**
  - Retry on HTTP `429`, `500`, `502`, `503`, `504` and transient `ConnectionError` / `Timeout`.
  - Respect `Retry-After` response header when present; otherwise `base_delay * (2 ** attempt) + random.uniform(0, 0.5)` up to 4 retries.
- **Offline Snapshots:** Support saving pulled datasets to JSON (`--save-snapshots`) and reloading (`--from-snapshots`) so SEs can pull huge environments once and re-run counts/diffs repeatedly without hitting the live BIG-IQ APIs.

---

## 5. Normalization & Diffing Rules (BIG-IQ 8.3.0 vs 8.4.2.3)

Because `hxbigiq-as-1p` (v8.3.0) and `bigiq02-d.ashburn` (v8.4.2.3) are distinct BIG-IQ instances running different software versions, raw JSON comparison produces overwhelming noise unless normalized.

### 5.1 Ephemeral / Instance-Specific Fields to Ignore by Default

Strip these fields recursively during normalization (unless `--include-raw-fields` is set; allow additional user exclusions via `--ignore-fields`):

| Category | Fields to Ignore | Reason |
| :--- | :--- | :--- |
| **Instance UUIDs & Links** | `id`, `uuid`, `selfLink`, `machineId`, `trustDomainGuid`, `ownerMachineId`, `groupName` | Unique per BIG-IQ instance / re-discovery event |
| **Versioning & Timestamps** | `generation`, `lastUpdateMicros`, `lastUpdateTime`, `lastModifiedTime`, `createdTime`, `startTime`, `expirationMicros` | Change on every edit or migration import |
| **Framework Metadata** | `kind`, `isSubcollection`, `restFrameworkVersion`, `deviceReference` (when ephemeral) | Internal REST framework metadata; may vary slightly across 8.3.0 vs 8.4.2.3 |
| **Subcollection Pointers** | `rulesReference` (on parent policy/rule-list diffs) | Contains instance UUID in `link`; rules themselves are diffed in the Rules section |
| **Volatile Device Runtime Fields** | `configSyncState` (optional), `errors`, `isClustered`, `slots` runtime stats, `properties.cm:*` internal timestamps | Live telemetry rather than static device inventory |

### 5.2 Cross-Instance UUID Reference Resolution (Critical)

On BIG-IQ, references between firewall objects use **UUID-based links**:
- `ruleListReference.link` -> `.../rule-lists/<UUID>`
- `addressListReferences[*].link` -> `.../address-lists/<UUID>`
- `portListReferences[*].link` -> `.../port-lists/<UUID>`
- `scheduleReference.link`, `vlanReferences[*].link`, `deviceReference.link`

**Normalization Algorithm:**
1. For each BIG-IQ instance independently, build a lookup map `uuid_map[obj["id"]] = canonical_path` across all fetched `policies`, `rule-lists`, `address-lists`, `port-lists`, and `managed_devices` (`machineId -> hostname`).
2. Recursively traverse every normalized object; whenever a dict has a `"link"` key pointing to `/mgmt/.../<collection>/<uuid>`:
   - If `<uuid>` is in `uuid_map`, replace the reference object with the canonical path string (e.g., `"/Common/corp_internal_nets"`).
   - If `<uuid>` is not in `uuid_map` (e.g., an external object like a schedule or VLAN not in the 6 fetched collections), preserve any sibling `name`/`fullPath` if present, or normalize the URL by stripping `https://localhost` and masking/flagging the unresolvable UUID path cleanly.

### 5.3 Order-Sensitive vs Order-Insensitive Lists & Schema Drift (8.3.0 vs 8.4.2.3)

- **Order-Sensitive (DO NOT sort):**
  - Firewall rules within a policy or rule-list (`position` / `order` matters semantically for packet matching).
- **Order-Insensitive Sets (canonicalize & sort before diff):**
  - `addresses`, `addressRanges`, `addressListReferences`, `fqdns`, `geo`
  - `ports`, `portRanges`, `portListReferences`
  - `vlans`, `vlanReferences`, `icmp`
- **Cross-Version (8.3.0 -> 8.4.2.3) Schema Drift Handling:**
  - Core `/mgmt/cm/firewall/working-config/*` and `/mgmt/shared/resolver/device-groups/cm-bigip-allBigIpDevices/devices` endpoint paths are consistent between BIG-IQ 8.3.0 and 8.4.2.3 (8.4.x expands supported downstream BIG-IP versions up to 21.1.0 and includes security/stability patches in 8.4.2.3).
  - Newer BIG-IQ versions may emit additional optional fields with empty/default values (`null`, `""`, `[]`, `{}`) not present in 8.3.0 responses. Strip empty/null optional keys recursively (or treat missing key == `None`/`""`/`[]`/`{}`) during semantic normalization so version-only default fields do not create false-positive diffs.
  - Normalize heterogeneous scalar-vs-object list entries where older/newer payloads differ (e.g., `"10.0.0.1"` vs `{"address": "10.0.0.1"}` or `{"name": "10.0.0.1"}`, `"443"` vs `443` vs `{"port": "443"}`) into consistent canonical string representations.

---

## 6. Official F5 References

1. **F5 CloudDocs — BIG-IQ Centralized Management REST API Reference:**
   - https://clouddocs.f5.com/products/big-iq/mgmt-api/
2. **F5 Knowledge Base K04452074 — Overview of using the BIG-IQ system authentication token** (5-minute access token, 10-hour refresh token, `/mgmt/shared/authn/login`, `/mgmt/shared/authn/exchange`, HTTP 401 `invalid registered claims`):
   - https://my.f5.com/manage/s/article/K04452074
3. **F5 CloudDocs — iControl REST User Guide (OData `$top`, `$skip`, `$select`, `$filter`, `totalItems`, `nextLink`):**
   - https://clouddocs.f5.com/api/icontrol-rest/
4. **F5 BIG-IQ Release Notes (v8.3.0 and v8.4.x / v8.4.2):**
   - https://techdocs.f5.com/en-us/bigiq-8-3-0/
   - https://techdocs.f5.com/en-us/bigiq-8-4-0/
5. **F5 BIG-IQ On-Box Live Schema Verification (for customer environment validation):**
   - `https://hxbigiq-as-1p/docs/` and `https://bigiq02-d.ashburn/docs/` (on-device RAML/API documentation hosted by BIG-IQ)
