# Security Review: PowerQuery Metabase Connector

**Date:** 2026-02-24
**Reviewer:** Claude (Anthropic)
**Scope:** Full codebase review of `Metabase.pq` (Power Query M connector)

---

## Summary

The connector has **1 critical**, **3 high**, **3 medium**, and **3 low** severity findings. The most urgent issue is a JSON injection vulnerability that allows credential manipulation at login. Several other issues stem from a common root cause: manually constructing JSON strings via string concatenation rather than using proper serialization.

---

## Findings

### [CRITICAL] JSON Injection via Username/Password in Authentication

**File:** `Metabase.pq:54`
**Function:** `UsernamePasswordAuth`

```m
auth_payload = Text.ToBinary("{""username"": """ & username & """, ""password"": """ & password & """}"),
```

The username and password are directly concatenated into a raw JSON string with no escaping. An attacker controlling these values can inject arbitrary JSON fields or break the payload structure.

**Example attack:** A username of `admin", "is_superuser": true, "x": "` would produce:
```json
{"username": "admin", "is_superuser": true, "x": "", "password": "..."}
```

This could bypass application-level auth checks that inspect these fields, or cause unexpected server-side behaviour depending on how Metabase processes extra fields.

**Recommendation:** Use `Json.FromValue` to serialize the record properly:
```m
auth_payload = Json.FromValue([username = username, password = password]),
```
This guarantees all special characters are properly escaped.

---

### [HIGH] No HTTPS Enforcement

**File:** `Metabase.pq` (all `Web.Contents` calls), `Metabase.query.pq:3`

The connector accepts any URL including plain `http://`. Credentials (username/password on login, session token on every subsequent request) are transmitted in HTTP headers and body. On a plain HTTP connection, these are visible to any network observer.

The example query file uses `http://localhost:3000/` which reinforces an insecure default.

**Recommendation:** Validate that `metabase_url` starts with `https://` before making any network call. Reject or warn on `http://` URLs unless explicitly overridden for local development.

---

### [HIGH] Server-Side Request Forgery (SSRF) via Unvalidated URL

**File:** `Metabase.pq:5,59,79,116,136,190,212,233`

The `metabase_url` parameter is accepted from the user and passed directly to `Web.Contents` without any validation of the target host, port, or scheme. This allows the connector to be pointed at:

- Internal network services (e.g., `http://192.168.1.1/admin`)
- Cloud provider metadata APIs (e.g., `http://169.254.169.254/latest/meta-data/`)
- Other localhost services running on the user's machine or server

**Recommendation:**
- Validate that the URL scheme is `https`.
- Optionally validate that the hostname is not a loopback, link-local, or RFC 1918 private address (unless explicitly opted into for development).

---

### [HIGH] JSON Injection via API-Sourced IDs in Dataset Queries

**File:** `Metabase.pq:186-188` (`Metabase.GetData`), `Metabase.pq:210` (`Metabase.TableRows`)

IDs returned from the Metabase API (`database_id`, `table_id`) are directly embedded into raw JSON query strings:

```m
// Metabase.GetData (line 188)
query = "{""database"": " & database_id & ", ""type"": ""query"", ""query"": {""source-table"": " & table_or_card_id & query_folding & "}}",

// Metabase.TableRows (line 210)
query = "{""database"": " & database_id & ", ""type"": ""query"", ""query"": {""source-table"": " & table_id & ", ""aggregation"":[[""count"",null]]}}}",
```

While these values originate from the Metabase API (a relatively trusted source), a compromised or malicious Metabase server could return crafted IDs that inject additional query parameters or alter the query structure. This is a defense-in-depth concern.

**Recommendation:** Use `Json.FromValue` to construct the full query record and serialize it, rather than building JSON strings manually:
```m
query = Json.FromValue([
    database = Number.From(database_id),
    #"type" = "query",
    query = [#"source-table" = Number.From(table_id)]
]),
```

---

### [MEDIUM] JSON Injection via Collection Names from API

**File:** `Metabase.pq:94`
**Function:** `Metabase.GetCollections`

```m
content_collection_all_path_ref = Table.AddColumn(..., "PathRef",
    each Json.Document("{""Name"": ""/" & [Name] & "/"", ""helper_id"": """ & [helper_id] & """}")),
```

Collection names and IDs returned by the Metabase API are concatenated directly into a JSON string that is then parsed with `Json.Document`. A collection name containing `"` or `\` will produce malformed or injected JSON. This data originates from the Metabase server, so the immediate risk depends on whether that server is trusted.

**Recommendation:** Replace the string-concatenation approach with `Json.FromValue`:
```m
content_collection_all_path_ref = Table.AddColumn(..., "PathRef",
    each [Name = "/" & [Name] & "/", helper_id = [helper_id]]),
```

---

### [MEDIUM] Session Tokens Are Never Invalidated (No Logout)

**File:** `Metabase.pq:19` (commented-out), `README.md`

The `Disconnect` function is commented out:
```m
// Disconnect = (dataSourcePath) => {"Metabase.Logout", Json.Document(dataSourcePath)[metabase_url]},
```

As noted in the README, every connection via username/password creates a new Metabase session but never calls the `DELETE /api/session` logout endpoint. This has the following consequences:

- Sessions accumulate indefinitely on the Metabase server, increasing the attack surface.
- A leaked or stolen session token remains valid until it expires server-side.
- Server resources (memory, session storage) are wasted by orphaned sessions.

**Recommendation:** Implement the `Disconnect` function to call `DELETE /api/session` with the active session token. This is particularly important for the username/password auth path where the connector creates the session itself.

---

### [MEDIUM] Malformed JSON in `Metabase.TableRows` (Extra Closing Brace)

**File:** `Metabase.pq:210`

```m
query = "{""database"": " & database_id & ", ""type"": ""query"", ""query"": {""source-table"": " & table_id & ", ""aggregation"":[[""count"",null]]}}}",
```

The string ends with `}}}` — three closing braces. The JSON structure only requires two: one for the inner `"query"` object and one for the outer object. The resulting string is:

```
{"database": X, "type": "query", "query": {"source-table": Y, "aggregation":[["count",null]]}}}`
```

This is invalid JSON. The Metabase API likely rejects this, meaning the row count feature (`GetRowCount`) will silently fail or return an error. Since `ManualStatusHandling` is set but errors aren't checked, this failure may go unnoticed and produce misleading results.

**Recommendation:** Remove the extra `}` from the query string, or switch to `Json.FromValue` construction.

---

### [LOW] Error Responses Are Declared but Not Checked

**File:** `Metabase.pq:64,83,122,141,196,218,238`

All `Web.Contents` calls include:
```m
ManualStatusHandling = {400, 401, 403, 404, 500}
```

This prevents Power Query from automatically raising an error on these HTTP status codes, but the code never inspects the response status or body for errors. Instead, it immediately attempts to parse the response as JSON or CSV. A 401 Unauthorized response body, for example, will cause a confusing parse error rather than a meaningful "authentication failed" message.

**Recommendation:** After each `Web.Contents` call, check `Value.Metadata(response)[Response.Status]` and raise a descriptive error if the status is not 200.

---

### [LOW] No HTTP Request Timeouts

**File:** `Metabase.pq` (all `Web.Contents` calls)

No `Timeout` option is configured for any HTTP request. A slow or unresponsive Metabase server will cause Power Query to hang indefinitely.

**Recommendation:** Add a `Timeout` value to `Web.Contents` options, for example:
```m
Timeout = #duration(0, 0, 30, 0)  // 30 seconds
```

---

### [LOW] Dead Code: `Metabase.Card` Function Is Never Called

**File:** `Metabase.pq:110-128`

The `Metabase.Card` function is defined but never referenced anywhere in the codebase. It also contains the same unvalidated `card_id` path interpolation pattern (`RelativePath = "/api/card/" & card_id & "/query/csv"`), though in this case `card_id` is a function parameter, so the risk surface depends on callers.

**Recommendation:** Remove the dead code to reduce the attack surface and maintenance burden. If it is needed in future, reintroduce it with the security improvements described above.

---

## Risk Summary Table

| # | Severity | Location | Issue |
|---|----------|----------|-------|
| 1 | CRITICAL | `Metabase.pq:54` | JSON injection via username/password at authentication |
| 2 | HIGH | All `Web.Contents` calls | No HTTPS enforcement — credentials sent in cleartext |
| 3 | HIGH | `Metabase.pq:5,59,...` | SSRF via unvalidated `metabase_url` parameter |
| 4 | HIGH | `Metabase.pq:188,210` | JSON injection via API-sourced IDs in dataset queries |
| 5 | MEDIUM | `Metabase.pq:94` | JSON injection via collection names from API |
| 6 | MEDIUM | `Metabase.pq:19` | Session tokens never invalidated (no logout) |
| 7 | MEDIUM | `Metabase.pq:210` | Malformed JSON — extra `}` causes row count failures |
| 8 | LOW | All `Web.Contents` calls | HTTP errors declared but never checked |
| 9 | LOW | All `Web.Contents` calls | No HTTP timeout configured |
| 10 | LOW | `Metabase.pq:110-128` | Dead code (`Metabase.Card`) never called |

---

## Recommended Priority Order

1. **Fix JSON injection in `UsernamePasswordAuth`** — use `Json.FromValue` for auth payload.
2. **Enforce HTTPS** — reject non-HTTPS URLs before making any network request.
3. **Fix malformed JSON in `Metabase.TableRows`** — remove the extra `}`.
4. **Replace all manual JSON string concatenation** — use `Json.FromValue` throughout.
5. **Add HTTP error checking** — inspect `Response.Status` metadata after each request.
6. **Implement session logout** — call `DELETE /api/session` on disconnect.
7. **Add request timeouts** — configure `Timeout` on all `Web.Contents` calls.
8. **Remove dead `Metabase.Card` function**.
