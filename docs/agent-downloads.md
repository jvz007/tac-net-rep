# Agent downloads (Core 1.18.37, public installer in 1.18.39, per-server address in 1.18.60, agent API address in 1.18.69)

Core 1.18.37 lets a module hand one of its own files, such as an agent installer, to one device. The capability is `core.agent_downloads` 1.0.0. It needs framework >=1.18.37. It is additive: nothing existing changed.

Core 1.18.39 raises the capability to 1.1.0 and adds the public Endpoint Agent installer (AD-74): `publish_installer`, `unpublish_installer` and one fixed address that needs no sign-in. See The public installer below. The 1.0.0 calls, route and error codes are unchanged.

Core owns the check and the delivery. The module owns the file and what it means. Core never reads the file's meaning, keeps no copy and never chooses which file a device gets.

## What you get

* A module asks for a short link for one device and one file. It gets back a URL.
* The module sends that URL to the device through its own channel.
* The device fetches the file with its agent token. Nobody else can use the link.

## The two calls

Call them after `has_capability('core.agent_downloads')`. Both are sync: call them from a Celery task or a request thread. Both take keyword arguments after `module_id`.

### `grant_download(module_id, *, agent_id, path, sha256, ttl_seconds=600)`

Returns `{outcome, url, path, expires, expires_in, reason}`. `outcome` is `ok`, `denied`, `invalid` or `unavailable`.

| Argument | Rule |
|---|---|
| `module_id` | Must equal the module Core verifies from the call stack. |
| `agent_id` | A Tactical agent id (letters, digits, dot, dash, underscore, up to 80 characters). |
| `path` | Absolute, no `..`, its own real path. See Where the file may be. |
| `sha256` | 64 lowercase hex characters. Keep the hash of each file in your own version store. |
| `ttl_seconds` | A whole number (not a boolean). Clamped to 30..900 seconds (15 minutes). |

A second grant for the same device and file replaces the first.

`invalid` reasons: `bad_agent_id`, `bad_sha256`, `bad_ttl`, `bad_path`, `outside_module_folder`, `symlink_refused`, `not_a_file`, `too_large`, `hash_mismatch`.

`unavailable` reasons: `cache_unavailable`, `host_unavailable`, `audit_unavailable`, `file_unavailable`, `path_unavailable`. Nothing is stored. Try again later.

### `revoke_download(module_id, *, agent_id, path)`

Returns `{outcome, revoked}`. It withdraws only your own grant for that device and file. `revoked` is false when there was nothing to withdraw.

## Where the file may be

Your own installed module folder, or `/var/lib/tec-tac/<module id>/`. The path must be given as its real path. No part of it below that folder may be a symlink. The file must be a regular file of 1 to 100 000 000 bytes. Core opens it without following symlinks, hashes it and refuses unless the SHA-256 matches.

## Who may call

Any verified, enabled, non-legacy extension, for its own files only. Core reads the caller from the call stack, never from the argument. Core itself and an unverifiable caller get `denied`. No module id is named in Core.

## The download route

`GET https://<host>/api/tfd/agent-downloads/<token>/`

The host is the first Django `ALLOWED_HOSTS` entry, as Tactical builds the agent's API host. If it is empty or a wildcard, `grant_download` returns `unavailable`.

The device sends two headers, exactly once each:

| Header | Value |
|---|---|
| `Authorization` | `Token <Tactical agent token>` |
| `X-Agent-Id` | the Tactical agent id |

Core checks them with the same code as the endpoint websocket (AD-54 E5) and shares its failure counters. The link token in the path is the second key. A link granted to one device never serves another.

| Answer | Meaning |
|---|---|
| `200` | The raw file, with `Content-Length`. |
| `401` | Identity refused, or a missing, repeated or malformed header. |
| `403` | The proxy says the connection was plain text. |
| `404` | Unknown, expired or other device's link, or the file changed. |
| `405` | Not a GET. |
| `429` | More than 10 failed checks a minute from one address or for one agent id. `Retry-After: 60`. |
| `503` | All 8 download slots are busy, a server fault, or the audit row failed. `Retry-After: 30`. |

Every refusal has an empty body. Core never sends a redirect. The link works again until it expires, is revoked or is replaced, so a download that broke can be retried.

## Load and safety

* At most 8 downloads are served at once across Core. Over that, the answer is `503` with `Retry-After`.
* Core hashes the file at every serve and sends the same open file it hashed. If the bytes, the size or the file itself changed since the grant, the answer is `404` and the grant is withdrawn.
* Grants live in Django's cache (Redis on a Tactical server), keyed by the hash of the link token. A cache restart drops open links. The module grants again. Nothing is written to the database.
* The link token is in the URL, so the web server's access log must not record this path in full. Core never logs it. Django's own request logger writes the path of a 5xx answer (the 503 case), so Core puts a filter on the `django.request` logger (`log_redaction.py`, 1.18.38) that rewrites `/api/tfd/agent-downloads/<token>/` to `/api/tfd/agent-downloads/<redacted>/` before any handler sees the record. It never drops a record: the status stays logged.

## Audit

Strict Core rows (module `core`, object `agent`, provenance `agent-downloads`). No row means no link and no byte:

* `custom:agent-download-granted`: requested by module, file name, size, SHA-256, ttl, expiry, replaced.
* `custom:agent-download-served`: the download started (the device is the actor). It does not say it finished.

Non-strict rows: `custom:agent-download-revoked`, and `custom:agent-download-refused` for an identity refusal. Never the link token, the link or the full path.

## The public installer (Core 1.18.39, capability 1.1.0)

One Endpoint Agent installer can be public, so a technician can fetch it from a browser or a script with no sign-in. It needs framework >=1.18.39. It is additive.

### Who may publish

Endpoint Agent Management (`endpoint-agent-management`). Core keeps a short list of publisher ids in code (`INSTALLER_PUBLISHERS`) and verifies the caller from the call stack. The caller must equal `module_id` and be on that list. Core itself, an unverifiable caller, a mismatch and every other module get `denied`. A generic "any module may publish" call is not built: it would let any module make a file public at an address with no sign-in. Widening the list is a decision for Johan.

### `publish_installer(module_id, *, path, sha256, version)`

Returns `{outcome, reason}`. `outcome` is `ok`, `denied`, `invalid` or `unavailable`. Sync: call it from a Celery task or a request thread.

| Argument | Rule |
|---|---|
| `path` | As for `grant_download`: inside your own folder, no symlink, a regular file of 1 to 100 000 000 bytes. The file name must end in `.msi` (any case). |
| `sha256` | 64 lowercase hex characters. Core hashes the file and refuses unless it matches. |
| `version` | A plain version such as `0.1.2` or `0.1.2-rc1`, up to 40 characters. |

`invalid` reasons: `bad_sha256`, `bad_version`, `bad_path`, `not_msi`, `outside_module_folder`, `symlink_refused`, `not_a_file`, `too_large`, `hash_mismatch`.

`unavailable` reasons: `store_unavailable`, `audit_unavailable`, `file_unavailable`, `path_unavailable`. Nothing is published.

Only one installer exists. A new publish replaces the old one. It is kept in one database row (table `core_published_installer`, migrations 0046 and 0047), so it survives a restart and a cache flush. Core stores the path, the size, the SHA-256 and the file's modified time (`mtime_ns`, migration 0047, Core 1.18.40), not a copy of the file.

### `unpublish_installer(module_id)`

Returns `{outcome, unpublished}`. It removes the installer only when it is yours. Nothing to remove is `ok` with `unpublished` false and writes no row.

### The address

`GET https://<host>/api/tfd/endpoint-agent/<part>/installer.msi`

The address has a random `<part>` that differs on every server (see "The first-install address" below). The old fixed address without a part was removed in Core 1.18.61 and answers `404` like any unknown path.

No sign-in, no code, no expiry. The MSI holds no secret: the agent it installs cannot connect without its own token. Core never redirects.

| Answer | Meaning |
|---|---|
| `200` | The raw file. Headers: `Content-Length`, `Content-Disposition: attachment` (the safe file name), `X-Content-SHA256` (the published hash), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Type: application/octet-stream`. |
| `403` | The proxy says the connection was plain text. |
| `404` | The part is wrong, short, long or old, nothing is published, or the file no longer matches: it changed, is a symlink now, is missing, or the publisher module is disabled or no longer installed. Empty body. The row stays, so the file is served again when the module is enabled. |
| `405` | Not a GET. |
| `503` | Both installer slots are busy, or a server fault. `Retry-After: 30`. Only a request that holds the right part can get it. Core's request log does not write the path of a `503` (1.18.61). |

Core hashes the file once, at publish, and stores its size and modified time with the hash. At every serve it re-checks the path and opens the file with the same descriptor it then sends. It reads the file again to recompute the SHA-256 only when the size or modified time differ from the published ones. A row published by 1.18.39 has no modified time: it is hashed once on its first serve, which stores the time. Someone who can write the publisher's folder and also set the modified time back could swap the bytes without a re-hash; that needs the same access that already controls the module's code.

The route has its own counter of 2 downloads in flight (the device route keeps 8), separate from the device route, so a flood of anonymous requests cannot block agent updates. The part is checked first, then the slot (1.18.61). A wrong or malformed part gets `404` and never takes a slot. A flood of well-formed wrong parts costs one indexed read of the settings singleton each, the same read a valid request makes. Once both slots are busy, a request that holds the right part gets `503` with `Retry-After: 30`. The per-address rate limit stays with the web application firewall.

### What is audited, and what is not

Publish and unpublish write strict rows (module `core`, object type `agent-installer`, provenance `agent-downloads`): `custom:agent-installer-published` (publisher module, file name, size, SHA-256, version, replaced version) and `custom:agent-installer-unpublished`. The row is written in the same transaction as the store. If it fails, the change is rolled back. Never a full path.

An anonymous download writes no row. The per-address rate limit and buffering for this address belong to the web application firewall (securityWAF).

### Web server

nginx and uwsgi must pass `GET /api/tfd/endpoint-agent/<part>/installer.msi` to Django. A static-file rule for `.msi` must not catch it. Keep response buffering on.

## The first-install address (Core 1.18.60, capability 1.2.0)

Capability `core.agent_downloads` moves to 1.2.0 (framework >=1.18.60). It is additive: nothing that worked before changes.

Every server now has its own first-install address:

`GET https://<host>/api/tfd/endpoint-agent/<part>/installer.msi`

`<part>` is 32 random URL-safe characters (`A-Z a-z 0-9 _ -`). Core makes it the first time the publisher asks for it and keeps it in its own runtime configuration. It differs on every server. It is not a runtime setting: no settings route returns it, and Core never logs it or writes it to an audit row.

The route is the only installer route. Before it takes a slot, Core checks that the part is 32 URL-safe characters (a wrong shape gets `404` with no store read), then reads the stored part and compares it with the one in the path in constant time. A wrong, short, long, non-ASCII or old part, or no stored part, gets the same empty `404` as "nothing is published". The anonymous route never writes. Until `publish_installer` or `installer_address` has run once on a server, the address answers `404`.

The part is a per-server address, not a credential. The MSI it serves is the public signed installer and carries no secret. The part is in the URL path, so nginx's access log still holds it. Core never writes it: the view logs reason codes only, and every `503` is answered so Django's request logger (`django.request`, which writes `Service Unavailable: <path>` into `django_debug.log`) writes nothing. As a second guard Core replaces the request path with `/api/tfd/endpoint-agent/<part>/installer.msi` before it answers.

### `installer_address(module_id)`

Returns `{outcome, url, reason}`. `outcome` is `ok`, `denied` or `unavailable`. Same caller rule as `publish_installer`: only the publisher, and `module_id` must equal the verified caller. Core itself, an unverifiable caller, a mismatch and every other module get `denied` with `url` None.

`ok` gives `https://<host>/api/tfd/endpoint-agent/<part>/installer.msi`. The host is the first Django `ALLOWED_HOSTS` entry, the host Tactical gives agents. `unavailable` reasons: `host_unavailable` (`ALLOWED_HOSTS` is empty or a wildcard), `store_unavailable`. Needs framework >=1.18.60. Sync: call it from a Celery task or a request thread.

`publish_installer`'s `ok` result now also carries `url` (the same value). It is None when the host or the store is unavailable, and it never fails the publish. The `denied`, `invalid` and `unavailable` results are unchanged.

### Regenerate (superuser only)

`POST /api/tfd/system/installer-address/regenerate/` with the body `{"confirm": true}`.

- Only an effective superuser. Anyone else gets `403` and one best-effort `deny` row (object type `agent-installer-address`, object id `installer_address`, reason `superuser_required`, never a value).
- A body without `"confirm": true` gets `400` and nothing changes.
- A superuser gets `200` with `{"regenerated": true}`. The part is never returned: the module shows the new address through `installer_address()`.
- The old address stops at once, because the route reads the stored part on every request. Install commands already copied stop working.
- One strict audit row is written in the same transaction as the change (action `modify`, module `core`, object type `agent-installer-address`, object id `endpoint-agent`; no before, no after, never the part). If the row fails, the new part is rolled back (`503`) and the old address still works.
- The same write throttles as the runtime settings apply.

### The fixed route is removed (Core 1.18.61)

`GET /api/tfd/endpoint-agent/installer.msi` is gone. It answers `404` like any unknown path. The capability stays at 1.2.0, because every operation is kept and `installer_address()` was already the only way to the address. Endpoint Agent Management 0.1.9 does not use the fixed route. Version 0.1.8 and older built it and stop working: install 0.1.9 first, then copy the install commands again.

## The agent API address (Core 1.18.69, capability 1.3.0)

Capability `core.agent_downloads` moves to 1.3.0 for one new read-only operation, `agent_api_address`. It is additive: every Endpoint Agent Management call, result key, route and audit row is unchanged.

### No second publisher yet

`INSTALLER_PUBLISHERS` stays `endpoint-agent-management`, as AD-74 signed it. A second anonymous installer publisher (Unified Agents, with its own public route and regenerate route) would widen what is served without sign-in. That needs Johan's signed AD-74 amendment, including the rate-limit condition for the new path. Until then Core has no `/api/tfd/tectac-agent/...` route and no `tectac-agent-address` regenerate route (both answer 404), and `publish_installer`, `unpublish_installer`, `installer_address` and `agent_api_address` deny `unified-agents`. The second installer row (`unified-agent`) and its settings column (migration 0055) stay in code, unused, so the amendment needs no new migration.

### `agent_api_address(module_id)`

Returns `{outcome: ok|denied|unavailable, url, host, reason}`. `url` is `https://<host>` with no path and no trailing slash, and `host` is the first Django `ALLOWED_HOSTS` entry, the host Tactical gives agents. Only a module in `INSTALLER_PUBLISHERS` (today `endpoint-agent-management`) may call it, and the verified caller must equal `module_id`; Core itself and everyone else get `denied` with `url` and `host` None. `unavailable` reason `host_unavailable`: `ALLOWED_HOSTS` is empty, a wildcard or not a host. It is read only: no store write, no audit row, nothing logged, never a part or a path. Widening the caller list is one change to `INSTALLER_PUBLISHERS`, and needs Johan's sign-off.

Tests: `tests/agent-downloads-unified-1.18.69.py`.

## Agent column on Core's own rows (Core 1.18.39)

Core's rows for a download that is granted, revoked or started pass the device's agent id to the audit writer (`audit.record(..., agent_id=...)`, see `docs/module-audit.md`). The Audit page then shows Agent, Client and Site on them. Identity refusal rows carry it only when the id is well-formed. Publish and unpublish rows are not about a device and carry none.

## What Core does not do

Range requests, resumable downloads, a file store, a per-file allow-list inside a module and a page for any of this. The module checks the file's own signature on the device.
