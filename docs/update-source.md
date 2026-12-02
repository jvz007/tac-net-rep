# Remembered update source

Core remembers where each system component gets its updates. The System Updates page uses it, so a server that follows a branch keeps following it after a reload.

There are two components: `framework` (Core) and `ui`. Each has a source:

```json
{ "type": "release", "ref": null }
{ "type": "branch",  "ref": "dev" }
```

The default is `release` with `ref` null. It means "the latest stable GitHub release", which is how updates worked before 1.17.2.

## Read and change it

`GET /api/tfd/system/update-source/` is open to any signed-in user.

```json
{
  "update_sources": {
    "framework": { "type": "branch", "ref": "dev" },
    "ui": { "type": "release", "ref": null }
  },
  "updated_at": "2026-10-08T12:00:00+00:00",
  "updated_by": "alice"
}
```

`GET /api/tfd/system/updates/` also returns `update_sources`, so the System Updates page gets it in the call it already makes.

`PATCH /api/tfd/system/update-source/` changes one component:

```json
{ "component": "framework", "type": "branch", "ref": "dev" }
```

Who may change it: an effective superuser only (Django superuser, or a role marked superuser). Anyone else gets 403 before the body is read. `core.runtime_settings.manage` and `core.privileged_operations` no longer cover the update source (tightened in 1.17.5; they did in 1.17.2 to 1.17.4). Staging and installing still need `core.privileged_operations`.

Rules:

- `component` is `framework` or `ui`. `type` is `release` or `branch`.
- A branch name is at most 200 characters and uses only letters, digits and `. _ / -`. It has no `..` or `//`, does not start with `-` or `/`, and does not end with `/`, `.` or `.lock`.
- For `release`, `ref` is ignored and stored as null.
- Unknown fields get 400.
- Core does not check the branch against GitHub when you save. Saving works offline. A wrong name shows up as `branch_error` on the next check.
- A change writes one strict Core audit row (module `core`, object type `update_source`, object id the component, action `modify`) with the source before and after. It is written in the same transaction. If the audit write fails, the change is rolled back.
- Setting the value it already has changes nothing and writes no audit row.
- Writes share the runtime-settings limits: 10 a minute and 200 a day for each user and IP.

Changing the source does not stage or install anything. Staging and installing still need `core.privileged_operations`. Every signed-release and trust-policy check still applies to the package that is staged.

## Checking for updates

`GET /api/tfd/system/updates/online/?component=framework` uses the saved source.

For a `release` source the answer is the same as before 1.17.2.

For a `branch` source (1.17.3) the branch is the primary answer. The answer keeps every existing key, but `latest_release` is `null`. It adds `source`, `branch`, `branch_error` and, from 1.17.4, `stable_release`:

```json
{
  "source": { "type": "branch", "ref": "dev" },
  "branch": {
    "ref": "dev",
    "head_commit": "<40 hex>",
    "head_short": "a1b2c3d",
    "head_date": "2026-10-08T09:30:00Z",
    "installed_commit": "<40 hex or null>",
    "installed_short": "a1b2c3d",
    "installed_source": { "type": "branch", "ref": "dev" },
    "state": "same",
    "differs": false,
    "basis": "commit",
    "head_version": null,
    "installed_version": null
  },
  "branch_error": null,
  "stable_release": { "tag": "v1.17.3", "name": "1.17.3", "published_at": "...", "html_url": "...", "commit": "<40 hex>", "release_trust": {}, "operation": "upgrade" }
}
```

- `head_commit` and `head_date` come from GitHub's branch API. They are cached for 5 minutes in the release cache file. `force=1` skips the cache.
- `state` is `same`, `differs` or `unknown`. `differs` is `true`, `false` or `null` to match.
- A branch failure sets `branch_error` only. It never hides `stable_release`.
- `basis` says how `state` was decided: `commit` (an install recorded the GitHub commit), `version` (the VERSION fallback below) or `null` (unknown). `head_version` and `installed_version` are set only when the VERSION fallback was tried. All three are new in 1.17.3.

### The stable release under a branch (1.17.4)

A branch source still shows the latest stable release, as secondary information. It is `stable_release`, with the same shape as `latest_release` (tag, name, publication date, link, exact commit, release trust and the operation: install, upgrade or downgrade). `latest_release` stays `null`.

- Core fetches it with the same GitHub calls, the same 24-hour release cache and the same stale-on-error behaviour as a release source. `force=1` bypasses the cache.
- `checked_at`, `cache` and `release_error` describe that release check.
- A release failure sets `release_error` only. It never sets `branch_error`. A failure to write the release cache also reads as `release_error`, not a server error.
- When GitHub fails and an older release is cached, the cached release is returned as stale in `stable_release`.
- `GET /api/tfd/system/updates/` returns the cached row without calling GitHub. For a component whose saved source is a branch, `release_cache[component]` has `latest_release` null, `stable_release` (the cached row, or null) and `source`. The page can show the secondary line on first load. Before 1.17.4 this call returned the cached release as `latest_release` under a branch source.
- A release source, or no source, gets exactly the answer it had before: no `stable_release` key.

### How "installed" is known

Core first compares the branch head with the GitHub commit recorded when the component was last installed. When that commit exists it decides (`basis` is `commit`). The install job now carries the source of the staged package (type, repository, ref and commit). The root helper copies a sanitised copy into the history row.

Core cannot use the `source_git` commit for this. The root helper commits the verified files to a local branch, so that SHA is local and never equals GitHub's.

The state is `unknown` when the most recent successful install of the component:

- was an offline upload,
- came from a different repository, or
- was made before 1.17.2, so it has no recorded commit.

Stage and install the branch once with 1.17.2 or later and the check becomes exact.

### The VERSION fallback (1.17.3)

When no install recorded a commit, Core reads the `VERSION` file at the branch head commit and compares it with the installed `VERSION`. Equal gives `same`. Not equal gives `differs`. `basis` is `version`.

This is weaker than a commit match. A branch can gain commits without a VERSION bump, so a version match can read `same` while the commits differ. Treat `basis: "version"` as "probably the same", not proof.

The state stays `unknown` (`basis` null) when the head VERSION cannot be read (not found, a GitHub error, bytes that are not text), when the installed VERSION is missing, or when either is not a plausible version string. A failed VERSION read never sets `branch_error`. The head VERSION is cached with the branch head for 5 minutes, keyed by the head commit. `force=1` bypasses it. A status check makes at most one extra GitHub call.

## Staging

`POST /api/tfd/system/updates/online/stage/` with no `source_type` uses the saved source (and its `ref`). An explicit `source_type` always wins. With no saved source, the default stays `release`.

## Picking a version (1.18.43)

`GET /api/tfd/system/updates/versions/?component=framework|ui` lists the builds on the saved source, newest first. On a branch source it reads the 100 newest commits and keeps those whose message is a plain version such as `1.18.42` (a `-N` rebuild label is skipped). On a release source it reads the published releases (drafts and prereleases skipped). Each row is `{version, commit, date, operation, installable, reason}`. A release row has `commit` null; Core resolves the tag when you stage it.

`POST /api/tfd/system/updates/online/stage/` with `source_type: "version"`, `version` and optionally `commit` stages that exact build. The version must be a row of the list Core reads at that moment, or the stage is refused with 409 `stale_candidate`. The tree must carry a valid signed release file. Core never falls back to an unsigned or legacy tree here. The root helper still re-verifies it.

A downgrade has three limits, for every package however it arrives (list, stable release or offline upload). It is refused when it is below the highest minimum an installed module needs (`requires.framework` or `requires.ui`), when a Core build lacks a migration this server already applied (restore the server backup instead), or when a Core build is outside the installed UI's `requires.tec-tac-framework` range (downgrade the UI first). Anything Core cannot read counts as a refusal.

A Core package can also name the oldest module version it works with, as `requires.modules` in `tec_tac_package.json`, for example `{"endpoint-agent-management": ">=0.1.9"}` (Core 1.18.62). This applies to every Core package, whatever the operation, not only a downgrade. The preview refuses the package when an installed module is older, with a plain sentence such as "Core 1.18.62 needs Endpoint Agent Management 0.1.9 or newer; this server has 0.1.8. Update that module first.", and lists the module in `compatibility` as `modules.<id>`. A module that is not installed never blocks. A malformed value, or an installed module whose `tec_tac.json` cannot be read, refuses too. Older Cores ignore the key. The diagnostics check `core.modules.minimum` gives the same warning for a server that already runs the Core.

## Python

`tec_tac.runtime_settings.get_update_source(component)` returns `{type, ref}`. It never raises. A missing or invalid stored value reads as the default.

Storage is the `update_sources` JSON column on `TecTacRuntimeConfig` (migration `0025_runtime_update_sources`).

## Where the GitHub token is sent (1.17.73)

Core reads the token file (`GITHUB_TOKEN_FILE`) as before and adds an `Authorization` header to GitHub requests: the release and branch checks, the VERSION read and the repository archive download.

- The token goes only to `api.github.com`, `github.com` and `codeload.github.com`, over https, on the default port. A staged zipball starts at `api.github.com` and ends at `codeload.github.com`, so codeload receives the token.
- A redirect to any other host, or to a host with a port other than 443, is followed without the `Authorization` header. The other headers stay.
- Only https is followed. A redirect to http, file or ftp is refused with "GitHub redirected to a non-HTTPS address; the download was refused." A first address that is not https is refused too.
- At most 5 redirects are followed. The sixth is refused with "GitHub redirected too many times; the request was refused."
- Neither message holds the token or the address. Proxy settings from the service environment work as before.

