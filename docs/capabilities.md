# Tec-Tac Cross-Module Capability Registry

**Framework baseline:** 1.9.0+

The capability registry is the supported backend boundary between Tec-Tac modules.

```text
Consumer module
    -> tec_tac.capabilities
    -> public capability contract
    -> provider module
```

Backend modules must not import another module's private models/helpers, depend on its package layout, or call another Tec-Tac module through localhost HTTP.

## Public imports

```python
from tec_tac.capabilities import (
    register_capability,
    get_capability,
    has_capability,
    capability_status,
    list_capabilities,
    build_operation_context,
    CapabilityUnavailable,
    CapabilityDisabled,
    CapabilityVersionMismatch,
    CapabilityUnhealthy,
    CapabilityOperationError,
)
```

## Provider registration

Register from the provider extension's `AppConfig.ready()`.

```python
from tec_tac.capabilities import register_capability

register_capability(
    id="communicator.messaging",
    module_id="communicator",
    version="1.0.0",
    provider=communicator_service,
    description="Send endpoint communication through Communicator.",
    health=communicator_service.health,
    operations=("send", "endpoint_status"),
)
```

Capability IDs are stable and namespaced. For extension providers the ID must begin with `<module_id>.`.

The capability version is the public contract version, not the package version. A Communicator module `0.4.0` may expose `communicator.messaging` `1.0.0`.

### A replacement provides the replaced module's capabilities (AD-20, 1.17.9)

The capability id must begin with the provider module id and a dot. One exception: the honoured replacement of a core module (see `docs/module-replacement.md`) may register that core module's capability ids, and only the ids it lists in its manifest `capabilities`. Any other id still raises the same `must begin with provider module prefix` error.

Since 1.17.10 Core also checks what is registered against the manifest. A core module that declares `capabilities` registers exactly those ids (a server module too, since 1.17.11). A replacement registers a replaced id at the declared major version, with a minor.patch that is not lower. Otherwise Core logs one warning and registers nothing (it never raises out of `AppConfig.ready()`). Since 1.17.11 a refused registration also drops an earlier registration of the same id by the same module, so the name stays `capability-unavailable`; a registration owned by another module is never dropped.

`registered_mismatch` in `replacement_status` covers only replacement version refusals. A core or server module's undeclared-id refusal is logged once and nothing else.

Consumers do not change. They keep calling the same capability name. `capability_status` reports the module that registered it as the provider (`module_id`) and adds `replaces` (the replaced module's id, or `null`). While the replaced module is disabled and its honoured replacement has not registered a name, the state is `capability-unavailable` and the reason names the replacement. If the replacement stops being honoured while the process still holds its registration (the core module was enabled again), the capability is `capability-unavailable` until the worker restarts.

## Consumer lookup

Hard/runtime-required integration:

```python
from tec_tac.capabilities import get_capability

messaging = get_capability(
    "communicator.messaging",
    version=">=1.0.0,<2.0.0",
)
```

Optional integration:

```python
messaging = get_capability(
    "communicator.messaging",
    version=">=1.0.0,<2.0.0",
    required=False,
)

if messaging is None:
    # Disable/degrade only the communication feature.
    ...
```

Never cache an optional provider forever. Resolve/check it at the point of use when runtime availability matters.

## Availability and diagnostics

```python
status = capability_status(
    "communicator.messaging",
    version=">=1.0.0,<2.0.0",
)
```

States:

```text
available
missing
disabled
unhealthy
version-incompatible
capability-unavailable
```

The status includes provider module ID, installed module version, capability contract version, required version range, description, operations, health details and a readable reason.

The dict `capability_status` returns has exactly these keys (documented since Core 1.17.111; every key existed earlier, so this is additive). A new key is added only together with a new line here and in the contract row:

| Key | What it holds |
| --- | --- |
| `id` | The capability id that was asked for. |
| `module_id` | The module that provides the capability: the registering module, or for a capability nobody registered the module named by the id (or by the `module_id` argument). Automation Manager reads it for its "Managed by" message. |
| `available` | `True` only when `state` is `available`. |
| `state` | `available`, `missing`, `disabled`, `capability-unavailable`, `version-incompatible`, `unhealthy`, `health-reentrant` or `health-unchecked`. |
| `required_version` | The version range that was asked for, or `None`. |
| `installed_version` | The provider module's installed version, or `None`. |
| `capability_version` | The registered capability's own version, or `None` when it is not registered. |
| `description` | The registered description, or an empty text. |
| `operations` | A list of the registered operation names. |
| `metadata` | A copy of the registered metadata dict. |
| `reason` | Plain text for a state other than `available`, otherwise `None`. |
| `health` | The provider's health details, `{}` when there are none, or `{"checked": false}` for `check_health=False`. |
| `health_checked` | The `check_health` argument as a bool. |
| `replaces` | The core module a replacement registered this capability for, or `None`. |

Boolean check:

```python
if has_capability("communicator.messaging", version=">=1,<2"):
    ...
```

Registered capability diagnostics:

```python
rows = list_capabilities()
```

## Health callback

A provider may supply a lightweight health callback. It may return:

```python
True
False
(True, "reason")
{"healthy": True}
{"healthy": False, "reason": "provider offline", "queue": "down"}
```

Health callback exceptions are converted to `unhealthy`; they do not break registry discovery.

Provider health is not target health. For example, core can report that `communicator.messaging` is healthy, while Communicator remains responsible for deciding whether Messenger is installed on endpoint X.

## Errors

Required lookups raise framework-level exceptions:

```text
CapabilityUnavailable
CapabilityDisabled
CapabilityVersionMismatch
CapabilityUnhealthy
```

Providers/consumers may use `CapabilityOperationError` for a public capability operation that failed after successful resolution.

The exception carries a structured `.status` dictionary suitable for API, Scheduler, automation and audit diagnostics.

## Common operation context

Use the helper when one module calls another so providers can audit the source without knowing consumer internals:

```python
from tec_tac.capabilities import build_operation_context

context = build_operation_context(
    source_module="patching",
    source_action="patching.install-approved",
    source_run_id=str(run_id),
    requested_by="system",
)

messaging.send(..., context=context)
```

Common fields:

```text
source_module
source_action
source_run_id
requested_by
```

Providers may document additional fields but should not require consumer-private objects.

## Package dependency vs capability dependency

Module package dependencies remain declared in `tec_tac.json`:

```json
{
  "optional_dependencies": {
    "communicator": ">=0.4.0,<1.0.0"
  }
}
```

That controls module lifecycle/version planning.

At runtime, resolve the public capability separately:

```python
get_capability("communicator.messaging", version=">=1,<2", required=False)
```

These versions intentionally describe different contracts.

## Lifecycle behaviour

Capability availability is evaluated at lookup time against live module state.

- disabled provider -> unavailable immediately;
- missing/removed provider -> unavailable;
- incompatible capability contract -> unavailable;
- unhealthy provider -> unavailable;
- optional consumer integration -> soft fail only that feature.

Module install/upgrade/removal and Module Manager enable/disable refresh the Celery worker so capability and scheduled-action registrations are consistent between Django requests and unattended jobs.

## Scheduler use

A scheduled action handler consumes capabilities exactly like normal backend code:

```python
def install_approved_patches(context):
    communicator = get_capability(
        "communicator.messaging",
        version=">=1,<2",
        required=False,
    )

    if communicator:
        communicator.send(
            ...,
            context=build_operation_context(
                source_module="patching",
                source_action=context["action_id"],
                source_run_id=context["run_id"],
                requested_by="system",
            ),
        )
```

No browser token or localhost HTTP call is involved.

The Scheduler still owns recurrence, execution, retry, history and concurrency. The provider owns its business operation.

## HTTP boundary

Authenticated capability discovery endpoints:

```text
GET /api/tfd/capabilities/
GET /api/tfd/capabilities/<capability-id>/
GET /api/tfd/capabilities/<capability-id>/?version=>=1,<2
```

These endpoints are metadata-only by default and do not execute provider health callbacks. This keeps ordinary authenticated discovery read-only with respect to downstream systems.

Operators with `core.privileged_operations` may explicitly request live provider health evaluation:

```text
GET /api/tfd/capabilities/?live=true
GET /api/tfd/capabilities/<capability-id>/?live=true
```

A non-privileged caller that requests `live=true` receives HTTP 403 before any provider health callback is executed. Payloads expose `health_checked` (and list responses also expose `live`) so callers can distinguish metadata-only state from an active provider-health result.

Use HTTP from the Tec-Tac browser UI, an external system, or another host/process.

Inside the Tec-Tac Django/Celery backend, use Python imports from `tec_tac.capabilities`.
## Live discovery/export

Framework 1.10.0 includes registered capabilities in the Developer Contract catalog and its Markdown/Text exports. This is intended for module developers and coding agents; it does not expose provider-private implementation objects. See `docs/developer-contracts.md`.



## Framework-owned Core capabilities

Capability providers may also be owned directly by Tec-Tac Core rather than an installed extension. Core-owned IDs use the `core.` namespace and are always resolved against the framework runtime rather than Module Manager installed/enabled state. The first privileged Core provider is `core.server_backup` `2.x`; see `docs/server-backup-capability.md`.


## Core endpoint transport

`core.endpoint_transport` 1.0.0 (framework >=1.17.90) is the endpoint agent websocket: `register_owner`, `request`, `send_many` and `presence`, for the one owning module `endpoint-comms` only (Core verifies the caller; `nats-comms` is accepted until the dev server has moved). See `docs/endpoint-transport.md`.

## Core probe transport

`core.probe_transport` 1.4.0 is the Network Probe websocket `/ws/tfd/network-probe/` and, since 1.1.0 (framework >=1.18.47, additive), the Engineer Console tunnel. 1.4.0 (framework >=1.18.58, additive): the `issue_tunnel_ticket` spec takes `permissions`, a list of 1 to 4 distinct `networkprobe.` codes that must all hold (at the ticket, the Console connect and every re-check); the single `permission` is the compatibility path (`docs/probe-transport.md`, "Permission lists (1.4.0)"). 1.3.0 (framework >=1.18.53, additive): the Engineer Console certificate. `issue_tunnel_ticket` answers `denied` with the code `console_certificate_required` for a person with no valid certificate; the Console connect carries a certificate and a proof, and a revoked certificate or a replaced CA ends the live sessions (details in `docs/probe-transport.md` and `docs/console-certificates.md`). No operation or argument changed. 1.2.0 (framework >=1.18.50, additive): `set_tunnel_site`, the optional `site_id` of the ticket spec (Core then ends a tunnel session whose engineer loses the probe's site, ended_by core with detail `scope_lost`) and `site_id` in `tunnel_status` rows. 1.0.0 (framework >=1.18.46): `register_owner`, `request`, `send`, `presence` and `disconnect`. 1.1.0 (framework >=1.18.47): `issue_tunnel_ticket`, `end_tunnel`, `end_tunnels_for_probe` and `tunnel_status`, and the two tunnel routes `/ws/tfd/probe-tunnel/` (Console) and `/ws/tfd/network-probe/tunnel/` (probe). For the one owning module `networkprobe` only (Core verifies the caller). It shares no code, cache key, group or credential with the endpoint transport. See `docs/probe-transport.md`.

## Core console session

`core.console_session` 1.0.0 (Core 1.18.56, framework >=1.18.56) lets a module take a request from the Engineer Console. One operation, `console_info(request)`, answers `{serial, short_serial, pc_label}` for a request the Console authenticated and `None` for anything else; it never returns a token, a digest or a key. The module lists `tec_tac.console_sessions.ConsoleSessionAuthentication` as the route's authentication class and `ConsoleSessionAuthenticated` as its permission, after `has_capability('core.console_session')`, then checks its own permission as always. Every Console request carries a signature of its own bytes; the Console token is refused on every other route. A module never sees a token, a code, a certificate or a key and never writes a Console session. See `docs/console-sessions.md`.

## Core access events

Access events are Core-internal and not registered as a capability (Core 1.18.51). Core 1.18.50 offered them as `core.access_events` 1.0.0; 1.18.51 withdraws that capability, its two contract rows and the public Signal, and the capability check for it answers no. No module may connect to, read or raise them: Core checks each caller, and a call from module code is refused. Core's tunnel relay reads its own marker. The checks stop ordinary module calls; hostile code that forges file names or writes the shared cache directly is a signed-module-review matter. Johan decided on 25 November 2026 that modules may listen only in a declared form (the manifest names it, the review checks the reason, the admin sees it at install). That form is built the first time a module needs it; until then there is none. See `docs/access-events.md`.

## Core agent downloads

`core.agent_downloads` 1.0.0 (framework >=1.18.37) hands one file a verified module owns to one device over HTTPS: `grant_download` and `revoke_download`. Any enabled extension may use it for its own files only (Core verifies the caller). The device proves itself with its agent token and agent id. Since 1.1.0 (framework >=1.18.39, additive) Endpoint Agent Management alone may also `publish_installer` and `unpublish_installer`: one public `.msi`, served without sign-in and re-hashed at every download. Since 1.2.0 (framework >=1.18.60, additive) the publisher also gets `installer_address()`, a different first-install address on every server (`/api/tfd/endpoint-agent/<part>/installer.msi`, 32 random characters), and `publish_installer`'s ok result carries it as `url`; a superuser regenerates it. The fixed route `GET /api/tfd/endpoint-agent/installer.msi` is removed (Core 1.18.61, the capability stays 1.2.0) and answers 404; the part address is the only installer route. See `docs/agent-downloads.md`.

## Core sandbox

`core.sandbox` 1.1.0 (framework >=1.17.116) runs a signed module's declared program as an unprivileged, resource-limited process that cannot see the server's files or reach the server itself or private networks. `status(live=False)` and `describe(runner_id)` are real. Since 1.17.118 the launch path is built (`start` returns a `RunHandle`, `run` waits, `cancel` stops) behind the kill switch. Since 1.18.27 (capability 1.1.0) the readiness gate is built: `start` and `run` refuse with the new error `sandbox_not_ready` (HTTP 503) when the server's selftest is not ready, and `cancel` is not gated by readiness. `status()` gains the additive key `active` (`enabled` and `ready` and `canary_ok`). The kill switch is on since Core 1.18.28 (AD-65 amendment, Johan, 20 November 2026), so `status()` answers `enabled` true. `start` and `run` refuse with `sandbox_not_ready` (HTTP 503) until the selftest is ready and a full canary has passed for this Core build and selftest run; `sandbox_disabled` is raised only if the constant is forced off. A later selftest, such as the one every install or update runs, makes `canary_ok` false until the canary runs again. `status()` gained `slots_total`, `slots_used`, `canary_ok` and `canary_at`; the routes `GET /api/tfd/system/sandbox/status/` and `POST /api/tfd/system/sandbox/runs/<run_id>/cancel/` and the permissions `core.sandbox.view` and `core.sandbox.manage` are new. The ai module (0.8.5 and newer) is the first module that uses it. Since Core 1.18.29, Core runs the canary at the end of an install or update and re-verifies a module's runners after its server-maintenance action job ends. See `docs/sandbox-capability.md`.

## Core server maintenance

`core.server_maintenance` is the generic durable privileged-job capability. See `docs/server-maintenance-capability.md`. It exposes registered actions only; it does not provide arbitrary root-shell execution.

### Metadata-only discovery

### Health checks that call each other (since 1.17.58)

A provider's health callback may ask for the status of another capability, and that provider's callback may ask for the first one. Before 1.17.58 that loop
recursed until the web worker was killed (a dev-server request held a worker for 300 seconds). Core now keeps, per thread, the ids whose health callback is running.
A nested `capability_status` for an id already running, or nested more than 8 deep, returns at once with:

```json
{"available": false, "state": "health-reentrant", "reason": "Capability health check re-entered: A -> B -> A"}
```

The reason names only capability ids, never provider text. `get_capability` raises `CapabilityUnhealthy` for it, and that class's `state` stays `unhealthy`, so a caller that
handles `unhealthy` needs no change. A caller that compares the status dict's `state` against a list of names should treat any state other than `available` as not available.
The stack is always popped, even when a callback raises, and it is per thread: another thread is unaffected. `check_health=False` never runs a callback, so it is unchanged.
A provider should still not call another capability's status from its health callback when it can avoid it. Test: `tests/capability-health-reentrancy-1.17.58.py`.

`check_health=false` is discovery-only. Core returns registered capability metadata without calling provider health callbacks, but it reports `available=false`, `state=health-unchecked`, and `health_checked=false`. Runtime callers must use the default live health check before treating a capability as available.

`core.caller_identity` 1.0.0 (Core 1.17.21): the verified identity of the module whose code is calling a provider. See `docs/caller-identity.md`.

`core.event_jobs` 1.1.0 (Core 1.17.45; 1.1.0 in 1.17.47 verifies the caller of every publish): event-started, time-limited system jobs a module publishes from a signal. Core stores, retries, limits and audits them. See `docs/event-jobs.md`.

`core.system_actions` 1.2.0 (Core 1.17.68, additive: `delegable_to` and five delegation operations; 1.1.0 in Core 1.17.66; 1.0.0 in Core 1.17.61): typed Tactical functions that Core runs unattended for a named owner, in groups of at most 2000 endpoints, at most once per group, with one strict audit row per group. A person who creates or edits a schedule for one gets the permission, Tactical flags and scope check and one plain Yes or No (`describe_confirmation`); a person-started run keeps every re-check; a scheduled run is not re-checked against its creator. Three table rows today (winupdate scan and install, and scripts.run). Since 1.17.68 a module-owned target type reads as endpoints through a resolver its module registers, a schedule keeps the scope its person had and moves to the next editor, and one module may start another's scheduled install through a grant a person confirmed once. See `docs/system-actions.md`.

`core.system_actions` 1.6.0 (Core 1.17.111, additive; the operations are unchanged): a module's own Scheduler person action (listed in its signed manifest under `scheduler_person_actions`) can be named in a delegation grant for the one pair Core's allow-list names, owner module `maintenance` and action `wapm.profile-install` (AD-43). The provider registers it with `register_scheduled_action(..., delegable_to=("maintenance",))`. Needs framework >=1.17.111. See `docs/system-actions.md`, "Delegating a person action".

`core.patch_lockdown` 1.0.0 (Core 1.17.68, read-only `status()`): whether Tactical's own patch policy is switched off because a replacement of Windows Patching (Advanced Patch Management) is honoured. On while that replacement is honoured and does nothing otherwise (AD-41, Johan, 21 October 2026). See `docs/patch-lockdown.md`.

`core.module_dependants` 1.0.0 (Core 1.17.71, `dependants()`): which installed modules name the calling module in their signed `dependencies` or `optional_dependencies`. Answers only about the caller itself, fails closed. See `docs/module-dependants.md`.

`core.result_checks` 1.0.0 (Core 1.18.44, `register_reader()` and `start()`): follow a bulk run after the page is closed and tell the person once when the results are in. States and exit codes only, no output text; the reader runs as the person; only the reader's own module may start a check. See `docs/result-checks.md`.

`core.client_address` 1.0.0 (Core 1.18.6, additive, read-only `client_address(request)`): the address of a request as Core itself resolves it, with Core's own trusted proxy list and no policy argument. An empty string means unknown, and the consumer refuses. Needs framework >=1.18.6. See `docs/client-address.md`.

`core.stored_scope` 1.0.0 (Core 1.18.65, additive: `require_stored_scope`, `stored_scope_allowed`, `require_row_in_scope`): checks that a person may still use the client, site or endpoint a module's own stored row names. The ids come from the stored row, never a request body. A missing and an out-of-scope record raise the same refusal. Needs framework >=1.18.65. See `docs/stored-scope.md`.

`core.audit_outcome` 1.0.0 (Core 1.18.65, additive: `record_outcome`, `audited_change` in `tec_tac.audit`): one audit row for a success, a refusal (`deny`) and a failure (the declared action with `metadata.result` `failed`). A refusal or failure row survives the rollback of the change it describes; a success row never outlives its change. Needs framework >=1.18.65. See `docs/audit-outcome.md`.

`core.job_outcome` 1.0.0 (Core 1.18.65, additive: `done`, `failed`, `unknown`, `from_exception`, `settle`): a job ends done, failed or unknown. A Scheduler handler that returns a `JobOutcome` ends its run succeeded or failed, never retried; unknown is stored as a failed run with `error_type` `OutcomeUnknown`. Needs framework >=1.18.65. See `docs/job-outcome.md`.

`core.user_directory` 1.0.1 (Core 1.18.67, tightened in 1.18.68 so a person also needs Tactical's `can_list_accounts`; additive: `search_people`, `get_person`, `get_people`): a read-only directory of active people (id, username, name, role) for a module on Core's own caller list (today hadedaremote), so the module stops reading the user model. People are not client-scoped in Core today. Needs framework >=1.18.67. See `docs/user-directory.md`.
