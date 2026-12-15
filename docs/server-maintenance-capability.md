# Core Server Maintenance Capability

`core.server_maintenance` is the framework-owned durable privileged job contract for generic server maintenance.

## Public capability

Capability ID: `core.server_maintenance`

Version: `1.2.0` (1.1.0 since Core 1.17.17, 1.0.0 before; still major 1 and additive; ask for `>=1.1,<2` and framework `>=1.17.17`, or `>=1.2,<2` and framework `>=1.17.112` to use `send_signal`)

Operations:

- `start(action, parameters=None, context, user=None)`
- `get_job(job_id, context=None)`
- `cancel(job_id, context, user=None)`
- `list_jobs(status=None, action=None, limit=100, include_output=False, context=None)`
- `list_actions(context=None)`
- `send_signal(job_id, name, context, user=None)` (since 1.2.0, Core 1.17.112)

Since 1.17.17, `parameters=None` means no parameters. Before, `start` refused it with "parameters must be an object". `user` is new in 1.1.0 and is the person a permissioned action runs for (see below).

Jobs are file-backed under `/var/lib/tec-tac/server-maintenance` and privileged execution runs in a detached systemd transient unit. The job therefore does not belong to Django, Celery, NATS, nginx, or the requesting HTTP connection.

## Security boundary

Modules never submit shell text, an executable path, environment variables, or a working directory. They may only start an action that an administrator has already registered.

Registered action manifests live under `/etc/tec-tac/server-maintenance/actions.d`. An administrator can register one by hand (below). Since 1.17.17 a signed module can also register its own actions when it is installed, with no manual root step (see "Registering from a module manifest"). Executables must live under `/usr/local/lib/tec-tac/server-maintenance/actions`, be root-owned, executable, and not group/world writable. The root helper re-validates the manifest and typed parameters immediately before execution.

The Tactical service account receives sudo permission only for:

- `tec-tac-server-maintenance --dispatch <job-id>`
- `tec-tac-server-maintenance --cancel <job-id>`

It does **not** receive sudo permission for action registration, unregistration, arbitrary commands, or a root shell.

Administrators register an action as root:

```bash
sudo tec-tac-server-maintenance --register /root/my-action.json
```

Action registration is itself audited. The root helper has two more modes, `--register-module <module-id>` and `--unregister-module <module-id>`. Only Core's root module job helpers call them. The Tactical account's sudo rule does not reach them.

A registration manifest has this shape:

```json
{
  "id": "vendor.rotate-certificate",
  "revision": "1",
  "description": "Rotate a registered certificate",
  "executable": "/usr/local/lib/tec-tac/server-maintenance/actions/vendor-rotate-certificate",
  "argv": ["--certificate", {"param": "certificate_id"}],
  "parameters": {
    "certificate_id": {
      "type": "string",
      "required": true,
      "pattern": "^[A-Za-z0-9_.-]{1,128}$",
      "max_length": 128
    }
  },
  "timeout_seconds": 900,
  "success_exit_codes": [0],
  "enabled": true,
  "permission": "vendor.rotate",
  "owner_module": "vendor"
}
```

`permission` and `owner_module` are optional (since 1.17.17). An action with neither behaves exactly as before.

Supported parameter types are `string`, `integer`, `boolean`, and `enum`. Unknown parameters are rejected. Sensitive parameters may set `"sensitive": true`; their public job representation is redacted.

## Global maintenance lock

All jobs share one exclusive Core lock:

`/var/lib/tec-tac/server-maintenance/server-maintenance.lock`

A dispatched job may remain in `waiting_for_lock` while another maintenance job is running. Once acquired, the lock remains held for the complete privileged action and is released on success, failure, timeout, or cancellation.

One exception, since Core 1.17.112: an action whose module manifest says `waits_for_person: true` (see "Actions that wait for a person" below). Core does not take the lock for that job. The action program takes it itself.

## Operation context and RBAC

Capability callers must provide the standard Core operation context fields:

- `source_module`
- `source_action`
- `requested_by`
- optional `source_run_id`

Use `build_operation_context()` when calling from another module. For automation without a human operator, use a stable value such as `requested_by="system"`.

Core REST endpoints use `SessionAuthenticated` and require the Tec-Tac permission `core.privileged_operations` (a superuser passes). Earlier versions of this page said Tactical `can_do_server_maint`; the code has always checked `core.privileged_operations`:

- `GET /api/tfd/system/maintenance/actions/`
- `GET|POST /api/tfd/system/maintenance/jobs/`
- `GET /api/tfd/system/maintenance/jobs/<job-id>/`
- `POST /api/tfd/system/maintenance/jobs/<job-id>/cancel/`

## Actions with their own permission (since 1.17.17)

An action manifest may carry `permission`, a Tec-Tac extension permission code, and `owner_module`, the id of the module that owns the action.

Core enforces the permission itself, in `start()` and `cancel()`:

- `start(..., user=user)` needs a user who holds the permission. A superuser passes. No user, a failed lookup, an unknown permission code and a missing grant all refuse.
- A refusal raises `ServerMaintenancePermissionDenied` (a `ServerMaintenanceError`, classification `permission_denied`, with a `permission` attribute that names the code to ask for). It writes a best-effort Core audit row (action `deny`, object type `server_maintenance_action`, never the parameters) and creates no job file.
- `cancel(..., user=user)` applies the same check against the permission the job's action had when it started. A job file written before 1.17.17 uses the permission the registry declares now.
- A permissioned action whose `owner_module` is not enabled is refused with classification `action_disabled`. A superuser does not bypass this.
- An action with no permission, and a caller that passes no `user`, behave as in 1.0.0. `tacticalupdater` 0.2.0's hand-registered actions keep working.

The HTTP routes are stricter in the same way. `POST /api/tfd/system/maintenance/jobs/` and `POST .../<job-id>/cancel/` still need `core.privileged_operations`, and for a permissioned action they also need its permission. Without it the answer is 403 with a text that names the permission to ask for. This closes the direct route that anyone holding `core.privileged_operations` had to a permissioned action.

Denied means hidden (AD-12). `GET /api/tfd/system/maintenance/actions/` leaves out a permissioned action the caller does not hold, the job list leaves out its jobs, and the job detail answers 404 as for a job that does not exist.

`list_actions` rows add `permission` and `owner_module` (null when the manifest has none). Job rows add `permission` (null when the action needed none). The existing filtering of sensitive parameter defaults stays.

### AD-10 note

AD-10 says Core adds no separate actor check on privileged capabilities and leaves the permission to the module. This release makes Core check the permission itself for any action that declares one. It reads as an amendment to AD-10 and is recorded as CQ52 in `reviews/questions/core.md`, assumed answer (a), until Johan signs it off. Actions without a permission are unchanged.

## Registering from a module manifest (since 1.17.17)

A signed module declares its actions in `tec_tac.json`. No root script is run by hand.

```json
{
  "id": "vendor",
  "category": "server",
  "publisher_permissions": ["server_maintenance.register"],
  "permission_groups": {"Vendor": ["vendor.rotate"]},
  "server_maintenance_actions": [
    {
      "id": "vendor.rotate",
      "description": "Rotate a certificate",
      "permission": "vendor.rotate",
      "executable": "server_maintenance/actions/rotate.sh",
      "argv": ["--id", {"param": "certificate_id"}],
      "parameters": {"certificate_id": {"type": "string", "required": true, "pattern": "^[A-Za-z0-9_.-]{1,64}$", "max_length": 64}},
      "timeout_seconds": 300,
      "success_exit_codes": [0],
      "revision": "1"
    }
  ]
}
```

Rules, checked when the manifest is read (Python) and again by the root helper from the root-owned installed manifest. They are never read from job metadata:

- Extensions only, at most 32 entries.
- `id` begins with `<module_id>.` and is unique.
- `permission` is required and is one the same module declares in `permission_groups`.
- `executable` is a path relative to the module folder, below `server_maintenance/actions/`. No absolute path, no `..`, no symlink, and the file must exist.
- `argv` entries are literal strings or `{"param": "<name>"}`. `parameters` are typed (`string`, `integer`, `boolean` or `enum`). There is no shell text.
- The module declares `publisher_permissions` `server_maintenance.register`. The publisher that signs the package must hold it (AD-10). The existing trust gate already refuses an unsigned or wrongly signed package.
- `protected: true` keeps an action out of automatic registration (see below).

What happens on install:

1. The module job helper installs the files and syncs the runtime. Then it calls the root server-maintenance helper with `--register-module <module-id>`. This runs in the v2 helper (install, upgrade, bundle and batch install) and in the legacy helper (install), so both paths behave the same.
2. The helper reads `<extensions root>/<module-id>/tec_tac.json`. The module folder, the manifest and each executable on the way must be root-owned and not writable by a group or anyone else, and none may be a symlink. The installer removes group and world write from an installed module for this reason.
3. Each executable is copied into the Core action root under `<module-id>/` as a root-owned 0755 file. An action never runs from the module folder.
4. The registry file records `owner_module`, `owner_version`, `permission`, `executable_sha256` and `registered_by: module-manifest`. It is written atomically as root.
5. The module's registry files that the new manifest no longer declares are removed, with their executables, so an upgrade drops stale actions.
6. Every step is audited in the helper's JSONL log: `action.registered`, `action.unregistered`, `action.skipped_protected`, `module.actions_registered`.

Dispatch and run read the registry file back and compare the executable's SHA-256 with the recorded one. An executable that changed since registration fails closed.

A hotfix does not change the registered copy. It writes only under the module folder and never re-registers, so the executable Core copied at install keeps running, unchanged, until the module is installed again. The hash check guards that root-owned copy, not the module folder. (Before 1.17.18 this page said the action would stop. The code never did that.)

If registration fails, the install job fails with a plain message ("server-maintenance action registration failed for module X ... See the job log for the reason"). A failed install restores the earlier module code and then re-registers the restored version, or removes the module's actions when there was none. Uninstalling a module runs `--unregister-module`, which removes every action the module registered from its manifest (`registered_by: module-manifest`), their executables, and nothing of any other module's. Since 1.17.18 it never removes a hand registration: an action an administrator registered by hand stays, even when its `owner_module` names the module and even when it is protected. The same rule applies to the stale-action sweep of `--register-module`. To remove a hand registration, delete its registry file as an administrator.

**Since 1.17.62 (R-23): a hand registration that survives its module's removal is disabled.** A hand registration carries no hash, so its executable path (`<action root>/<module id>/...`) would run whatever a later package under the same module id puts there, without the administrator opting in again. `--unregister-module` now keeps the registry file but marks it `enabled: false` with `disabled_reason: module removed`, `disabled_module` and `disabled_at`, for every hand registration whose `owner_module` is the module or whose executable lies below the module's own action folder. The protected Tactical Updater actions are an example. What an administrator sees: `start()` refuses it with the `action_disabled` classification and the sentence "its module was removed. An administrator has to register it again."; `list_actions()` shows `enabled: false` and `disabled_reason: "module removed"`; dispatch and run in the root helper refuse it with the same reason. It is never runnable again until the administrator registers it again knowingly (`--register <manifest.json>`, or for the protected Tactical Updater actions `sudo bash register-protected-actions.sh`), which writes a fresh file. A registration the administrator had disabled already is left as it is. Module-manifest actions are removed as before, and the install path and every normal action are unchanged. The SHA-256 recheck at dispatch and run stays.

Disabling a module does not unregister its actions. `start()` refuses a permissioned action whose owner module is not enabled.

A module that declares no `server_maintenance_actions` is not affected: the job helper only asks the root helper to drop that module's earlier actions, and does nothing when the root helper is not installed.

## Running an action when the module is uninstalled (since 1.18.70, AD-90)

A module can name one of its own actions that Core runs once when the module is uninstalled. This is how a module takes its own server-side change back out (for example a package or a guard) without a manual step.

```json
{
  "requires": {"framework": ">=1.18.70"},
  "publisher_permissions": ["server_maintenance.register"],
  "server_maintenance_actions": [{"id": "vendor.cleanup", "...": "..."}],
  "uninstall_action": "vendor.cleanup"
}
```

Rules, checked when the manifest is read and refused at install otherwise:

- Extensions only. The value is **one string** `<module_id>.<action>`, not a list.
- It names an action in the same manifest's `server_maintenance_actions`. The action lists no `secret_inputs` (1.18.71: a root dispatch cannot hand secrets over). The module also declares `publisher_permissions` `server_maintenance.register`.
- The action runs with **no parameters**, so it may not have a required parameter without a `default`. A parameter with a default is fine. It may not set `waits_for_person`: an uninstall cannot wait for a person.
- An older Core refuses an unknown manifest key, so require `framework >=1.18.70`.

What happens at uninstall:

1. When the uninstall is queued, Core creates the action's job (status queued, not dispatched) for the person who uninstalls. A second remove of the same module is refused while one is queued, dispatched or running. The root remove job dispatches the job only after it holds the lifecycle lock and the remove checks have passed (1.18.71), once, with no parameters. That person needs the module-manager permission (`core.privileged_operations`), the same one the remove route needs. The action's own permission is not asked for, and the module need not be enabled. Core still checks that the action is the one the installed manifest names and that the module owns it.
2. The root remove job re-reads the installed manifest first: if the module is gone or no longer names the action, or the lock is held, the hand-back check fails or the dispatch fails, it deletes the never-started job and records `not_run`. Otherwise it waits for the action's job to finish before it removes any file, for the action's `timeout_seconds` plus 120 seconds for the maintenance lock queue (at most 2 hours). On a timeout it cancels the job and carries on.
3. The uninstall always carries on. A refusal, a failure, a timeout or a missing job only adds a plain sentence to `warnings` on the remove job and in the 202 response. The result (`succeeded`, `failed`, `timeout`, `not_found` or `not_run`) is written to `uninstall_action.result`; a result other than `succeeded` also adds one plain sentence to `warnings`. The failure reason carries only the terminal status and a classification word, never log text.
4. Core writes one audit row per such uninstall: action `uninstall`, object type `module`, metadata `job_id`, `uninstall_action` and `result` (`succeeded`, `failed`, `timeout` or `refused`), plus a plain reason when it did not succeed. Never a parameter or log text.

Changed HTTP (additive): the 202 body of `POST /api/tfd/modules/<id>/remove/` and the job record gain `uninstall_action` (`action`, `server_job_id`, `refused_reason`, `result`) and `warnings`. Both are absent for a module without the key. The `core.server_maintenance` capability stays at 1.3.0: the start is a Core-internal function, not an operation of the provider.

Since 1.18.71 there is no case where the action has run and the module stays installed because the remove job was not dispatched: the action starts only inside the root remove job. A remove job that could not be dispatched still gets one `uninstall` audit row (result `failed`, the action did not run).

### Protected actions

An action marked `protected: true` is never registered automatically. An administrator keeps the manual opt-in (`--with-protected` in the Tactical Updater's own script) for these. An administrator's hand registration of a protected action stays in place on upgrade. An action that an earlier version registered from the manifest and a later version marks protected is dropped. This is assumption (a) of CQ54 in `reviews/questions/core.md`.

### Sudo

The sudoers rule for the Tactical account allows `--dispatch`, `--cancel` and, since Core 1.17.112, `--signal`, and nothing else. `--register-module` and `--unregister-module` are reachable only from the root job helpers.

## Signalling a running job (since 1.17.112)

`send_signal(job_id, name, context, user=None)` posts a short named signal to a job that is running. Today Core starts a job with stdin closed, so a running action cannot otherwise be told anything. The first user is Certificate Management: a manual DNS-challenge renewal waits for a person, and the person says "Record added, continue".

- **Names.** Only `continue` and `abort`. Anything else is refused (`validation_failed`).
- **Manifest.** An action lists the names it accepts in `signals` (at most 2 different names from that set). An action that does not list a name can never receive it. A job that started before the upgrade has no recorded list and accepts nothing (`signal_not_accepted`).
- **Permission.** The same check as `cancel`: the caller needs the action's permission. A refusal writes the usual `deny` audit row and raises `ServerMaintenancePermissionDenied`.
- **State.** The job must be `running` (otherwise `job_not_running`).
- **Delivery.** Core writes `signal-requests/<job>.<name>.json` and calls the root helper with `--signal <job-id>` through sudo. The helper takes the accepted names from the root registry (never from the job file Tactical can write), requires the claimed job to be `running`, and creates one file, `running/<job>/signals/<name>`, with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600, at most 512 bytes. The parent folder is root-only. A second send of the same name does nothing and never overwrites. The helper removes the request file and records `signals: [{name, sent_at}]` on the job.
- **The action program** learns where to look from two environment variables the helper sets for an action that lists signals: `TEC_TAC_SERVER_MAINTENANCE_JOB_ID` and `TEC_TAC_SERVER_MAINTENANCE_SIGNAL_DIR`. It polls that folder for a file named after the signal. Nothing else in the child's environment changes. Core never reads a signal.
- **`abort` does not stop the job.** It is only a name the program may act on. Cancel stays the way to stop a job.
- **Audit.** One Core row per send: module `core`, action `run`, object type `server_maintenance_job`, object id the job id, metadata `job_id`, `action`, `name`, `owner_module`. Never the parameters. The helper also writes `job.signal_sent`, `job.signal_already_sent` and `job.signal_refused` to its own log.
- **Job and action rows** gain `signals` (names and times received), `accepts_signals` and `waits_for_person`. `list_actions` rows gain `signals` and `waits_for_person`.
- **Install.** `install.sh` creates `signal-requests` (2770, root:tactical, like `cancel-requests`) and adds `--signal *` to the sudoers line. A server that did not run `install.sh` again refuses `send_signal` with a plain `dispatch_failed` message.

## Actions that wait for a person (since 1.17.112)

An action may declare `waits_for_person: true` in the module manifest entry (default false). Without it nothing changes: Core holds the global lock for the whole job.

With it, `run_job` does not queue the job for the global lock. The job is `running` at once with `lock = {scope: global, state: program_managed, acquired_at: null}`. The child's environment gets `TEC_TAC_SERVER_MAINTENANCE_LOCK`, the path of the lock file. The action program must take `flock` on that file itself for the part that changes the server (a certificate renewal, an Nginx test and reload, service restarts) and release it by closing the file or exiting. The finished states and cancel are unchanged, and the lock state ends `released`. The systemd unit uses `KillMode=control-group`, so a lock the program holds is released when the group dies.

Why the program takes the lock and Core does not: Certbot's manual hook does the waiting inside one Certbot run, so the wait cannot be split off as a separate Core-run stage without rewriting the module.

Limits that keep it narrow:

- Only a signed module's manifest can set it. `--register` (an administrator's hand registration) refuses the key, and the helper honours it only for a registry file written by `--register-module`.
- `timeout_seconds` must be at most 14400 (4 hours). `registry.py` and the helper both refuse more.
- The executable is the root-installed, SHA-256-checked copy, as for every module action.

Core cannot enforce that the program really takes the lock. A job that waits and never takes it is the program's fault. It shows in the job log. Core does not police it.

## Secret inputs (since 1.17.113, capability 1.3.0)

Status: ON since Core 1.17.114 (AD-62, Johan, 10 November 2026). The provider metadata field `secret_inputs_enabled` is `true`. A module that needs it sets `requires.framework` to `>=1.17.114`. On a Core where the switch is off, an action that lists `secret_inputs` is refused with `secret_inputs_disabled` and nothing is read. A `secret_inputs` value in the registry that does not follow the rules below is refused with `action_invalid`.

A module's root program sometimes needs a secret, such as a DNS-provider credential or a certificate-manager API key. You keep it in `core.secrets` (see `docs/secret-store.md`). Core hands it to your own program without it passing through the job, `argv`, the environment or the logs.

Add the optional key `secret_inputs` to a `server_maintenance_actions` entry: a list of at most 8 entries, each `{"name": "dns-token", "required": true}`. A plain string is accepted and means required. Names follow `core.secrets`: `[a-z0-9][a-z0-9._-]{0,63}`, no repeats. The module needs `requires.framework` of `>=1.17.113`. There is no owner field. The owner is always the module that owns the action, so you can name only your own secrets. A hand registration (`--register`) cannot set the key.

What happens when someone starts the action:

1. Core reads each named secret inside its own process, before any job file exists. A required secret that is not configured refuses the start with `secret_not_configured`. One it cannot read refuses with `secret_unreadable`. Nothing is created in either case.
2. Core writes one strict audit row (module `core`, action `run`, object type `server_maintenance_job`, with the job id, action, owner module and the secret names, never a value) before it dispatches. A hand-over that cannot be audited is not made.
3. The values travel on the stdin of the existing `--dispatch` call. The sudoers line does not change.
4. The root helper writes each value to `/run/tec-tac/server-maintenance/secrets/<job id>/<name>` (folder `0700`, files `0400`, root). `/run` is memory only. The job file, `list_actions` rows and public jobs show the names only.
5. Your program gets one new environment variable, `TEC_TAC_SERVER_MAINTENANCE_SECRET_DIR`: the path of that folder. Read `<dir>/<name>`. It is set only for an action that lists `secret_inputs`.
6. The folder is removed when the job ends for any reason (success, failure, timeout, cancel, cancelled before it ran, worker error). The helper also sweeps the folder of any job that is finished or unknown whenever it starts work. A reboot clears `/run`.
7. After your program exits, the helper replaces the exact secret values in the job's three logs with `***`.

If the helper does not receive a required secret, the job fails with `secret_missing`.

What you must do: read the file and never print it. What Core cannot enforce: your program is trusted, signed code and could still leak the value (the log scrub only limits the damage in the logs, and it runs after the program exits). The Core worker also holds the plaintext in memory for the moment of the call, and Python cannot wipe it. An action that lists `secret_inputs` and was not registered by a signed module manifest runs without secrets and fails `secret_missing`.

## Durable job state

Public job state includes:

- job/action/status/stage and timestamps
- operation context
- redacted parameters
- global-lock state
- `exit_result` with success, exit code, signal, and timeout state
- structured `failure` classification and message
- bounded stdout, stderr, and lifecycle log output with byte counts/truncation markers

Failure classifications include `dispatch_failed`, `validation_failed`, `lock_failed`, `execution_failed`, `timeout`, `cancelled`, `cancel_failed`, and `worker_error`. Refusals before a job exists add `permission_denied`, `action_disabled` and `action_invalid`.

The helper also appends durable JSONL audit events to `/var/lib/tec-tac/server-maintenance/audit.jsonl`.

## Scope

This capability is generic Core infrastructure. It contains no Tactical update logic and does not prescribe what registered maintenance actions do.

## Letting a Scheduler run wait for a job (since 1.17.61)

A module's Scheduler handler that starts a server-maintenance job can return `pending_completion("server_maintenance_job", job["id"])` instead of waiting. Put `source_module` (your module id) and `source_run_id` (the handler context's `run_id`) in the operation context you pass to `start()`.

Core reads the job when the handler returns and fails the run (`PendingRefused`) unless the job exists and its context names your module and that run. The scheduler tick settles the run when the job is terminal, and it reads only the job's status, exit code and failure classification. It never copies output text or parameters into the run. `start()`, `cancel()` and the job file are unchanged. The step reads `_read_job` and `TERMINAL_STATES` and writes nothing here.

The binding is caller-asserted, so it stops mistakes and an honest module, not hostile signed code. See `docs/scheduler.md`.

## Being told when a job finishes (since 1.17.62)

A module that starts a job can have Core call its own handler when the job ends, with no page open. Register the event job `<module id>.server_job_finished` (`tec_tac.server_job_hooks.hook_job_id(module_id)`) with `core.event_jobs` from `AppConfig.ready()`. Core ties the job to your module through the `owner_module` of the action you started (set in the action manifest since 1.17.17), so no new manifest key is needed.

The handler receives `context["payload"]` with `job_id`, `action_id`, `status` (`succeeded`, `failed`, `cancelled` or `dispatch_failed`), `exit_code` and, when the job file holds one, a short failure `classification`. It never receives output text or parameters. Read the job through `get_job` if you need more. The handler runs as your module with no user and cannot make a Tactical change.

The module id in the event job id keeps the module's own spelling since 1.17.63, so a module with capital letters such as `securityWAF` registers `securityWAF.server_job_finished` (the job part stays lowercase). Core reads at most 200 job files and hands over at most 50 finished jobs a tick, and a file read as not finished is not read again until the file changes.

Delivery is at most once per Core and the event job then follows `core.event_jobs` retries, so the handler must be idempotent. A browser poll of `JobView` can record the same job: key your outcome record on the job id. A job whose module is disabled, removed or not the honoured replacement when it finishes is skipped with one audit row. `start()`, `get_job()`, `cancel()`, `list_jobs()` and the job file are unchanged. See `docs/scheduler.md` ("Server job finished hook") for the limits.

After a module's action job ends (since 1.18.29), the root worker asks the sandbox helper to re-verify that module's sandbox runners (`--verify-module <module id>`, bounded at 120 s), so the runner state is current right after an action that builds or repairs a runtime. It runs for an action registered from a module manifest with an owner module, on every end path (success, failure, timeout, cancel, worker error), before the job is marked finished. A missing helper does nothing; a helper that is not root-owned or is group or world writable is refused. A failure, non-zero exit or timeout is written as one line in the job's lifecycle log and one audit row (`job.sandbox_reverify`) and never changes the job's status, exit result or failure. Nothing a module calls changes.

`list_actions()` gains one additive key, `disabled_reason` (null, or `module removed` for a registration the root helper disabled; see the section on registering from a module manifest).
