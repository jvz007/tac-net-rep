# Single sign-on address check (Core 1.18.62)

Single sign-on (SSO) sends the browser from the Tec-Tac UI to your identity provider and back. Tactical protects that return step with a list of trusted origins (an origin is the scheme, host and port of a web address). If the Tec-Tac UI is not on the list, sign-in fails with "CSRF verification failed".

Tactical builds its trusted list from the first entry of `CORS_ORIGIN_WHITELIST` plus its own API address. It reads the first entry only. Tactical's own web UI follows the same entry.

## The check

`GET /api/tfd/access/sso-origin/` answers `{status, ui_origin, trusted_origin, trusted_origins, summary, fix}`. It is allowed for anyone who may list accounts, which is who sees the SSO panel. Everyone else gets 403. The same answer is the health check `core.sso.ui_origin` (see `docs/troubleshooting-diagnostics.md`).

| Status | Meaning |
|---|---|
| `pass` | The Tec-Tac UI address is one of Tactical's trusted origins. |
| `warning` | It is not. `summary` says: "SSO sign-in will fail: put <address> first in CORS_ORIGIN_WHITELIST in local_settings.py and restart Tactical." `fix` adds that Tactical's own web UI sign-in then follows whichever address is first. |
| `unknown` | Core could not tell the UI address, or could not read Tactical's settings. |

Trusted origins are Tactical's `CSRF_TRUSTED_ORIGINS`, read the same way Tactical's socket check reads them. A 1.5.2 server has no such setting, so only the first `CORS_ORIGIN_WHITELIST` entry counts.

The UI address is the first of these that is a plain web origin: the `Origin` header of your request, the origin of its `Referer`, the origin of the Console web address (`console_ui_url`). It only words the warning. Core does not store it and does not use it to allow anything.

Core never edits `local_settings.py`. Change the order by hand and restart Tactical.

## Installer note

The older `install.sh` writes only the Tec-Tac address into `CORS_ORIGIN_WHITELIST`. The signed installer 0.1.2-16 puts Tactical's own web UI first when that UI has its own host name, and Tec-Tac second. A server installed that way shows this warning until the order is changed.
