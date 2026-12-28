---
name: pto-auth-proxy
description: Inspect, validate, configure, test, and operate the pto-auth-proxy authenticated whitelist proxy on shared Linux servers.
---

# pto-auth-proxy

Use the public `pto-auth-proxy` command. Keep read-only diagnosis, configuration
changes, user onboarding, and production service operations clearly separated.

## Safety boundaries

- Never ask a user to paste or reveal a Linux password, proxy password, token,
  private key, `.proxy-secret*`, or expanded proxy URL.
- Never print `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, process environments, or
  shell configuration without redacting credentials.
- Never write credentials into this repository, `auth-proxy.env`, service units,
  logs, reports, command arguments, or chat.
- `validate`, `traffic`, `status`, log inspection, socket inspection, and
  configuration review are read-only. `status` opens only short diagnostic
  connections and never prints credentials.
- `join` reuses an enabled system authd instance, or installs and restarts the
  current user's compatibility watchdog when no instance is enabled. Run it
  only when the user explicitly requests onboarding, verification, or repair.
- `leave` revokes the current user's proxy tokens, persists a deny marker,
  removes generated shell configuration, and stops only the legacy per-home
  watchdog. Run it only when the user explicitly requests proxy logout.
- Editing the whitelist, signaling the proxy, installing a unit, and starting,
  stopping, restarting, enabling, or disabling a service are state-changing
  administrator operations. Require explicit user intent for the exact action.
- The repository updater is separate from the proxy service.
  `--install-updater` leaves its timer disabled for image preparation;
  `--enable-updater` enables persistent repository-state polling. Polling alone
  does not select or deploy a commit, and neither option authorizes restarting
  the proxy.
- Do not deploy directly from a dirty worktree. Do not overwrite config, state,
  logs, reports, or an existing production deployment during an upgrade.
- Never direct a normal user or tool to the configured upstream
  ports. These ports are guarded for the proxy owner only; users must use authenticated
  `20808/20809`.

## Read-only checks

```bash
pto-auth-proxy validate
pto-auth-proxy traffic 30
pto-auth-proxy status
ss -lnt | grep -E ':(20808|20809)\b'
# Also inspect the upstream port explicitly configured on this host.
```

Inspect only credential-free fields when diagnosing configuration. Proxy URLs
must always be redacted before display.

## User commands

Use the public command instead of asking users to locate or execute repository
scripts directly:

```bash
pto-auth-proxy join
pto-auth-proxy leave
pto-auth-proxy status
pto-auth-proxy refresh
pto-auth-proxy test
```

`join` is needed once for onboarding or later for explicit credential repair.
It privately prompts once for the Linux password. A token-capable authd verifies
PAM, issues a random proxy token, persists only its digest, creates a mode-0600
credential/environment file, and idempotently connects it to `.bashrc` or
`.zshrc`. The previous token has a ten-minute rotation grace. Older authd
versions remain compatible with password credentials during rolling upgrades.
HTTP/HTTPS variables use authenticated port `20809`; `ALL_PROXY/all_proxy` use
authenticated SOCKS5 port `20808`. Never configure either family to use the
direct upstream ports.

`join` prefers an active system instance `pto-auth-proxy-authd@<user>.service`;
otherwise it installs the compatibility per-home watchdog for the current boot.
`pto-auth-proxy-authd-members.service` enumerates `proxyusers` and starts all
per-user system instances at every server boot, so an onboarded user must not be
asked to re-run `join` after reboot. Re-running `join` must not create a second
daemon beside a healthy system instance. System instances use protected
per-user sockets below `/run/pto-auth-proxy/<uid>/`; `/tmp` is only a legacy
compatibility fallback.

`leave` is the inverse of user onboarding. It removes generated credentials
and shell blocks and writes `~/.config/pto-auth-proxy/access.disabled`, which
causes both token and PAM authentication to fail even if a system-managed authd
remains active or returns after reboot. A later successful `join` removes the
marker. Existing processes retain their environment and existing TCP streams
are not forcibly terminated. Group membership remains the administrator's
authorization boundary; decommissioned accounts should also be removed from
`proxyusers` and have their system authd instance stopped.

After onboarding, ask the user to open a new terminal. A running VS Code/Codex
process needs a user-initiated Reload Window because an existing process cannot
inherit new environment variables. Do not kill or restart user tools from
`join`. Use `pto-auth-proxy status` for normal diagnosis; `READY` accepts both
`authd=token` and the rolling-upgrade `authd=legacy` state.

`refresh` repairs the caller's authd and shell integration using the current
token. It never grants membership, clears logout or retries a stored Linux
password. Only the caller can confirm interactive re-enrollment. Self-service
authd recovery requires the administrator's one-time `--install-user-controls`
policy for the exact caller-owned unit. Applying it is a separate operation.

`test` can change user state. It reports local failures, refreshes and retries
once. Healthy local authentication with a network or remote HTTP error does
not warrant an authd restart. Use `status` for read-only checks. Both refresh
paths can restart affected user app services in app.slice. Verify the new
process settings and list unsupported clients without exposing proxy values.
Never terminate a standalone tool to force a reload. Existing shells with
the updated hook reload on their next prompt.

## GitHub acceptance boundary

Core GitHub access includes:

- repository HTML at `github.com`;
- repository metadata from `api.github.com`;
- raw files from `raw.githubusercontent.com`;
- HTTPS Git smart protocol and codeload/assets hosts.

The repository's automated tests verify host policy. The `pto-auth-proxy test`
command retrieves GitHub content using a verified token passed to curl over a
private pipe.

Do not broaden the whitelist to GHCR, GitHub Pages, GitHub Codespaces, or other
products unless the user explicitly requests that scope and an administrator
accepts the additional egress.

## Configuration changes

Do not assume any backend product or port. Read `PTO_AUTH_PROXY_UPSTREAM_HOST`
and `PTO_AUTH_PROXY_UPSTREAM_PORT` from the installed config, then compare with
the backend listener and the latest proxy startup log. The upstream speaks
standard no-auth SOCKS5; a local mihomo mixed-port or an SSH tunnel is valid.
The upstream port has no default. Never discover it by probing arbitrary ports
or replace an existing configured port with a documentation example.
`PTO_AUTH_PROXY_GUARD_PORTS` defaults to the configured upstream port; an explicit
list must include that port. On older installations, remove obsolete guard
values when changing the upstream. Check `config/auto-update.env` too: new
templates read the same auth-proxy config, but upgrades preserve existing local
updater config, including any legacy fixed fetch proxy. Migrate that section
explicitly before relying on the updater. Backend service/tunnel lifecycle stays
with its own service manager.

Before proposing a change:

1. Read the current installed config and whitelist with secrets redacted.
2. Confirm whether the requested domain is already covered by an existing glob.
3. Prefer the narrowest domain pattern that supports the required workflow.
4. Run repository tests and `pto-auth-proxy validate` against the candidate
   configuration.
5. Report the exact diff. Do not signal or restart the running service unless
   separately requested.

## Deployment

For a new deployment, fetch the latest canonical `pypto-tools/pto-auth-proxy`
`main` and verify that exact commit with `bash tests/run.sh`. Recheck the
upstream head before publishing. If code changed, repeat verification on
the new head. Pin the tested revision in the separate rollout control commit.
Scheduled updates must still honor that pin and the explicit rollback policy.

The repository installer copies code into the standard `pypto-tools` layout.
By default it does not install, enable, start, stop, or restart services.
`--install-service` installs the shared proxy, per-user authd template, boot
member starter, and egress guard without enabling or starting them.
`--enable-service` explicitly enables these boot services, but still does not
start or restart them immediately. Individual authd instances do not need to be
enabled: `pto-auth-proxy-authd-members.service` discovers the authorized group
on every boot.

Keep the server timer enabled for persistent repository-state checks. Interpret
the main repository's `update/rollout.json` as follows:

- `enabled=false`: deployment is paused; polling may continue.
- `enabled=true` with an empty `target`: deployment is armed but idle. Treat
  this as healthy; do not test or install a candidate.
- `enabled=true` with a full commit ID: verify and stage that exact commit. Do
  not substitute the current branch HEAD.

For a targeted rollout, require the target to be an ancestor of the configured
main branch and increase `sequence`. Require `allow_rollback=true` for a
downgrade. Always merge code and tests before publishing the separate manifest
control commit. Never point `target` at the control commit itself unless that is
the version intentionally being deployed.

The updater fetches as the unprivileged proxy owner through the owner-only local
SOCKS upstream when root has no direct egress. It preserves local
configuration/state/logs and stages the candidate without restarting proxy or
authd services. The auth-proxy adapter stages matching service units and runs
daemon-reload, but does not enable, start, or restart them; an apply failure
restores both application files and units. Only `activation=next-restart` is accepted. Never change this
to remote forced restart behavior: uninterrupted authenticated proxy access
takes priority.

Local administrators may opt in to compatible handler updates with
`PTO_AUTH_PROXY_HOT_RELOAD=1` in `auth-proxy.env`. The shared proxy and
system-managed authd instances pick this setting up on a normal start. After a
verified apply, the adapter atomically publishes a local `hot-release` marker.
Look for `hot reload active` and the revision in each service log. A rejected
candidate leaves the previous handlers serving connections. Existing tunnels,
client processes, listeners and startup settings survive the switch. Keep
the full-release pending marker until normal startup. The home watchdog does
not load live updates. For incompatible handler changes bump `HOT_RELOAD_API`
and plan a maintenance window. Keep module initialization free of side effects.

Keep updater installations compatible with `ProtectSystem=strict`. If the
global command symlink already points to the deployed application, the
installer must skip rewriting it instead of granting the updater broad write
access to `/usr/local/bin`.

The polling engine is the reusable `modules/repo_auto_update/` module. It must
remain tool-neutral. Auth-proxy-specific verification, backup, and installation
belong in `scripts/auto-update-adapter.sh`. Another tool should copy the module,
create its own root-owned config from `example.env`, and provide its own verify
and apply adapters; do not add other tools' behavior to the generic engine.

The egress guard uses IPv4/IPv6 owner rules so only the configured proxy owner
can connect directly to the configured loopback upstream ports. The authenticated
service remains
non-root and reaches the upstream as that owner. The guard continuously checks
and repairs rule drift, and the shared proxy verifies the rules before each
start. Verify the service and access matrix with `pto-auth-proxy status` after
deployment.

Client handshake, upstream connect/handshake, half-close relay, and writer-close timeouts are
local containment controls. They do not repair an unavailable remote tunnel;
they make it fail promptly and prevent abandoned relay tasks from accumulating.

Production cutover requires a shadow-port test and an explicit rollback plan;
follow the repository README and preserve the previous deployment until
acceptance passes. Treat the later `systemctl start` or `restart` as a separate
state-changing operation requiring explicit user intent.
