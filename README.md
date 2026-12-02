# rookery-agent

A per-host agent that exposes **every** podman/systemd scope on a host — the
system (rootful) manager plus each human user's rootless `--user` session —
over a small token-authed HTTP/HTTPS API, for a
[Rookery](https://github.com/rookerylabs/rookery) control plane to aggregate.

## Architecture

One rootful agent runs per host (`one agent = one node`):

- **System scope (`scope=system`)**: manages `/etc/containers/systemd`, the
  rootful Podman socket (`/run/podman/podman.sock`), and the system systemd
  manager.
- **User scopes (`scope=<username>`)**: discovers human users (`uid 1000–60000`)
  with a `~/.config/containers/systemd` directory, drops privileges via
  setuid/setgid to run `systemctl --user` / `journalctl --user`, validates
  per-user directory ownership and symlinks before file I/O, and verifies
  per-user Podman socket ownership and `SO_PEERCRED` before issuing API calls.
- **Non-root fallback**: when started as an unprivileged user, the agent serves
  only that user's own rootless scope.

## Run it

```sh
go build -o rookery-agent .

# Local-only loopback agent (non-root: serves current user's scope)
ROOKERY_AGENT_TOKEN=$(openssl rand -hex 32) ./rookery-agent

# Rootful multi-scope agent over TLS 1.3 (recommended for remote control planes)
sudo ./rookery-agent \
  --listen 10.0.0.5:7666 \
  --token-file /etc/rookery-agent/token \
  --tls-cert /etc/rookery-agent/tls.crt \
  --tls-key /etc/rookery-agent/tls.key
```

For persistent deployment, see
[`packaging/rookery-agent.service`](packaging/rookery-agent.service) (root
systemd service) or
[`packaging/rookery-agent.container`](packaging/rookery-agent.container)
(rootful Quadlet container).

### Flags / env

| Flag | Env | Default |
|------|-----|---------|
| `--listen` | `ROOKERY_AGENT_LISTEN` | `127.0.0.1:7666` |
| `--token` | `ROOKERY_AGENT_TOKEN` | — (prefer `--token-file` or env) |
| `--token-file` | `ROOKERY_AGENT_TOKEN_FILE` | — (required unless `--token` / env set) |
| `--system-quadlet-dir` | `ROOKERY_AGENT_SYSTEM_QUADLET_DIR` | `/etc/containers/systemd` |
| `--system-podman-socket` | `ROOKERY_AGENT_SYSTEM_PODMAN_SOCKET` | `/run/podman/podman.sock` |
| `--tls-cert` | `ROOKERY_AGENT_TLS_CERT` | — (enables TLS 1.3 when paired with `--tls-key`) |
| `--tls-key` | `ROOKERY_AGENT_TLS_KEY` | — |
| `--tls-client-ca` | `ROOKERY_AGENT_TLS_CLIENT_CA` | — (enables mTLS client cert verification) |
| `--allow-insecure-http` | `ROOKERY_AGENT_ALLOW_INSECURE_HTTP` | `false` (required for non-loopback plaintext HTTP) |
| `--version` | — | `false` |

## API

Wire types live in the shared
[`rookery-agent-api`](https://github.com/rookerylabs/rookery-agent-api) module
so the control plane and agent never drift. Every request except `/v1/healthz`
requires `Authorization: Bearer <token>`.

| Method | Path | Returns |
|--------|------|---------|
| GET | `/v1/healthz` | liveness (no auth) |
| GET | `/v1/scopes` | `HostInfo` — host identity, dynamically refreshed scopes, and detected overlay mesh status (Tailscale/Headscale, NetBird, ZeroTier) |
| GET | `/v1/units?scope=` | `[]Unit` — recursive Quadlet units (including subdirectories + symlinked folders) with live systemd status |
| GET | `/v1/containers?scope=` | `[]Container` |
| GET | `/v1/stats?scope=` | `[]Stat` |
| GET | `/v1/resources?scope=` | `[]Resource` — networks/volumes/images |
| GET | `/v1/resources/inspect?scope=&kind=&name=` | raw podman inspect JSON for network\|volume\|image |
| DELETE | `/v1/resources?scope=&kind=&name=` | remove network\|volume\|image |
| POST | `/v1/images/prune?scope=&all=` | `PruneResult` — prune dangling or all unused images |
| GET / POST / DELETE | `/v1/secrets?scope=` | list, create (stdin-piped value), or remove Podman secrets |
| GET | `/v1/metrics` | `HostMetrics` — host CPU/mem/load/disk/net |
| GET | `/v1/gpus` | `[]GPUDevice` |
| GET | `/v1/units/{name}/file?scope=` | raw Quadlet file |
| PUT | `/v1/units/{name}/file?scope=` | write file (`0600`) + daemon-reload |
| DELETE | `/v1/units/{name}/file?scope=` | remove file + daemon-reload |
| GET | `/v1/units/{name}/logs?scope=&lines=&since=` | journal tail (`lines` capped to `1..10000`) |
| POST | `/v1/units/{name}/validate?scope=` | `ValidateResult` — host generator verdict (available/valid/output/issues) |
| POST | `/v1/units/{name}/update?scope=` | `UpdateResult` — pull referenced image and restart unit |
| POST | `/v1/units/{name}/{action}?scope=` | start\|stop\|restart\|enable\|disable (Quadlet units only) |
| POST | `/v1/daemon-reload?scope=` | re-run the Quadlet generator |

## Generator validation

`POST /v1/units/{name}/validate?scope=` dry-runs the unit through the **host's
own** `podman-system-generator -dryrun` (via `QUADLET_UNIT_DIRS` temp dir),
dropping privileges to the target user for user scopes and stripping
`ROOKERY_AGENT_*` environment variables. In container deployments the agent
execs the host binary via read-only bind mounts of
`/usr/lib/systemd/system-generators`, `/usr/lib/systemd/user-generators`,
`/usr/libexec/podman`, and `/usr/lib/podman` (see
`packaging/rookery-agent.container`). Missing source dirs auto-create as empty
and the probe skips non-executables.

## Security

- **Authentication**: Bearer token required at startup (refuses to start without
  one), verified via constant-time SHA-256 digest comparison (no length leak).
  `ROOKERY_AGENT_TOKEN` is scrubbed from the environment after startup.
- **Transport**: Defaults to loopback (`127.0.0.1:7666`). Refuses to bind a
  non-loopback address over plaintext HTTP unless `--allow-insecure-http` is
  explicitly set (e.g. on a WireGuard/Tailscale interface). Supports TLS 1.3
  (`--tls-cert`/`--tls-key`) and mTLS (`--tls-client-ca`).
- **Symlink & socket isolation**: User-scope file operations verify ownership
  and non-symlink path chains from `$HOME` to `~/.config/containers/systemd`,
  pin the directory with `os.OpenRoot` + `O_NOFOLLOW`, write files atomically
  with `0600` + fd-based `Chown(uid, gid)` + `Sync()` before rename, and
  verify user Podman socket ownership and `SO_PEERCRED` before sending requests.
- **Input & resource bounds**: Strict Quadlet unit allowlist on file/action/log
  endpoints, `--` argument separators for `systemctl`, validated & escaped
  Podman libpod paths, `1 MiB` request body limits (`413` on overflow), bounded
  subprocess/Podman buffers, and structured `slog` audit logs for auth failures
  and mutating operations.
