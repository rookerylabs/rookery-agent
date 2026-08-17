# rookery-agent

A tiny, single-scope agent that exposes **one** podman/systemd scope — its own
rootless `--user` session, or the system (rootful) manager — over a small
token-authed HTTP API, for a [Rookery](https://github.com/rookerylabs/rookery)
control plane to aggregate.

## Why it exists

A rootful Rookery can only see the rootful scope. Reaching into other users'
**rootless** sessions from a central process means `systemctl --user --machine
user@.host`, host D-Bus, machined, and `/run/user/<uid>` mounts — all
host- and distro-coupled, and hostile to running Rookery in a container.

rookery-agent inverts that. Each scope runs its **own** agent, which only ever
touches its **own** session. Nothing crosses a privilege boundary. The control
plane just makes authed HTTP calls — the same way it reaches a remote node — so
"local rootless user" and "remote host" collapse into one uniform connector.
The reproducible unit of deployment is a single user service, identical on
every host podman runs.

## Run it

```sh
go build -o rookery-agent .

# serve THIS user's rootless session (default)
ROOKERY_AGENT_TOKEN=$(openssl rand -hex 32) ./rookery-agent

# or the system (rootful) manager
sudo ROOKERY_AGENT_TOKEN=… ./rookery-agent --system
```

As a persistent user service, see [`packaging/rookery-agent.service`](packaging/rookery-agent.service).

### Flags / env

| Flag | Env | Default |
|------|-----|---------|
| `--listen` | `ROOKERY_AGENT_LISTEN` | `127.0.0.1:7666` |
| `--token` / `--token-file` | `ROOKERY_AGENT_TOKEN` / `_TOKEN_FILE` | — (required) |
| `--system` | `ROOKERY_AGENT_SYSTEM` | `false` (user session) |
| `--quadlet-dir` | `ROOKERY_AGENT_QUADLET_DIR` | `~/.config/containers/systemd` |
| `--podman-socket` | `ROOKERY_AGENT_PODMAN_SOCKET` | `$XDG_RUNTIME_DIR/podman/podman.sock` |

## API

Wire types live in the shared [`rookery-agent-api`](https://github.com/rookerylabs/rookery-agent-api)
module so the control plane and agent never drift. Every request except
`/v1/healthz` requires `Authorization: Bearer <token>`.

| Method | Path | Returns |
|--------|------|---------|
| GET | `/v1/healthz` | liveness (no auth) |
| GET | `/v1/info` | scope identity, podman version, counts |
| GET | `/v1/units` | `[]Unit` — Quadlet units + live systemd status |
| GET | `/v1/containers` | `[]Container` |
| GET | `/v1/stats` | `[]Stat` |
| GET | `/v1/metrics` | `HostMetrics` — host CPU/mem/load/disk/net |
| POST | `/v1/units/{name}/{action}` | start\|stop\|restart\|enable\|disable |
| POST | `/v1/daemon-reload` | re-run the Quadlet generator |

## Security

- Bearer token, constant-time compared. No token → refuses to start.
- Bind loopback for a same-host control plane; for multi-host, listen on the
  LAN and front it with TLS or restrict by firewall.
- The agent runs with exactly the privileges of the scope it serves — no more.
