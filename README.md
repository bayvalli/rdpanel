# RD Panel

**RD Panel — API server and admin panel for RustDesk.** Self-hosted, compatible with
official RustDesk clients, shipped as one container together with hbbs/hbbr.
Formerly `rustdesk-panel`.

> Not affiliated with or endorsed by RustDesk / Purslane Ltd. "RustDesk" is used only to
> describe compatibility.

[![release](https://img.shields.io/github/v/release/bropines/rdpanel?sort=semver)](https://github.com/bropines/rdpanel/releases/latest)
[![ci](https://github.com/bropines/rdpanel/actions/workflows/ci.yml/badge.svg)](https://github.com/bropines/rdpanel/actions/workflows/ci.yml)
[![image](https://github.com/bropines/rdpanel/actions/workflows/image.yml/badge.svg)](https://github.com/bropines/rdpanel/pkgs/container/rdpanel)
[![license](https://img.shields.io/badge/license-AGPL--3.0-blue)](#license)

A Go backend + React UI for [RustDesk](https://rustdesk.com), and a drop-in replacement for
[lejianwen/rustdesk-api](https://github.com/lejianwen/rustdesk-api) and the
`lejianwen/rustdesk-server-s6` image:

- official RustDesk clients (1.3–1.5) keep working against the same API URL;
- users, tokens, devices and address books migrate with one command, without re-login.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.jpg"><img alt="Dashboard" src="docs/screenshots/dashboard.jpg"></picture>

## Contents

- [Features](#features) · [Screenshots](#screenshots) · [Quick start](#quick-start-docker)
- [Documentation](#documentation) · [AI agents (MCP)](#ai-agents-mcp) · [Building from source](#building-from-source) ·
  [Commands](#commands) · [HTTP surface](#http-surface) · [Development](#development)
- [Links](#links) · [License](#license)

## Features

- **Client API** (`/api/*`), wire-compatible with RustDesk 1.3–1.5:
  - password and OIDC login, heartbeat/sysinfo;
  - address books (legacy and personal/shared);
  - audit (connections, files, alarms, session notes);
  - deploy and switch-grant, custom-client deployment presets;
  - every endpoint has a contract test; audited against 1.4.6, 1.5.0 and master
    ([compat notes](docs/research/client-compat-1.4.6.md)).
- **Admin panel:**
  - devices with live online status from hbbs (pushed over SSE);
  - users and groups, unified address books with sharing and coloured tags;
  - browser web client: connect to devices from the panel, no install ([rdweb](https://github.com/bropines/rdweb), end-to-end verified and encrypted);
  - connection access control (ACL) enforced by hbbs before a connection starts, with
    control roles that restrict sessions on RustDesk 1.4.5+ devices
    ([how](docs/acl-policy.md#3-enforcement));
  - client MDM strategies with heartbeat push (security presets, group and device overrides);
  - "Install client" with the official clients preconfigured for this server, and opt-in
    public share links (`/s/<token>`) that give anyone the same without an account, down to
    one-command installs (`irm … | iex`, `curl … | sh`) ([share links](docs/share-links.md));
  - audit logs, identity providers, hbbs/hbbr control;
  - English, Russian, German, Spanish, Hungarian, Turkish and Simplified Chinese, light and dark themes (RustDesk colours or neutral black, custom
    accent and backgrounds), a short tour after the first sign-in, mobile layout.
- **Sign-in & Directory:**
  - password, TOTP 2FA with recovery codes, passkeys (WebAuthn) for the panel;
  - LDAP / Active Directory integration with auto-provisioning, group mapping and periodic background sync;
  - e-mailed sign-in codes (panel and RustDesk client), password reset by e-mail;
  - OIDC (GitHub, Google, any OIDC provider) for both the panel and the RustDesk client;
  - the public client API and the admin panel can live on different hosts (e.g. panel
    only on a VPN/tailnet).
- **Built-in VPN:** WireGuard (QR code or file per device) and Tailscale, set up in the panel;
  no root, nothing to install on the server, devices reach only the panel ([docs](docs/vpn.md)).
- **Server control & Routing:**
  - relay servers, GeoIP and CIDR prefix routing, dynamic STUN fetch;
  - opt-in, token-authenticated panel federation to see peer panels' relays;
  - always-use-relay, must-login, IP blocker, block/blacklists, bandwidth;
  - opt-in keepalive for TCP/WebSocket clients;
  - a reconciler stores the desired state and re-applies it after hbbs/hbbr restarts.
- **AI agents (MCP):** `rdpanel mcp` lets Claude Code, Claude Desktop and other MCP clients
  administer the panel with your API token; read-only by default, writes and destructive
  tools only when enabled ([below](#ai-agents-mcp), [docs/mcp.md](docs/mcp.md)).
- **Secure defaults:** hashed tokens, AEAD-encrypted secrets at rest, argon2id passwords,
  PKCE, CSRF-protected cookie sessions, strict CSP, login rate limiting,
  trusted-proxy-only client IPs, no account linking by unverified e-mail.
- **Ops:**
  - single static binary, SQLite (WAL), `/healthz`, Prometheus `/metrics`, JSON logs;
  - multi-arch image (amd64/arm64, ~48 MB, ~15–30 MB RAM for the whole stack);
  - Helm chart.

## Screenshots

| | |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/devices-dark.jpg"><img alt="Devices" src="docs/screenshots/devices.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/devices-ru-dark.jpg"><img alt="Russian UI" src="docs/screenshots/devices-ru.jpg"></picture> |
| Devices with live presence | Russian UI |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/device-drawer-dark.jpg"><img alt="Device details" src="docs/screenshots/device-drawer.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/address-books-dark.jpg"><img alt="Address books" src="docs/screenshots/address-books.jpg"></picture> |
| Device details | Address books with sharing and tags |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/users-dark.jpg"><img alt="Users" src="docs/screenshots/users.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/groups-dark.jpg"><img alt="Groups" src="docs/screenshots/groups.jpg"></picture> |
| Users | Groups |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/audit-dark.jpg"><img alt="Audit" src="docs/screenshots/audit.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/audit-logins-dark.jpg"><img alt="Logins" src="docs/screenshots/audit-logins.jpg"></picture> |
| Connection audit | Login audit |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/server-dark.jpg"><img alt="Server" src="docs/screenshots/server.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/settings-dark.jpg"><img alt="Server settings" src="docs/screenshots/settings.jpg"></picture> |
| hbbs/hbbr status and control | Panel settings |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/identity-providers-dark.jpg"><img alt="Identity providers" src="docs/screenshots/identity-providers.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/profile-dark.jpg"><img alt="Profile" src="docs/screenshots/profile.jpg"></picture> |
| OIDC identity providers | Profile, 2FA |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.jpg"><img alt="Login" src="docs/screenshots/login.jpg"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-mobile-dark.jpg"><img alt="Mobile" src="docs/screenshots/dashboard-mobile.jpg"></picture> |
| Sign-in | Mobile layout |

<details>
<summary>More</summary>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/server-console-dark.jpg"><img alt="Server console" src="docs/screenshots/server-console.jpg"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/my-devices-dark.jpg"><img alt="My devices" src="docs/screenshots/my-devices.jpg"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/my-sessions-dark.jpg"><img alt="My sessions" src="docs/screenshots/my-sessions.jpg"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/user-drawer-dark.jpg"><img alt="User details" src="docs/screenshots/user-drawer.jpg"></picture>

</details>

## Quick start (Docker)

```sh
mkdir -p /opt/rustdesk && cd /opt/rustdesk
curl -fsSL https://raw.githubusercontent.com/bropines/rdpanel/main/deploy/compose.example.yml -o compose.yml
curl -fsSL https://raw.githubusercontent.com/bropines/rdpanel/main/deploy/rdpanel.env.example -o rdpanel.env
chmod 600 rdpanel.env && $EDITOR rdpanel.env        # at least RELAY and RDPANEL_PUBLIC_URL
docker compose up -d
docker compose exec rustdesk rdpanel user create --admin admin
```

Then:

1. Put a TLS reverse proxy in front of the panel
   ([example](docs/deploy.md#reverse-proxy)).
2. Configure RustDesk clients:

   | client field | value |
   |---|---|
   | ID server | `<host>` |
   | Relay server | `<host>` |
   | API server | `RDPANEL_PUBLIC_URL` |
   | Key | contents of `data/id_ed25519.pub` |

Image: `ghcr.io/bropines/rdpanel` — `:X.Y.Z`, `:X.Y`, `:latest` for releases, `:edge` for
`main`. hbbs/hbbr are built from the `rdpanel` branch of
[bropines/rustdesk-server](https://github.com/bropines/rustdesk-server) (upstream 1.1.16 +
the lejianwen API/login patches + hardening and keepalive fixes).

## Documentation

| guide | for |
|---|---|
| [`docs/deploy.md`](docs/deploy.md) | full Docker guide: reverse proxy, split public/internal hosts, passkeys, e-mail, WebSocket clients, image tags, building the image |
| [`docs/configuration.md`](docs/configuration.md) | every `RDPANEL_*` setting with its YAML key and default |
| [`deploy/helm/rdpanel`](deploy/helm/rdpanel) | Kubernetes (Helm chart) |
| [`docs/api.md`](docs/api.md) | admin API for scripts: personal API tokens, curl examples; interactive docs (Swagger UI) at `/api/v1/docs` on the admin host |
| [`docs/mcp.md`](docs/mcp.md) | MCP server for AI agents: tool tiers, security model, Claude Code / Claude Desktop setup, the opt-in `/api/v1/mcp` endpoint |
| [`docs/web-client.md`](docs/web-client.md) | browser remote desktop client: proxy requirements, who can use it, security model |
| [`docs/install-client.md`](docs/install-client.md), [`docs/share-links.md`](docs/share-links.md) | preconfigured client downloads; public share links for people without an account |
| [`docs/acl-policy.md`](docs/acl-policy.md) | declarative Access Policy (Tailscale-style HuJSON), roles, test assertions and GitOps workflow |
| [`docs/vpn.md`](docs/vpn.md) | built-in WireGuard and Tailscale: setup, first device, troubleshooting |
| [`docs/oidc.md`](docs/oidc.md) | single sign-on: Authentik, Keycloak, Pocket ID, GitHub, Google |
| [`docs/monitoring.md`](docs/monitoring.md) | metrics, Grafana dashboard, alert rules |
| [`docs/relay-agents.md`](docs/relay-agents.md) | extra relays on other hosts (relay agents) |
| [`docs/webrtc.md`](docs/webrtc.md) | WebRTC for RustDesk 1.5+: hbbs signaling, ICE/TURN servers pushed to clients, coturn |
| [`docs/migration.md`](docs/migration.md) | coming from lejianwen/rustdesk-api |
| [`docs/schema.md`](docs/schema.md) | database schema |

**Coming from lejianwen/rustdesk-api?** Keep the same `RUSTDESK_API_JWT_KEY` and hbbs key
pair, then run `rdpanel migrate-legacy --from rustdeskapi.db --dry-run`.

## AI agents (MCP)

`rdpanel mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio: an
agent starts it on your machine and it calls the panel's admin API with a personal API token
(Profile & security → **API tokens**). It acts with that token's rights and nothing more: a
*Read only* token or a `user`-role account gets fewer tools, and the panel checks every call
and audits every change.

- **Read-only by default:** devices and online status, users, groups, address books, ACLs and
  policy tests, audit logs, hbbs/hbbr health, settings and logs, relays.
- `--allow-write`: create and change devices, users (no passwords), groups, address books,
  ACL rules, roles, strategies.
- `--allow-dangerous`: deletions, role/status changes, 2FA and session resets, kicks, hbbs
  console, server/panel settings and access policy. These tools are marked `[DANGEROUS]` and
  each needs a `confirm` argument repeating its target.
- Passwords, tokens and keys never appear in tool output.

Claude Code:

```sh
claude mcp add rdpanel --scope user \
  --env RDPANEL_URL=https://desk-admin.example.com \
  --env RDPANEL_TOKEN=rdp_... \
  -- rdpanel mcp
```

Claude Desktop (`claude_desktop_config.json`, Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "rdpanel": {
      "command": "C:\\Tools\\rdpanel.exe",
      "args": ["mcp", "--url", "https://desk-admin.example.com", "--token-file", "C:\\Users\\me\\.rdpanel-token"]
    }
  }
}
```

The binary: `go install github.com/bropines/rdpanel/cmd/rdpanel@latest`, `make build`, or the
image (`docker run -i --rm -e RDPANEL_URL -e RDPANEL_TOKEN --entrypoint /usr/bin/rdpanel
ghcr.io/bropines/rdpanel:latest mcp`). Operators can also serve MCP from the panel itself at
`/api/v1/mcp` (off by default: Settings → General, or `RDPANEL_MCP=read|write|dangerous` as the
default; API tokens only):

```sh
claude mcp add --transport http rdpanel https://desk-admin.example.com/api/v1/mcp \
  --header "Authorization: Bearer rdp_..."
```

Tool list, token file setup and details: [docs/mcp.md](docs/mcp.md).

## Building from source

Requirements: Go 1.27.4+, Node 20.19+ (only to build the UI).

```sh
make web build                      # builds web/dist, then bin/rdpanel with the UI embedded
export RDPANEL_DATA_DIR=./data
export RUSTDESK_API_JWT_KEY='...'   # the same value hbbs uses for MUST_LOGIN
./bin/rdpanel user create --admin admin   # prompts for the password
./bin/rdpanel serve                       # http://localhost:21114
```

Without `make web` the binary still builds and serves a placeholder page instead of the UI.

### UI development

| command | what it does |
|---|---|
| `rdpanel serve` + `cd web && npm run dev` | Vite dev server; proxies `/api` to the backend |
| `npm run dev:mock` | no backend: the whole admin API from an in-memory dataset (Mock Service Worker; sign in as `admin`/`admin`, TOTP `123456`) |
| `npm run build:mock` | mock build to `web/dist-mock` (never embedded) |
| `npm run e2e`, `npm run screenshots` | Playwright against the mock build |

### End-to-end against the real backend

1. `make web build && scripts/e2e-server.sh` starts `bin/rdpanel` on `:31114` with a fresh
   database, an admin and demo data seeded through the client API (`scripts/seed-demo`).
   Add `HBB_BIN=<dir with hbbs, hbbr>` for live hbbs/hbbr.
2. `cd web && npm run e2e:real` runs `web/e2e/real` (set `E2E_HBBS=1` with hbbs).
3. `npm run screenshots:real` refreshes `docs/screenshots/`: every page as `<name>.jpg` (light) and
   `<name>-dark.jpg`, and the README shows the one matching the reader's GitHub theme. The profile
   page comes from the mock build (`npm run screenshots -- --grep profile`).

## Commands

| command | purpose |
|---|---|
| `rdpanel serve` | run the HTTP server (graceful shutdown on SIGINT/SIGTERM) |
| `rdpanel user create [--admin] [--password-stdin] [--email E] [--display-name N] <username>` | create a user; password from the terminal prompt or stdin, never logged |
| `rdpanel user reset-password [--password-stdin] <username>` | set a new password and revoke all of the user's sessions/tokens |
| `rdpanel migrate-legacy --from <rustdeskapi.db> [--dry-run] [--report F] [--force]` | import a lejianwen/rustdesk-api v2.7 database (users, passwords, OAuth links, address books, devices, tokens, audit) |
| `rdpanel mcp [--url URL] [--token-file F] [--allow-write] [--allow-dangerous]` | MCP server on stdio for AI agents, acting through the admin API with an API token (`RDPANEL_URL`, `RDPANEL_TOKEN`; [docs/mcp.md](docs/mcp.md)) |
| `rdpanel config print` | effective configuration, secrets redacted |
| `rdpanel version` | build information |

## HTTP surface

| path | description |
|---|---|
| `/api/*` | RustDesk client API |
| `/api/v1/admin/*` | panel JSON API (contract: [`api/openapi.yaml`](api/openapi.yaml)) |
| `/api/v1/events` | Server-Sent Events (presence, audit) |
| `/api/v1/mcp` | MCP over streamable HTTP for AI agents (`RDPANEL_MCP`, off by default; [mcp.md](docs/mcp.md)) |
| `/s/*` | public share link pages (`RDPANEL_SHARE_LINKS_ENABLED`, [share-links.md](docs/share-links.md)) |
| `/healthz` | liveness + DB ping |
| `/metrics` | Prometheus metrics (restricted by `RDPANEL_METRICS_ALLOW`) |
| `/*` | embedded single-page app |

Settings: [`docs/configuration.md`](docs/configuration.md). Metrics, Grafana dashboard,
alert rules, a Prometheus + Grafana compose example and the Helm `PrometheusRule` /
dashboard options: [`docs/monitoring.md`](docs/monitoring.md).

## Development

```sh
make test     # go vet + go test -race + web tests
make lint     # go vet + staticcheck + web typecheck/lint
make gen      # regenerate web/src/api/schema.d.ts from api/openapi.yaml
# the database-backed Go suites on PostgreSQL (the role needs CREATEDB):
RDPANEL_TEST_PG_DSN='postgres://postgres:pw@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
```

Layout: `cmd/rdpanel` (entry point), `internal/{app,config,db,store,auth,crypto,httpx,web,...}`,
`web/` (React + Vite), `api/openapi.yaml`, `docs/` (schema and research notes).
The database schema is documented in [`docs/schema.md`](docs/schema.md).

## Links

- Releases: <https://github.com/bropines/rdpanel/releases>
- Container image: <https://github.com/bropines/rdpanel/pkgs/container/rdpanel>
- Issues: <https://github.com/bropines/rdpanel/issues>
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security reports: [SECURITY.md](SECURITY.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- hbbs/hbbr fork: <https://github.com/bropines/rustdesk-server>
- RustDesk: <https://github.com/rustdesk/rustdesk>, <https://github.com/rustdesk/rustdesk-server>
- Prior art: [lejianwen/rustdesk-api](https://github.com/lejianwen/rustdesk-api),
  [lejianwen/rustdesk-server](https://github.com/lejianwen/rustdesk-server)

## Contributors

Thanks to everyone who contributed to RD Panel:
- [Musiker15](https://github.com/Musiker15) — German locale, active relay sessions, RustDesk client theme, community health files
- [denystoneone1](https://github.com/denystoneone1) — argon2id concurrency limit and reset token check
- [Infinifar](https://github.com/Infinifar) — Simplified Chinese locale (#45, #49)
- [ALERTua](https://github.com/ALERTua) — Telegram forum topic alerts
- [A-AL-ANAZI](https://github.com/A-AL-ANAZI) — Arabic locale
- [davalonie](https://github.com/davalonie) — Spanish locale
- [Sergey-SRG](https://github.com/Sergey-SRG) — Telegram settings regex fix

## License

The panel is AGPL-3.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE). The hbbs/hbbr binaries
bundled in the container image are AGPL-3.0 (source:
[bropines/rustdesk-server](https://github.com/bropines/rustdesk-server)). RD Panel is an
independent project, not affiliated with or endorsed by RustDesk / Purslane Ltd.

For commercial, proprietary, or closed-source SaaS licensing, please contact bropines@gmail.com.
