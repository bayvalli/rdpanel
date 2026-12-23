# Configuration reference

Every setting of the `rdpanel` binary: environment variable, YAML key and default.
For operators tuning a deployment. Container-only variables (hbbs/hbbr, `PUID`, `RELAY`, …)
are in [deploy.md → Environment reference](deploy.md#environment-reference).

- [How settings are resolved](#how-settings-are-resolved)
- [Settings](#settings) — [core](#core), [auth and sessions](#auth-and-sessions),
  [passkeys](#passkeys), [HTTP and metrics](#http-and-metrics), [hbbs/hbbr](#hbbshbbr),
  [logging and updates](#logging-and-updates), [e-mail (SMTP)](#e-mail-smtp)
- [Example YAML](#example-yaml)

## How settings are resolved

1. Built-in defaults (the tables below).
2. The optional YAML file named by `RDPANEL_CONFIG` (YAML keys in parentheses).
3. Environment variables — they override both.

`rdpanel config print` shows the effective configuration with secrets redacted.
Defaults are the binary's; the container image changes a few (for example
`RDPANEL_DATA_DIR=/data/panel`), see [deploy.md](deploy.md#environment-reference).

## Settings

What an admin may want to change while the panel runs (features, modes, the log level, the
alert webhook) is also a panel setting. For those the variable is only the default: once an
admin saves the setting in **Settings → General** (or with the switch next to the feature),
the stored value wins and applies without a restart. The rows below say "Default only" for
them. Everything else is read once at start.

### Core

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_CONFIG` | — | path to a YAML config file |
| `RDPANEL_LISTEN` (`listen`) | `:21114` | HTTP bind address (production: `127.0.0.1:31114` behind a reverse proxy) |
| `RDPANEL_PUBLIC_URL` (`public_url`) | — | external base URL, e.g. `https://desk.example.com`; used for OIDC callbacks, enables HSTS when https |
| `RDPANEL_ADMIN_URL` (`admin_url`) | = public URL | base URL of the panel (SPA + `/api/v1/*`) when it is served from another (e.g. internal) host |
| `RDPANEL_DATA_DIR` (`data_dir`) | `/data` | data directory |
| `RDPANEL_DB_TYPE` (`db_type`) | `sqlite` | database engine: `sqlite` (default) or `postgres` |
| `RDPANEL_DB_PATH` (`db_path`) | `<data>/panel.db` | SQLite database file |
| `RDPANEL_DATABASE_URL` (`database_url`) | — | PostgreSQL DSN (e.g. `postgres://user:pass@host:5432/rdpanel?sslmode=require`); a `postgres://`/`postgresql://` URL selects `db_type: postgres`. A secret: redacted by `rdpanel config print`. See [deploy.md → PostgreSQL](deploy.md#postgresql-database-optional) |
| `RDPANEL_DATABASE_URL_FILE` (`database_url_file`) | — | file holding the DSN (Docker/Kubernetes secrets), read when `RDPANEL_DATABASE_URL` is empty |
| `RDPANEL_SECRET_KEY` (`secret_key`) | — | base64 32-byte key for secrets at rest; otherwise read/generated in the key file |
| `RDPANEL_SECRET_KEY_FILE` (`secret_key_file`) | `<data>/secret.key` | generated with mode 0600 on first start — **back it up** |

### Auth and sessions

| variable (yaml key) | default | description |
|---|---|---|
| `RUSTDESK_API_JWT_KEY` (`auth.jwt_key`) | — | HS256 key for client tokens, used verbatim; must equal hbbs' key and the legacy rustdesk-api key |
| `RDPANEL_JWT_KEY_FILE` (`auth.jwt_key_file`) | `<data>/jwt.key` | generated key used when `RUSTDESK_API_JWT_KEY` is unset |
| `RDPANEL_TOKEN_LIFETIME` (`auth.token_lifetime`) | `4380h` | sliding lifetime of client tokens |
| `RDPANEL_JWT_LIFETIME` (`auth.jwt_lifetime`) | = token lifetime | fixed JWT `exp` (what hbbs enforces; hbbs cannot see revocation) |
| `RDPANEL_SESSION_IDLE` (`auth.session_idle`) | `12h` | panel session idle timeout |
| `RDPANEL_SESSION_ABSOLUTE` (`auth.session_absolute`) | `168h` | panel session absolute lifetime |

### Passkeys

See [deploy.md → Passkeys](deploy.md#passkeys) for how the RP id and origins are chosen.

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_WEBAUTHN_RP_ID` (`webauthn.rp_id`) | host of the admin URL | passkey relying party id: the panel host or a parent domain of every origin (passkeys are bound to it — changing it invalidates registered passkeys) |
| `RDPANEL_WEBAUTHN_ORIGINS` (`webauthn.origins`) | admin URL origin (+ public URL origin when within the RP id) | comma-separated origins (`scheme://host[:port]`) the panel is opened from; passkeys are off when neither this nor a URL is set, or the host is an IP address |

### HTTP and metrics

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_TRUSTED_PROXIES` (`http.trusted_proxies`) | `127.0.0.0/8,::1/128` | IPs/CIDRs whose forwarding headers are trusted |
| `RDPANEL_REAL_IP_HEADER` (`http.real_ip_header`) | `X-Forwarded-For` | or `X-Real-IP`, `CF-Connecting-IP` |
| `RDPANEL_METRICS_ALLOW` (`http.metrics_allow`) | `127.0.0.0/8,::1/128` | client IPs allowed to read `/metrics` |
| `RDPANEL_METRICS_PER_DEVICE` (`http.metrics_per_device`) | `false` | also export `rdpanel_presence_device_online{id}`, one series per device (cardinality = fleet size). Default only: Settings → General → Monitoring and alerts overrides it at runtime |

### hbbs/hbbr

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_HBB_REF` | — (set by the image) | hbbs/hbbr source ref reported as `hbb_ref` in `rdpanel_build_info` |
| `RDPANEL_HBBS_ID_SERVER` (`hbbs.id_server`) | `127.0.0.1:21116` | hbbs rendezvous address (admin channel = port − 1) |
| `RDPANEL_HBBS_RELAY_SERVER` (`hbbs.relay_server`) | `127.0.0.1:21117` | hbbr address (admin channel on the same port) |
| `RDPANEL_HBBS_RELAY_PUBLIC_HOST` (`hbbs.relay_public_host`) | first entry of `RELAY` | public `host[:port]` of the co-located hbbr; seeds the local relay of Server → Relays ([relay agents](relay-agents.md)) |
| `RDPANEL_CLIENT_ID_SERVER` (`hbbs.client_id_server`) | host of `RDPANEL_PUBLIC_URL` | ID server (`host[:port]`) handed to RustDesk clients in the config string, QR code, installers and share links, when hbbs has another name than the panel. Display only: the panel still talks to hbbs on `RDPANEL_HBBS_ID_SERVER`. Default only: **Settings → General → Addresses for clients** overrides it |
| `RDPANEL_CLIENT_RELAY_SERVER` (`hbbs.client_relay_server`) | `RDPANEL_HBBS_RELAY_PUBLIC_HOST`, else the client ID server's host | relay (`host[:port]`) handed to RustDesk clients. Display only: unlike `RDPANEL_HBBS_RELAY_PUBLIC_HOST` it leaves Server → Relays alone. Default only, like the ID server |
| `RDPANEL_HBBS_PUBLIC_KEY_FILE` (`hbbs.public_key_file`) | `<data>/id_ed25519.pub` | hbbs public key served to clients |
| `RDPANEL_HBBS_ENABLED` (`hbbs.enabled`) | `true` | presence poller + hbbs/hbbr reconciler workers |
| `RDPANEL_HBBS_WEB_PROXY` (`hbbs.web_proxy`) | `true` | serve `/ws/id` and `/ws/relay` and proxy the web client's WebSockets to the hbbs/hbbr WebSocket listeners below |
| `RDPANEL_HBBS_WS_ID_SERVER` (`hbbs.ws_id_server`) | id server port + 2 (`127.0.0.1:21118`) | hbbs WebSocket address behind `/ws/id` |
| `RDPANEL_HBBS_WS_RELAY_SERVER` (`hbbs.ws_relay_server`) | relay server port + 2 (`127.0.0.1:21119`) | hbbr WebSocket address behind `/ws/relay` |
| `RDPANEL_HBBS_POLL_INTERVAL` (`hbbs.poll_interval`) | `5s` | presence poll period (batched `OnlineRequest`) |
| `RDPANEL_HBBS_RECONCILE_INTERVAL` (`hbbs.reconcile_interval`) | `15s` | admin-channel probe / drift-correction period |
| `RDPANEL_HBBS_LIST_DIR` (`hbbs.list_dir`) | empty | hbbr working dir; when set, `blacklist.txt`/`blocklist.txt` are kept in sync there (`/data` in the s6 image) |
| `RDPANEL_HBBS_AUTHZ` (`hbbs.authz`) | `true` | serve `POST /internal/hbbs/authorize`, where hbbs asks before every connection whether it may start and with which control permissions (connection rules and control roles, [acl-policy.md → Enforcement](acl-policy.md#3-enforcement)). Answers only loopback peers without proxy headers that present the secret below; anything else gets a 404. `false` = no endpoint and no secret file: rules are then only enforced after the fact and roles not at all |
| `RDPANEL_HBBS_AUTHZ_SECRET_FILE` (`hbbs.authz_secret_file`) | `<data>/hbbs-authz.key` | bearer secret hbbs presents (its `AUTHZ_SECRET_FILE`); generated on first start (32 random bytes as hex, mode 0600) when missing, an existing file is used as is (at least 16 characters). In the image `key-secret` creates it before hbbs starts, so set the path through this variable, not only in the YAML file |
| `RDPANEL_HBBS_AUTHZ_FAIL_CLOSED` (image only, no YAML key) | `false` | read by the image's hbbs run script: `true` passes `AUTHZ_FAIL_CLOSED=Y` to hbbs, which then refuses connections while the authorization endpoint does not answer (panel down, wrong secret, timeout) instead of letting them through without the panel's decision. Turn it on when AI agents connect through this server ([acl-policy.md → AI agents](acl-policy.md#ai-agents)). Running hbbs yourself: set `AUTHZ_FAIL_CLOSED=Y` |
| `RDPANEL_HBBS_AUTHZ_ALLOW_FROM` (`hbbs.authz_allow_from`) | empty | IPs/CIDRs, besides loopback, whose TCP peers the authorization endpoint answers: hbbs in another container or pod, reaching the panel over a Docker bridge (`172.18.0.0/16`) or a cluster network. They still need the secret and must not carry forwarding headers. Set hbbs's `AUTHZ_URL` to the panel's address on that network yourself |

### Logging and updates

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_LOG_LEVEL` (`log.level`) | `info` | `debug`, `info`, `warn`, `error`. Default only: Settings → General → Monitoring and alerts or the level picker in Server → Logs changes it at runtime |
| `RDPANEL_LOG_FORMAT` (`log.format`) | `json` | `json` or `text` |
| `RDPANEL_LOGS_BUFFER` (`logs.buffer`) | `2000` | Server → Logs: recent lines kept in memory per source (hbbs, hbbr, panel), 0–100000; `0` turns the page off |
| `RDPANEL_LOGS_DIR` (`logs.dir`) | — (image: `/run/rdpanel/logs`) | s6-log directories (`<dir>/<source>/current`) the panel tails for hbbs/hbbr/panel lines; empty = only the panel's own lines ([deploy.md → Server logs](deploy.md#server-logs)) |
| `RDPANEL_UPDATE_CHECK` (`update_check`) | `true` | About page "update available" check: the server asks the GitHub releases API at most every 6 h (failures tolerated); `false` = no outbound request. Default only: Settings → General or the switch on the About page overrides it at runtime |
| `RDPANEL_API_DOCS` (`api_docs`) | `auth` | interactive admin API docs at `/api/v1/docs` and the spec at `/api/v1/openapi.yaml` / `.json`: `auth` = signed-in panel users or API tokens (browsers are sent to the login), `public` = readable without login (calls still need auth), `off` = 404 ([api.md](api.md#interactive-docs)). Default only: Settings → General → API docs overrides it at runtime |
| `RDPANEL_MCP` (`mcp`) | `off` | MCP endpoint for AI agents at `/api/v1/mcp` (personal API tokens only): `off` = 404, `read`, `write` or `dangerous` = the highest tool tier offered; each token still gets only what its scope and role allow ([mcp.md](mcp.md#streamable-http-apiv1mcp)). Only the default: admins switch it at runtime in **Settings → General** or in **Profile → Connect an AI agent**, and once saved there the panel setting wins. The stdio `rdpanel mcp` needs no server setting |
| `RDPANEL_WEBCLIENT_ENABLED` (`webclient.enabled`) | `true` | browser remote desktop client at `/connect` for signed-in users ([web-client.md](web-client.md)). Default only: Settings → General → Clients (or the switches on `/connect` while it is off) overrides it at runtime |
| `RDPANEL_WEBCLIENT_ADMIN_ONLY` (`webclient.admin_only`) | `false` | offer the web client to panel admins only. Default only, like `RDPANEL_WEBCLIENT_ENABLED` |
| `RDPANEL_WEBCLIENT_ID_URL` (`webclient.id_url`) | same origin `/ws/id` | WebSocket URL of hbbs (port 21118) as browsers reach it, e.g. `wss://rd.example.com/ws/id` |
| `RDPANEL_WEBCLIENT_RELAY_URL` (`webclient.relay_url`) | same origin `/ws/relay` | WebSocket URL of hbbr (port 21119) as browsers reach it |
| `RDPANEL_WEBCLIENT_SERVERS` (`webclient.servers`) | none | other servers offered in the web client: JSON array (env) / YAML list of `{name, id_url, relay_url, key}`; `id_url`/`relay_url` must be `wss://` (relay defaults to `id_url` with `/ws/relay`), `key` is that server's `id_ed25519.pub`. Their origins are added to the CSP ([web-client.md → Other servers](web-client.md#other-servers)) |
| `RDPANEL_WEBCLIENT_CUSTOM_SERVERS` (`webclient.custom_servers`) | `false` | let users enter any server (host + key, or a RustDesk config string); the CSP then allows WebSocket connections to every `wss:` origin |
| `RDPANEL_CLIENT_DOWNLOADS_ENABLED` (`client_downloads.enabled`) | `true` | "Install client" page: the server looks up RustDesk releases on GitHub (at most every 6 h) and serves the official Windows installer under a file name carrying this server's settings (cached in `<data_dir>/clients`, SHA-256 checked); `false` = the page shows only the settings and QR code, no outbound request ([install-client.md](install-client.md)). Default only: Settings → General → Clients or the admin card on the Install client page overrides it at runtime |
| `RDPANEL_CLIENT_DOWNLOADS_VERSION` (`client_downloads.version`) | latest | pin the offered RustDesk release, e.g. `1.4.2`. Default only, like `RDPANEL_CLIENT_DOWNLOADS_ENABLED` |
| `RDPANEL_SHARE_LINKS_ENABLED` (`share_links.enabled`) | `false` | public share links: admins (and user groups an admin allows) create links `<public_url>/s/<token>` that give anyone the client set up for this server and its connection settings; the public host must forward `/s/` ([share-links.md](share-links.md)). Off: `/s/*` is 404 and the panel hides the feature. Only the starting value: the switch in Settings decides once it has been used |
| `RDPANEL_ACME_HOST` (`acme.host`) | | panel name for HTTPS inside the built-in WireGuard; accepts the certificate authority's terms ([HTTPS](vpn.md#https)) |
| `RDPANEL_ACME_DNS_LISTEN` (`acme.dns_listen`) | `:5353` | where the DNS check is answered while a certificate is issued (UDP and TCP) |
| `RDPANEL_ACME_DIRECTORY` (`acme.directory`) | Let's Encrypt | ACME directory URL |
| `RDPANEL_CLIENTS_SYSINFO_PRESETS` (`clients.sysinfo_presets`) | `true` | apply the `preset-*` fields (owner, device group, note, address book entry) a custom RustDesk client sends with a new device's first sysinfo. Clients send them without signing in, so anyone who can reach the client API can set them for a new device; they never make an admin the owner and never change an entry already in an address book. Turn off when you do not deploy clients with presets. Default only: Settings → General → Clients overrides it at runtime |
| `RDPANEL_WEBHOOK_URL` (`webhook.url`) | empty | HTTP/HTTPS endpoint for critical alerts (relay degraded/offline, hbbs down, agent approval requests); empty = disabled. Logs show only its scheme and host ([webhooks](#webhooks)). Default only: Settings → General → Monitoring and alerts overrides URL and secret once saved |
| `RDPANEL_WEBHOOK_SECRET` (`webhook.secret`) | empty | optional HMAC-SHA256 secret: requests are signed over timestamp and body (`X-RDPanel-Timestamp`, `X-Signature-256`; [verifying](#webhooks)). Default only, like `RDPANEL_WEBHOOK_URL`; a secret saved in the panel is stored encrypted and never shown again |
| `RDPANEL_TELEGRAM_BOT_TOKEN` (`telegram.bot_token`) | empty | Telegram bot (from @BotFather) that posts the same alerts as the webhook, approval requests included; notifications only ([Telegram](#telegram)). Default only: Settings → General → Monitoring and alerts overrides token and chat once saved; a token saved there is stored encrypted |
| `RDPANEL_TELEGRAM_CHAT_ID` (`telegram.chat_id`) | empty | chat to post to: a numeric id (`-1001234567890`) or `@channel`; both token and chat are needed |
| `RDPANEL_TELEGRAM_THREAD_ID` (`telegram.thread_id`) | empty | topic of a forum group to post to (`message_thread_id`, the `42` of a topic link `t.me/c/1234567890/42`); empty = the chat itself, which is the General topic in a forum group. Default only, like the chat |
| `RDPANEL_TELEGRAM_LOCALE` (`telegram.locale`) | `en` | language for Telegram notifications and test messages. Set to `zh` for Simplified Chinese |

### Federation

Off by default; see [deploy.md → Panel federation](deploy.md#panel-federation).

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_FEDERATION_ENABLED` (`federation.enabled`) | `false` | serve `/api/v1/federation/{health,relays}` to peer panels and sync the peers registered in Server → Federation; when off, those endpoints do not exist and nothing is synced |
| `RDPANEL_FEDERATION_TOKEN` (`federation.token`) | — | bearer token peer panels must present to this panel (at least 16 characters, required when enabled); give it only to the panels allowed to read this one |

### E-mail (SMTP)

Leave `RDPANEL_SMTP_HOST` empty to configure e-mail in **Settings → E-mail** instead (or
not at all). Feature overview: [deploy.md → E-mail](deploy.md#e-mail-verification-codes-and-password-reset).

| variable (yaml key) | default | description |
|---|---|---|
| `RDPANEL_SMTP_HOST` (`smtp.host`) | empty | outgoing mail server; empty = e-mail is configured in Settings → E-mail (or off). When set, the whole `smtp.*` block comes from the configuration and is read-only in the panel |
| `RDPANEL_SMTP_PORT` (`smtp.port`) | 587 / 465 / 25 | default follows the encryption |
| `RDPANEL_SMTP_ENCRYPTION` (`smtp.encryption`) | `starttls` | `starttls`, `tls` (implicit TLS, SMTPS) or `none` |
| `RDPANEL_SMTP_USERNAME`, `RDPANEL_SMTP_PASSWORD` (`smtp.username`, `smtp.password`) | empty | AUTH PLAIN or LOGIN; `RDPANEL_SMTP_PASSWORD_FILE` (`smtp.password_file`) reads the password from a file |
| `RDPANEL_SMTP_FROM` (`smtp.from`) | — | sender, e.g. `RD Panel <panel@example.com>` (required with a host) |
| `RDPANEL_SMTP_INSECURE_SKIP_VERIFY` (`smtp.insecure_skip_verify`) | `false` | accept any TLS certificate (self-signed relays only) |

## Webhooks

With a webhook URL set (in **Settings → General → Monitoring and alerts**, or
`RDPANEL_WEBHOOK_URL` as the default), critical events (relay degraded/offline, hbbs down) and agent approval
requests (`approval.requested`) are POSTed as JSON `{"event", "timestamp", "data"}`. Every request carries
`X-RDPanel-Timestamp` (Unix seconds). With `RDPANEL_WEBHOOK_SECRET` set it also carries

```text
X-Signature-256: sha256=<hex HMAC-SHA256(secret, X-RDPanel-Timestamp + "." + raw body)>
```

To verify, recompute the HMAC over the timestamp header, a `.` and the raw request body,
compare it in constant time, and reject requests whose timestamp is more than a few
minutes old (replays). Receivers written for releases up to 0.10.7, which signed the body
alone, must be updated.

The URL is treated as a secret (Slack/Teams-style URLs embed their token): panel logs name
only its scheme and host, and Server → Logs redacts the URL and the secret.

## Telegram

The panel can post the same alerts to a Telegram chat: create a bot with @BotFather, add it
to the chat (or make it an admin of the channel) and set the bot token and chat in
**Settings → General → Monitoring and alerts** (or `RDPANEL_TELEGRAM_BOT_TOKEN` and
`RDPANEL_TELEGRAM_CHAT_ID` as defaults). **Send test** checks the setup. Messages are plain
text with a link to the panel (an approval request links to its card in Approvals); the bot
has no buttons and reads nothing, so decisions are always made in the panel. The token is
stored encrypted, never shown again and redacted from logs.

In a forum group, set **Topic ID** (or `RDPANEL_TELEGRAM_THREAD_ID`) to post into one topic
instead of General: it is the last number of a link to the topic, `42` in
`t.me/c/1234567890/42`.

## Example YAML

```yaml
listen: 127.0.0.1:31114
public_url: https://desk.example.com
data_dir: /data
auth:
  token_lifetime: 4380h
http:
  trusted_proxies: [127.0.0.1/32]
  real_ip_header: X-Real-IP
log:
  level: info
```
