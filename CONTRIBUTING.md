# Contributing to RD Panel

Thanks for helping. Bug reports, translations, docs and code are all welcome.

Before you start on something big, open an issue first so we can agree on the approach.
Security problems do not go into issues: see [SECURITY.md](SECURITY.md). Everyone here
follows the [code of conduct](CODE_OF_CONDUCT.md).

## Issues

- Search the [existing issues](https://github.com/bropines/rdpanel/issues) first.
- For a bug, use the bug report form. The RD Panel version (About page), the RustDesk client
  version and how you deploy (image, Helm, binary; reverse proxy; SQLite or PostgreSQL)
  usually decide where to look.
- For a feature, start with the problem you want solved.

## Setting up

You need Go 1.27.4 or newer and Node 20.19 or newer with npm. The binary is built without CGO.

```sh
make web build          # web/dist, then bin/rdpanel with the UI embedded
cd web && npm run dev:mock    # UI against in-memory mocks (admin/admin, TOTP 123456)
```

[README.md](README.md#building-from-source) has the full build instructions and
[AGENTS.md](AGENTS.md) the layout of the repository.

## Before you open a pull request

```sh
make lint     # go vet + staticcheck + web typecheck and eslint
make test     # go vet + go test -race + web tests
```

The database tests also run on PostgreSQL in CI. To run them locally (the role needs
`CREATEDB`):

```sh
RDPANEL_TEST_PG_DSN='postgres://postgres:pw@127.0.0.1:5432/postgres?sslmode=disable' go test ./...
```

## Rules of the codebase

They protect existing installations. [AGENTS.md](AGENTS.md#rules) has the details.

- RustDesk clients first. Changes under `internal/clientapi` must keep official RustDesk
  clients working: tolerate unknown fields, keep field names and types, extend the contract
  tests.
- The admin API is contract-first. Edit `api/openapi.yaml`, run `make gen`, implement the
  handler and add an MSW mock for the UI.
- Migrations are append-only. Add the next `000NN_` file for SQLite and for PostgreSQL;
  never edit one that was released.
- Security defaults stay on: hashed tokens, encrypted secrets, CSRF on cookie sessions,
  rate limits on auth endpoints, client IPs only from trusted proxies, no secrets in logs.
- hbbs/hbbr changes go to [bropines/rustdesk-server](https://github.com/bropines/rustdesk-server)
  and must be opt-in, with upstream behaviour as the default.
- UI text goes into every locale under `web/src/i18n/locales/`; a test checks that the
  keys match. Check light and dark theme and a phone-sized screen.
- New settings get an `RDPANEL_*` variable and YAML key, a row in
  `docs/configuration.md` and `docs/deploy.md`, and an entry in
  `deploy/rdpanel.env.example` when operators are likely to set them.
- The product is called RD Panel (`rdpanel`). Use "RustDesk" only to describe
  compatibility.

## Translations

To add a language to the UI, add one file:

1. Copy `web/src/i18n/locales/en.json` to `<code>.json`, where `<code>` is the language
   tag browsers send (`fr`, `pt-BR`). Translate the values; keep the keys,
   `{{variables}}` and tags as they are.
2. Set its `meta` block: `name` is the language's own name for the language menu
   (`Français`), `htmlLang` the tag for `<html lang>` (usually the same code; `zh-Hans`
   for `zh`).
3. Plural keys need every form the language has (`_one`, `_few`, `_many`, `_other`...,
   as `Intl.PluralRules` lists them).

Nothing else to register: the language menu, browser-language detection (`fr-CA` picks
`fr`) and the API docs page find the file, and `npm test` checks it against `en.json`
(same keys, plural forms, variables, no empty strings). Each language is its own chunk,
loaded only when someone picks it.

Server-side translations are optional. To also support e-mails and OIDC sign-in
pages, add an `internal/locale/messages/<code>.json` catalogue, register the code
in `internal/locale/locale.go`, the `Locale` enum in `api/openapi.yaml` and
`EMAIL_LANGUAGES` in `web/src/i18n/languages.ts`, then run `make gen`.
Each server language needs a UI file for the e-mail language menu. UI-only
languages leave e-mail preferences unchanged. OIDC picks the first available
language by browser preference, falling back to English.

## Commits and pull requests

- Commit subjects follow `type(scope): summary`, for example `feat(relays): …`,
  `fix(oidc): …`, `docs: …`, `ci: …`.
- Keep a pull request to one topic and link the issue it closes.
- Say how you tested it. For UI changes, screenshots in light and dark help a lot.

By contributing you agree that your contribution is licensed under the AGPL-3.0 licence of this
repository (see [LICENSE](LICENSE)).
