
# A+ GPT

A+ GPT is a browser-based AI research, learning, and coding assistant. This repository contains the GitHub Pages frontend and the Cloudflare Worker backend.

## Project URLs

- Frontend: https://agneaditya55-ui.github.io/A-Chatbot/
- Storage inspector: https://agneaditya55-ui.github.io/A-Chatbot/storage.html
- Testing API: https://aplus-gpt-api-test.agneaditya55.workers.dev/api
- Production API: https://aplus-gpt-api.agneaditya55.workers.dev/api

## Environment separation

The frontend has two explicit environments:

| Environment | API | Browser data key |
|---|---|---|
| TESTING | Testing Worker | `aplusgpt_data_testing_v1` |
| PRODUCTION | Production Worker | `aplusgpt_data_production_v1` |

The environment selector is stored separately in `aplusgpt_environment_testing_v1`. In this sandbox build, an absent or unrecognized selector safely defaults to TESTING.

The app loads and saves browser data only under the active environment's data key. Before switching environments, the app asks for confirmation and saves/verifies the current environment's data. A failed target-environment storage write should prevent the switch from completing.

### Browser storage is device-specific

The data stored in `localStorage` belongs to the current browser profile on the current device. It does not automatically synchronize between a phone and a computer. Separate browsers or browser profiles may also have separate data.

The environment-specific browser keys contain the app's local configuration, chat history, locally saved Knowledge entries, memory facts, and statistics. These are distinct from server-side D1 records.

### Login sessions

The frontend keeps Testing and Production session values under separate `sessionStorage` keys:

- `aplusgpt_owner_token_testing` and `aplusgpt_owner_expiry_testing`
- `aplusgpt_owner_token_production` and `aplusgpt_owner_expiry_production`

Environment switching must not clear the other environment's session. Sessions expire; this is not permanent password storage. The storage inspector intentionally does not read or modify session values.

## Legacy data and backups

Older builds used these shared/legacy browser keys:

- `aplusgpt_shared_memory_v1`
- `aplusgpt_upgrade_v1`
- `aplusgpt_storage_v3`

The current build does **not** automatically import, overwrite, or delete these keys. Legacy import is a user-initiated operation available in TESTING only. It requires confirmation and imports into Testing; it must not silently populate Production.

JSON backups are exported from the active environment. Import is handled by the main app and requires confirmation. A backup from a different environment requires an additional explicit confirmation and is merged into the currently active environment only. There is no automatic Testing-to-Production transfer.

**Keep backup files private.** A backup may include app configuration values. Do not publish it, commit it to this repository, or share it publicly.

## Storage inspector

`storage.html` is a read-only, environment-aware browser-storage inspector. It:

- Reads only the active environment's browser data key.
- Displays local statistics, Knowledge entries, chat history, and memory facts.
- Checks whether legacy keys exist and contain valid JSON without importing or changing them.
- Provides structural verification and JSON backup export.
- Does not write to localStorage, switch environments, access login sessions, call the Worker, or modify D1.
- Does not import backups; backup import belongs to the main app.

The Knowledge count on this page is the count of locally stored browser Knowledge entries. It is **not** the server-side D1 Knowledge count.

## Backend and persistence

- `worker.js`: Cloudflare Worker API (current sandbox source version: 1.9.2).
- `wrangler.toml`: Worker configuration template, including the Workers AI binding and model variable.
- Cloudflare Worker secrets are configured in the Cloudflare dashboard, not committed to this repository.
- The Worker expects `APP_PASSWORD` and a `SESSION_SECRET` of at least 32 characters. Never put either secret in frontend code or Git.
- The Worker exposes authenticated application routes for chat/tasks, research, learning, code execution, and Knowledge operations. The health endpoint reports whether AI and D1 bindings are present.
- D1 is server-side persistence. Browser-local Knowledge and D1 Knowledge are separate storage layers; a browser backup is not a D1 database backup.

### Important schema warning

The repository's current `schema.sql` is an older schema reference and does not match the columns queried by the current Worker. **Do not run this file against Testing or Production D1 as a migration.** Reconcile and review the schema separately before any D1 migration. No live D1 schema change is part of the frontend storage work.

## Development and release safety

- All experiments and code edits must be made on `sandbox/safe-development`.
- Treat `main` as protected. Never commit directly to, merge into, or deploy from `main` without the owner's explicit approval.
- Testing Worker and Testing D1 are for validation. Do not use Production Worker or Production D1 for experiments.
- Approval to edit sandbox code is not approval to merge or deploy.
- Preserve the current working behavior, review the diff, run relevant syntax/static/behavioral tests, and report tests that were skipped.
- Never commit passwords, API keys, session secrets, login tokens, or private backup files.

## Current storage work status

The environment-separated `index.html` and read-only `storage.html` have been saved on the sandbox branch. Browser checks reported by the owner include Testing data loading, the storage inspector's 8/8 structural checks, JSON backup download, and Testing/Production environment separation.

These browser checks do not replace Worker/API integration tests, security tests, D1 migration validation, or a separate review before any release.
