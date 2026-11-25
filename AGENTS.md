# Guidance for AI agents

## Project purpose

A private panel for uploading and deleting files. The panel runs on Rust/Axum, and an existing
`nginx-proxy` serves the files directly from the volume. Anyone who knows a public file's URL can download
it. Deployment and backup rules are described in `README.md`. The panel UI and its messages are in Polish;
keep new user-facing text in Polish.

## Structure

| Path | Role |
|---|---|
| `src/main.rs` | Application start-up, configuration from env and Axum server launch. |
| `src/app.rs` | Configuration, application state, routing, sessions, CSRF, file operations, layout/groups and tests. |
| `migrations/` | SQLite migrations managed by SQLx. |
| `templates/` | Askama HTML templates for the panel and the sign-in page. |
| `static/` | Panel JavaScript client (uploads, drag-and-drop, groups, search) and styles. |
| `Dockerfile`, `docker-compose.yml` | Building and running the application image. |
| `vhost.d/` | nginx configuration fragments for the existing proxy. |
| `.github/` | CI workflow and Dependabot configuration. |
| `README.md` | Deployment, operational configuration and backups. |

## Checking changes

Run from the repository root:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The `upload_over_one_gib_streaming` test is intentionally skipped by default because it writes more than
1 GiB to disk. Do not run it without a clear need and consent to that write.

## Security and operational invariants

- Do not read, quote or include in context `.env`, `data/`, the SQLite database, uploaded files or local
  logs. Never put secrets or real data in documentation.
- Never store the password in code. The application uses the Argon2id hash from `APP_PASSWORD_HASH`.
- Keep the `Origin` and `X-CSRF-Token` checks for every state-changing operation, including sign-in.
  Do not weaken the session cookie attributes or the panel's security headers. The panel CSP forbids
  inline scripts and inline `style` attributes in markup.
- File names are validated; paths, names starting with `.` or `_`, and invalid names must stay
  disallowed. Files are streamed to `DATA_DIR/tmp` and published atomically in `DATA_DIR/files`.
- Groups and ordering are virtual and live only in SQLite; they must never change file paths or URLs.
  `PUT /_/api/layout` replaces the whole layout in one transaction and must list exactly the files in the
  database.
- nginx serves the files from the same volume as the application. Keep the vhost protections, including
  the sandbox CSP, `nosniff` and forced download of active file types.
- Do not run multiple application instances on the same volume: sessions, the sign-in limit and file
  locks are local to the process. Uploads have no size or total-storage limit; do not assume the disk is
  protected from filling up.
- When changing routes, configuration, security or storage, update `README.md` and the relevant tests.
  Do not change the existing proxy's configuration or routing without justification.

## Working rules

- Before changing anything, review the existing implementation and tests; prefer small fixes that fit
  them.
- Do not add dependencies or new mechanisms without need. Do not change deployment behaviour in a
  documentation-only task.
- After a code change, run the relevant tests, `cargo fmt --check` and clippy; explicitly report any check
  that was not run.
