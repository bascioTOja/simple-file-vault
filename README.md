# Simple File Vault

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)

A private, self-hosted panel for uploading and sharing files under your own domain, written in Rust
(Axum + SQLite). A single user signs in with a password, uploads files of any size, copies public links,
renames and deletes files. Files can be dragged to reorder them and arranged into virtual groups, and the
search box also looks inside groups. The panel UI is in Polish.

## Features

- Streaming uploads with no size limit, published atomically, with an overwrite prompt on name conflicts.
- Upload by file picker, drag-and-drop or pasting from the clipboard (Ctrl+V); pasted screenshots get a
  timestamped name such as `clipboard-20260101-120000.png`.
- Public links served directly by nginx (Range requests, sandboxed CSP, forced download of active types).
- Rename (including a random-name generator), delete and copy-link actions.
- Drag-and-drop reordering and virtual groups with live, animated reflow; groups can be renamed and
  collapsed, and start collapsed on every visit.
- File-type icons (image, video, audio, archive, other) and search across all files, including grouped ones.
- Live updates: uploads, deletions, renames, reordering and group changes appear in every open panel
  without reloading the page.
- Temporary public upload links (`/_/?p=<token>`) with optional file-count, size and expiry limits; files
  sent through a link land in their own group.
- Argon2id password hash, CSRF and `Origin` checks on every state-changing request, strict session cookie.

## How it works

The examples use the domain `files.example.com` — replace it with your own in `.env` (`APP_ORIGIN`,
`DOMAIN`) and in the file names under `vhost.d/`. An existing `nginx-proxy` serves the files directly from
the shared volume, while the application handles `/` and every route under `/_/`. Files are public to
anyone who knows their URL; directories are never listed. There is no limit on file size or total
storage, so the disk can fill up — monitor free space.

## Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `APP_PASSWORD_HASH` | yes | — | Argon2id hash of the panel password (see below). |
| `APP_ORIGIN` | yes | — | Public HTTPS origin without a trailing slash, e.g. `https://files.example.com`. |
| `LISTEN_ADDR` | no | `0.0.0.0:3000` | Address the server listens on. |
| `DATA_DIR` | no | `/data` | Directory for the SQLite database and uploaded files. |
| `DOMAIN` | Compose | — | Hostname for `nginx-proxy` and Let's Encrypt. |
| `LETSENCRYPT_EMAIL` | Compose | — | E-mail address for certificate notices. |

See [`.env.example`](.env.example) for a template.

## Deployment

1. Point the DNS record for `files.example.com` at the server. An existing `nginx-proxy` and
   `acme-companion` are required, attached to an external Docker network named `nginx-proxy`. This Compose
   file neither creates a second proxy nor changes the existing one.
2. Copy `.env.example` to `.env` and set `APP_ORIGIN`, `DOMAIN` and `LETSENCRYPT_EMAIL`. Generate the
   Argon2id hash locally with `cargo run --release -- --hash-password`, or run
   `docker build -t file-uploader-app .` followed by `docker run --rm -it file-uploader-app --hash-password`.
   The password is read without echo. Put the result in `.env` in single quotes (they preserve the `$`
   characters):

   ```dotenv
   APP_PASSWORD_HASH='$argon2id$...'
   ```

3. Run `docker compose up -d --build app`. The application creates the `files` subdirectory on the
   volume. Check the actual volume name, e.g. in the `Mounts` field of
   `docker inspect $(docker compose ps -q app)`; by default it is `file-uploader_files-data`.
4. In the configuration of the **existing** `nginx-proxy` container, mount the `files` subdirectory of the
   same volume read-only at `/srv/files`. Example fragment of its Compose file (replace the volume name with
   the real one):

   ```yaml
   services:
     nginx-proxy:
       volumes:
         - type: volume
           source: uploader-files
           target: /srv/files
           read_only: true
           volume:
             subpath: files
   volumes:
     uploader-files:
       external: true
       name: file-uploader_files-data
   ```

   Mounting a subdirectory requires a Docker Engine with `volume-subpath` support (26.0+) and a recent
   Compose; the directory must exist before the proxy starts. Do not mount the whole `/data` under
   `/srv/files`, because it also contains the SQLite database. Keep all existing proxy and ACME settings.
5. Place both `vhost.d/files.example.com` and `vhost.d/files.example.com_location` in the
   `/etc/nginx/vhost.d` directory of **nginx-proxy**. The first configures static files and disables the
   body size limit; the second disables request buffering for the application's default location. Before
   reloading, inspect the generated `/etc/nginx/conf.d/default.conf`: `proxy_pass` in `@files_app` must
   point to the real upstream name for this host (it may differ with `SHA1_UPSTREAM_NAME` or another
   template). Then recreate the proxy with the new mount, run `docker exec nginx-proxy nginx -t` and
   reload it. Use the actual container name if it differs.

When migrating from a previous setup, disable the old `files` container and remove its routing for this
host so it does not compete with the application. File names starting with `_` are reserved: rename any
such files on disk before restarting the application. Do not run multiple instances of the application on
the same volume: sessions, synchronization and locks are local to the process.

To change the domain, update `APP_ORIGIN`, the proxy variables, the vhost file names, the upstream
reference and DNS. `APP_ORIGIN` must be an HTTPS origin without a trailing slash. For local runs you can
set `DATA_DIR` and `LISTEN_ADDR`, but Secure cookies and the `Origin` check still require HTTPS.

## Security model

The session cookie is host-only with `Path=/_/`, `HttpOnly`, `Secure` and `SameSite=Strict`. A signed-in
session expires after 30 days without opening the panel: every visit to `/_/` extends it by another 30
days (API requests do not). The anonymous session of the sign-in page lasts 12 hours. All sessions end
when the process restarts. `/` redirects to `/_/` so that the browser sends the
session cookie. Every state-changing request, including sign-in, requires a matching `Origin` header and
an `X-CSRF-Token` header; signing in requires JavaScript. Sign-in is rate limited globally per process to
10 attempts per minute, without trusting client-supplied IP headers. This is a simple limit that can
temporarily block legitimate sign-ins as well.

Files are streamed to `/data/tmp` and published atomically to `/data/files` on the same volume. On startup
the application removes leftover temporary files and reconciles the database with the directory; an
invalid or non-UTF-8 name in the directory blocks startup so that an administrator must step in. Do not
add symbolic links manually: nginx does not follow them.

Existing files can be renamed in the panel. The new name follows the same validation rules as on upload;
the application rejects disallowed names and names already taken on disk or in the database, without
overwriting files. Renaming updates the name and MIME type in the database without changing the content or
the upload time.

nginx supports Range requests and sends a sandbox CSP and `nosniff`. HTML, HTM, SVG, XML and JS files are
additionally sent as attachments. Because the files and the panel share an origin, do not remove these
protections or the ban on names starting with `_` and `.`. The panel has its own CSP without inline
JavaScript, `frame-ancestors 'none'` and `Referrer-Policy: same-origin`. File responses use
`Cache-Control: public, no-cache`; conditional validators are disabled because nginx's default ETag
depends on size and modification time with one-second precision, so it could return a wrong 304 after a
file is quickly overwritten with content of the same size.

## Ordering and groups

File order and groups are virtual: they are stored only in SQLite (the `file_groups` table and the
`group_id` and `position` columns of `files`), so they never change file paths or URLs. The panel saves
the whole layout through `PUT /_/api/layout` with the same `Origin` and `X-CSRF-Token` checks. The layout
must contain exactly all files in the database, otherwise the server returns `409` and the panel reloads.
A group name has 1–100 characters without control characters, and groups cannot be nested. A newly
uploaded or manually added file goes to the top of the list, overwriting and renaming keep its place, and
groups without files are removed. Collapsed state lives only in the browser — all groups start collapsed.

## Public upload links

The share icon (**Nowy link publiczny**) in the top-right corner of the page creates a link of the form
`https://files.example.com/_/?p=<token>`, where the token has 10 random characters from `[A-Za-z0-9]`.
Optional limits are set when the link is created: the maximum number of files, the maximum total size in MB
(1 MB = 1024² bytes) and how long the link stays valid (hours or days). Active links are listed under the
button with their usage (used / max) and can be copied or deleted there; deleting a link, or its expiry,
never deletes files already sent through it. Links are stored in SQLite (`public_links`) and survive
restarts; expired links are removed when the panel is opened.

The page behind a link needs no sign-in and never sets or reads the session cookie. It shows the same drop
zone as the panel (file picker, drag-and-drop, Ctrl+V) and the remaining limits below it. Uploads go to
`POST /_/api/public/upload?p=<token>`, which requires a matching `Origin` and the link's own
`X-CSRF-Token` (rendered into the public page). Names are validated as usual; a public upload never
overwrites anything — when a name is taken the file is saved as `name (2).ext`, `name (3).ext` and so on.
The size limit is enforced while streaming (`413`), the file limit before it (`403`), and both again
atomically when the file is published, so parallel uploads cannot exceed them. An unknown or expired token
gives `404`.

Files sent through a link are placed in a virtual group named `<token> - <YYYY-MM-DD>` (the creation date in
the owner's time zone), created at the top of the list on the first upload. Later uploads join whichever
group currently holds the link's files (`files.public_link_id`), so the group may be renamed or moved. Owner
endpoints: `POST /_/api/public-links` and `DELETE /_/api/public-links/{token}`, both with the usual
`Origin` and `X-CSRF-Token` checks. nginx needs no changes, because `/_/` already goes to the application.

A link is a bearer secret: anyone who has it can upload until it expires, is deleted or reaches its limits.
A link without a size limit lets them fill the disk, so prefer setting one.

## Live updates

Every successful upload, deletion, rename and layout change (and every reconciliation after a failed one)
increments an in-memory revision number. Open panels listen on `GET /_/api/events`, a Server-Sent Events
stream that requires a signed-in session but does not extend it. The stream sends the current revision on
connect and again after each change; a panel that sees a revision different from the one its page was
rendered with fetches `/_/` again and replaces the file list in place, keeping collapsed groups and the
search filter. A refresh waits until the user finishes dragging, renaming a group or saving a layout. The
stream re-checks its session every 60 seconds and closes after sign-out or expiry, sends a keep-alive
comment every 25 seconds and carries `X-Accel-Buffering: no`, so nginx passes events through without
buffering; the existing `proxy_read_timeout` needs no change. Events are local to the process, like
sessions.

## Backup

SQLite runs in WAL mode. For a consistent copy of the database **and** the files, stop the application
during the backup to rule out a concurrent upload or deletion. On a server with a POSIX shell:

```sh
docker compose stop app
docker compose run --rm --no-deps --entrypoint sqlite3 app /data/db.sqlite ".backup /data/db-backup.sqlite"
docker compose run -T --rm --no-deps --entrypoint tar app -C /data -czf - files db-backup.sqlite > backup.tar.gz
docker compose run --rm --no-deps --entrypoint rm app /data/db-backup.sqlite
docker compose start app
```

Keep the archive off the server and test restores regularly. If any step fails, do not treat the copy as
valid, and start the application again. To restore, stop the services, restore `files` and
`db-backup.sqlite` as `/data/db.sqlite` into an empty volume, and make sure the data is owned by the `app`
container user; do not combine the restored database with old WAL/SHM files.

## Development

Guidance for coding agents, the project map and the security invariants are in
[`AGENTS.md`](AGENTS.md). Check changes from the repository root:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The `upload_over_one_gib_streaming` test is skipped by default because it writes more than 1 GiB to
disk. Do not run it without a reason and consent to that write. The `.env` file and the contents of
`data/` are local data — never add them to commits or documentation.

## License

Released under the MIT License — see [`LICENSE`](LICENSE).
