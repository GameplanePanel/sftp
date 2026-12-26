# sftp — Specification

How this component works today. The feature design is spec 040 in Gameplane (`specs/040-sftp-access/`); this file follows the code as it lands.

## Purpose

Optional SFTP endpoint, one per cluster, that gives users SFTP access to the files of the game servers they may access, without holding any permission or volume itself. Every login and file operation is sent to the Gameplane API as the signed-in user.

## Responsibilities

- Accept SSH connections, authenticate them through the API, and serve the SFTP subsystem and nothing else.
- Present the servers a user may reach as a folder tree, translate SFTP operations into API file calls, and map API errors to SFTP statuses.
- Close connections whose API session was revoked, cap sessions and transfers per user, and expose Prometheus metrics.

## Non-goals / boundaries

- No shell, exec, port forwarding or SCP (spec 040 FR-004).
- No direct access to game volumes or agents: all file access goes through the Gameplane API.
- No permission decisions: the API's file-access check decides (spec 040 FR-011a).
- No setuid, setgid or sticky bits, no `chmod` or `touch` on files owned by the game's user (the agent is not root), no recursive `rm` (SFTP has none; clients delete file by file). A link pointing outside the server folder can be created but resolves inside it. `chown`/`chgrp` go to the API's `files/chown` (below).

## Directory & package layout

- `main.go`: entrypoint, subcommand dispatch (`serve`, `version`), flag and environment parsing, wiring, metrics HTTP server.
- `internal/apiclient`: HTTP client for the API: login, session check, session end, server list, and the file routes. Sentinel errors (`ErrNotFound`, `ErrPermission`, ...) map HTTP statuses.
- `internal/sshserver`: SSH listener, authentication callbacks, session registry, revocation loop, idle timeout, host key loading, metrics.
- `internal/vfs`: the per-connection virtual file system (`pkg/sftp` handlers), path translation, read and write streaming, transfer limiter.

## External interface / contracts

### Commands

- `sftp version`: prints the build version.
- `sftp serve [flags]`: runs the endpoint until SIGINT or SIGTERM. A flag overrides its environment variable, and the variable overrides the default.

| Flag | Environment variable | Default | Meaning |
|---|---|---|---|
| `--listen` | `GAMEPLANE_SFTP_LISTEN` | `:2222` | SSH listen address |
| `--host-key` | `GAMEPLANE_SFTP_HOST_KEY` | required | host key file, or a directory of keys (a mounted Secret works; `.pub` and hidden names are skipped) |
| `--api-url` | `GAMEPLANE_SFTP_API_URL` | required | Gameplane API base URL; must be `https` |
| `--pki-dir` | `GAMEPLANE_SFTP_PKI_DIR` | none | folder with the endpoint's own certificate and the authority of the install (`tls.crt`, `tls.key`, `ca.crt`), for the API of the same install (the chart's local mode). Read again for every new connection. Leave it empty for a panel reached at its public address; it does not go with `--ca-file` |
| `--service-token-file` | `GAMEPLANE_SFTP_SERVICE_TOKEN_FILE` | required | file holding the service token (`gpsftps_...`) |
| `--ca-file` | `GAMEPLANE_SFTP_CA_FILE` | none | extra PEM CA bundle for the API, added to the system roots |
| `--idle-timeout` | `GAMEPLANE_SFTP_IDLE_TIMEOUT` | `15m` | close a connection with no traffic for this long |
| `--max-sessions-per-user` | `GAMEPLANE_SFTP_MAX_SESSIONS_PER_USER` | `4` | concurrent SSH connections per user |
| `--max-preauth-connections` | `GAMEPLANE_SFTP_MAX_PREAUTH_CONNECTIONS` | `64` | concurrent connections still before authentication; further ones are closed at once |
| `--max-preauth-per-ip` | `GAMEPLANE_SFTP_MAX_PREAUTH_PER_IP` | `8` | the same, per source IP, so one address cannot take every pre-auth slot |
| `--max-transfers-per-user` | `GAMEPLANE_SFTP_MAX_TRANSFERS_PER_USER` | `8` | concurrent file transfers per user, across connections |
| `--default-namespace` | `GAMEPLANE_SFTP_DEFAULT_NAMESPACE` | `gameplane-games` | namespace shown as `/<server>`; must equal the API's default games namespace |
| `--metrics-addr` | `GAMEPLANE_SFTP_METRICS_ADDR` | `127.0.0.1:9102` | address for `/metrics`; empty disables it. Any address that is not loopback needs `--metrics-pki-dir` |
| `--metrics-pki-dir` | `GAMEPLANE_SFTP_METRICS_PKI_DIR` | none | folder with the endpoint's own certificate and the authority of the install. `/metrics` is then mTLS |

Exit code 2 with a message on stderr for a usage or startup error.

### Login

- Password: the callback sends the full SSH username (including a `+target` suffix), the password and the client address to `POST /sftp/v1/login` with the service token.
- Public key: the SSH layer verifies the signature, then (in `VerifiedPublicKeyCallback`, still during authentication) the server logs in through the API with the key's authorized_keys line. A key the API refuses fails only that authentication attempt, so the client tries its next key or falls back to the password. Each refused key is one failed login at the API.
- Every login failure is a generic "permission denied" to the client; the cause is only logged at debug level and counted in metrics.
- A login as `user+server` or `user+namespace/server` roots the connection at that server. Otherwise the root lists the user's servers.

### File tree

- Tree login: `/<server>/...` for servers in the default namespace; `/_namespaces/<ns>/<server>/...` for others. The root, `/_namespaces`, `/_namespaces/<ns>` and each server's top folder are read-only virtual directories (create, rename, remove and write are refused). Kubernetes names cannot start with `_`, so `_namespaces` never collides with a server.
- Target login: `/` is the server's root, read-only itself; the server list is fetched only to check write access before a change.
- Write access: `GET /sftp/v1/servers` marks each server with `write`, the API's file-access decision. On a server marked `write: false`, open-for-write, mkdir, rename and remove are refused with permission denied before any request reaches the file routes, so an upload fails when the file is opened. A server without the field is left to the API, which checks every change itself.
- Paths are cleaned before use, so `..` cannot leave a server and no path can reach another server. A rename between servers is refused.
- Dotfiles are shown, read, written, renamed and deleted like any other file. Reserved names are the exception: components starting with `.gameplane` and the temporary names `.write-`, `.create-`, `.upload-`, `.stream-`, `.edit-`, `.archive-`, `.manifest-`, `.ex-`, `.up-`, `.dl-` are filtered from listings and refused (also as a link target or through a link). The refusal is "Permission denied". The agent applies the same list, so the dashboard Files tab sees the same.
- Links: `ln -s` (`POST files/symlink`), `ln` (`hardlink@openssh.com`, `POST files/link`, same server only) and `readlink` (`GET files/readlink`). `stat` follows links (`files/stat?follow=true`), `lstat` does not. The agent resolves every path like a chroot, so links resolve inside the server folder only. An absolute `ln -s` target is an SFTP path: it must name the same server and is sent relative to the link's folder; the agent refuses a target that climbs above the server folder. A kernel without `openat2` (before 5.6) answers 400 for any path through a link.
- Reads stream with `Range` requests. Reads a little ahead of the stream skip forward and keep the skipped bytes, because `pkg/sftp` may deliver pipelined reads slightly out of order; a far seek reopens the download.
- Packet layer: `internal/sftpext` sits in front of `pkg/sftp` v1.13.13 and adds or answers these extensions: `fstatvfs@openssh.com` (and `statvfs@openssh.com` from `pkg/sftp`; both use `GET files/statfs`, and the virtual folders answer a fixed read-only record), `fsync@openssh.com`, `lsetstat@openssh.com`, `limits@openssh.com` (max packet 256 KiB, read and write length 255 KiB, open handles not limited), `expand-path@openssh.com`, `copy-data` (server-side `cp`: read through the API and written to the destination as one atomic write), `home-directory` (the home is `/`) and `users-groups-by-id@openssh.com` (uid 0 is `root`, the agent's 643143 and the older agent's 65532 are `gameplane`, others unnamed). `posix-rename@openssh.com` and `hardlink@openssh.com` come from `pkg/sftp`.
- Writes: a sequential upload streams in one request per open file (the edit-session write route, like `PUT .../files/stream`). The API commits only when the body ends cleanly, so an aborted upload never replaces an existing file. A new or truncated file starts at offset 0. An existing file opened without truncation resumes at the lowest offset of the first chunks (the API copies the existing prefix). Chunks that arrive slightly out of order (bounded to 4 MiB ahead and 128 chunks, enough for the 64 writes OpenSSH `sftp` keeps in flight) are held until the gap fills; a gap that never fills, a write behind the stream, or a chunk beyond the window aborts the upload with an error. Append mode, out-of-order writes, overwriting in place, reading a file that is open for writing and truncate on a handle use an edit session instead (`files/editopen`, `editwrite`, `editread`, `edittruncate`, `editsync`, `editcommit`, `editabort`): the file is replaced atomically when the handle closes, and a dropped connection aborts the session and leaves the old file. A handle closed without any write leaves an existing file untouched. An empty create makes an empty file. A lost connection aborts the upload (pkg/sftp calls `TransferError`). A client that stops sending and then closes the file normally (OpenSSH `sftp` on Ctrl-C) cannot be told apart from a finished upload, so what it sent is committed.
- `stat`, `lstat` and listings report the entry's numeric uid and gid (the `UIDGID` attribute, and in `ls -l`) when the API sends them; with an older agent no owner is sent. `setstat` and `fsetstat` apply `chmod` (up to 0777), atime and mtime (`put -p`, `get -p`, sync tools) and truncate through `POST files/setattr` (order: size, mode, times); before this they replied OK and did nothing or were refused. `lsetstat@openssh.com` sets them, and the owner, without following a link (`nofollow=true` on `files/setattr` and `files/chown`; the owner comparison uses the link's own stat). The mode and size of a server's own folder (the game's data root) are refused; its times can change. `chown`/`chgrp` (a setstat with `UIDGID`) stat the entry and send only the id that differs from the current owner to `POST files/chown` (OpenSSH copies the unchanged id from its stat, which may be one the agent does not allow); nothing is sent when nothing changes. When this connection's last `stat`/`lstat` of the entry was answered from the listing cache (within 5 s) and the owner has changed since, a request that repeats an id that answer showed is ambiguous (OpenSSH sends back the id it leaves alone, so it may be the unchanged one or the one asked for): it fails with a general failure and the entry leaves the cache, so a retry stats the current owner and works. A `chgrp` therefore never puts back an owner another session changed after the listing, and a `chown` back to the listed owner never reports success without changing it. The agent allows only the game's uid/gid, the shared group and its own ids: 403 becomes "Permission denied", 501 (chown off, for example under the restricted workload profile) becomes "Operation unsupported". Server folders and the virtual folders are refused. A setstat with `UIDGID` but no ids is refused. `remove` refuses directories, `rmdir` refuses non-empty ones; the API delete is never recursive. `remove` sends `type=file` and `rmdir` `type=dir`, so the agent refuses (409, reported as "is a directory" / "not a directory") an entry that was swapped for the other kind after the check; an older agent ignores `type`. `rename` does not overwrite; `posix-rename@openssh.com` does.
- Listing cache: the entries of a folder listing answer later `stat`/`lstat` calls on this connection for 5 s, and the file-or-folder check of `remove` for 2 min, without an API call (at most 20,000 entries per connection). A glob such as OpenSSH `rm *` lists once, then stats and removes each match, so it costs one API call per file instead of three, and the first delete no longer waits for every match to be stat-ed. Every change made through the connection (write, mkdir, rename, rmdir, remove) drops the affected entries. Changes made elsewhere can show in `stat` up to 5 s late; a stale check in `remove` can at worst refuse a file, because the delete itself refuses a folder (`type=file`). Reads and writes always stat through the API.
- API errors map to SFTP statuses with fixed messages: not found, permission denied, "Bad message" (SSH_FX_BAD_MESSAGE; a request the API answers 400, for example an invalid attribute, instead of permission denied, except dotfile and escape refusals, which stay "Permission denied"), "file exists", "no space left on server", "file too large", "server busy, try again", "server not available, try again". No URL, token or response body reaches the client.

### Metrics

On `--metrics-addr` at `GET /metrics` only (private registry; read, write and idle timeouts of 30 s): `gameplane_sftp_sessions` (gauge), `gameplane_sftp_logins_total{result="ok|denied|error|limit"}`, `gameplane_sftp_revoked_total` (closed because the API reported the session revoked, or refused it with 401 on a file request), `gameplane_sftp_unconfirmed_closed_total` (closed because the API had not confirmed the session in time), `gameplane_sftp_preauth_rejected_total` (connections closed at once because the pre-auth cap was reached), `gameplane_sftp_bytes_total{direction="read|write"}`.

## Key invariants

- Only session channels with the `sftp` subsystem are served. `shell`, `exec`, `pty-req`, `env`, `x11-req`, agent forwarding and every other request are refused; `direct-tcpip` and other channel types are rejected; global forwarding requests are discarded. Only one SFTP subsystem runs per connection, and a further session channel is accepted, but its requests (including a second `sftp` subsystem) are refused and the channel is closed right after the refusal, so it never sits idle until the idle timeout. A non-`sftp` subsystem, `shell` and `exec` are refused.
- A connection holds at most 2 session channels at once (the SFTP channel and one extra that is refused and closed). A further channel open is rejected with `resource-shortage` before it is accepted, so it costs no goroutine. An accepted session channel that has not started the SFTP subsystem within `LoginTimeout` (10 s) is closed.
- A session answers at most 4 of the extension requests handled by `internal/sftpext` at once. At the cap it stops reading the channel until one reply is written, so a client that does not read replies is held back by the SSH window instead of filling the pod's memory. When the channel closes, the extension calls still running are cancelled.
- Every authenticated connection is registered by session token. Every 30 seconds the server sends the tokens to `POST /sftp/v1/sessions/check` and closes the connections whose tokens are reported revoked; the API reports expired sessions as revoked too. One failed check keeps the connections, so a short API outage does not drop users, but the server fails closed: a connection whose session the API has not confirmed for `RevalidateWithin` (2 min), or whose expiry from login (or from its last confirmation, the API's 15-minute sliding lifetime) has passed without a confirmation, is closed and counted in `gameplane_sftp_unconfirmed_closed_total`. A login whose session is already expired is refused.
- A file request the API refuses with 401 (the session token is no longer valid) closes the connection at once instead of waiting for the next check.
- When an authenticated connection ends, the info log line `ssh session closed` carries `reason` (`idle timeout`, `revoked`, `not confirmed by the API`, `refused by the API`, `server shutdown` or `client closed`) and `duration`.
- At most `--max-preauth-connections` connections, and at most `--max-preauth-per-ip` from one source IP, may be before authentication at once (the slot is freed when the handshake and the API login finish). A connection over the cap is closed immediately, before any SSH exchange, and counted in `gameplane_sftp_preauth_rejected_total`.
- An API session the server creates but does not use is ended with `POST /sftp/v1/sessions/end` (service token, body `{"sessionTokens": ["gpsftp_…"]}`): a login refused by the per-user cap (password or key), and a password login whose SSH handshake does not finish. A failed end call is only logged; the session still expires on its own.
- Per-user caps are keyed by the lowercased API user name and enforced after authentication.
- The session token is used only as the bearer for the API calls of its own connection and is never logged. Passwords and keys are never logged.
- Before authentication completes, the handshake has an absolute deadline of `LoginTimeout` (10 s) from accept, so a client that drips bytes cannot hold a pre-auth slot longer; after it, each read or write has the idle-timeout deadline. `MaxAuthTries` is 3.

## Dependencies

`golang.org/x/crypto` (SSH), `github.com/pkg/sftp` (request server), `github.com/prometheus/client_golang` (metrics), and the standard library.

## Security considerations

- Authentication failures are generic (core rule 3); rate limiting of failed logins is done by the API per user and per source address, using the client address this server forwards.
- The service token authorises only login, session checks and session end; file operations use the user's own short-lived session token, which the API restricts to the SFTP routes.
- Host keys must be stable across restarts (mounted from a Secret); they are read through `os.Root`, so a path cannot escape its directory.
- The API URL must be `https`; there is no plain mode. With `--pki-dir` (the API of the same install) the connection is mTLS on TLS 1.3: the endpoint shows its own certificate, trusts the authority of the install alone, and checks that the certificate of the other side names the role `api`. Without it (a panel at its public address) the certificate is checked against the system roots plus `--ca-file`. The client never follows a redirect: a 3xx answer fails the call, so the password, key or token is never re-sent to another URL.
- `/metrics` is loopback-only by default. On any other address it is mTLS on TLS 1.3 and lets in the certificate of the role `monitoring` of the same install only; without a certificate folder the server refuses to start there. The chart opens it only when a ServiceMonitor scrapes it, behind a NetworkPolicy rule for the scrape namespace, and never adds it to the public SFTP Service.

## Testing & coverage

Unit tests use in-process SSH clients and an `httptest` fake of the API; none needs a cluster. `main_test.go` covers flag parsing. The gate is `.testcoverage.yml` (total 70).
