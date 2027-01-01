# sftp — Specification

How this component works today. The feature design is spec 040 in Gameplane (`specs/done_040-sftp-access/`); this file follows the code as it lands.

## Purpose

Optional SFTP endpoint, one per cluster, that gives users SFTP access to the files of the game servers they may access, without holding any permission or volume itself. Every login and file operation is sent to the Gameplane API as the signed-in user.

## Responsibilities

- Accept SSH connections, authenticate them through the API, and serve the SFTP subsystem and nothing else.
- Present the servers a user may reach as a folder tree, translate SFTP operations into API file calls, and map API errors to SFTP statuses.
- When the API provides a server UID, pin each file handle, retry and target login to that UID. Open and mutation probes request the file operation they serve. This lets the API return the type or size needed for that operation while keeping standalone metadata inspection separate. Recheck buffered reads after idle periods. Older APIs supply the original stat and write-hint contract.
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
- `internal/sftpext`: the packet layer in front of `pkg/sftp` that adds and answers SFTP extensions.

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
- Target login opens the server root at `/`. The root is read-only. A UID-pinned login needs no inventory lookup for writes. Only the legacy path without a UID consults the server list for a write hint.
- When the inventory supplies a server UID, the API checks each mutation against its path and operation. On older servers without a UID, the daemon also uses the inventory's `write` hint to refuse changes on a read-only server before opening a file for upload. A same-name replacement cannot inherit an open handle. A tree login can see a permission denial until it refreshes inventory (within five seconds, or on listing the root again). A target login retains the original UID for the session. Reconnect to select the replacement.
- Paths are cleaned before use, so `..` cannot leave a server and no path can reach another server. A rename between servers is refused.
- Dotfiles are shown, read, written, renamed and deleted like any other file. Reserved names are the exception: components starting with `.gameplane` and the temporary names `.write-`, `.create-`, `.upload-`, `.stream-`, `.edit-`, `.archive-`, `.manifest-`, `.ex-`, `.up-`, `.dl-` are filtered from listings and refused (also as a link target or through a link). The refusal is "Permission denied". The agent applies the same list, so the dashboard Files tab sees the same.
- Links: `ln -s` (`POST files/symlink`), `ln` (`hardlink@openssh.com`, `POST files/link`, same server only) and `readlink` (`GET files/readlink`). `stat` follows links (`files/stat?follow=true`), `lstat` does not. The agent resolves every path like a chroot, so links resolve inside the server folder only. An absolute `ln -s` target is an SFTP path: it must name the same server and is sent relative to the link's folder; the agent refuses a target that climbs above the server folder. A kernel without `openat2` (before 5.6) answers 400 for any path through a link.
- Reads stream with `Range` requests. For out-of-order packets the daemon can skip up to 2 MiB ahead. It keeps up to 128 skipped ranges and 4 MiB of backing storage, counting a split allocation until the last fragment is gone. A longer seek or a backward seek outside those ranges opens a new download.
- On UID-pinned reads, recheck skipped bytes and the existing response body after two seconds since the previous read completed or five seconds from the start of the last successful download or probe. A new range request checks access itself, even when the daemon holds unrelated bytes. Time spent waiting on a download or probe counts toward the five-second deadline. A queued packet can use that authorization immediately after a slow response without another idle probe. Check a slow read before releasing the packet, including a partial packet when a resumed range reaches EOF. A refused retry discards the entire packet. Drop all held bytes and the open response on a failed permission check, a failed range request, cancellation or close. Reject unrepresentable read and write ranges before touching the stream.
- Packet layer: `internal/sftpext` sits in front of `pkg/sftp` v1.13.13 and adds or answers these extensions: `fstatvfs@openssh.com` (and `statvfs@openssh.com` from `pkg/sftp`; both use `GET files/statfs`, and the virtual folders answer a fixed read-only record), `fsync@openssh.com`, `lsetstat@openssh.com`, `limits@openssh.com` (max packet 256 KiB, read and write length 255 KiB, open handles not limited), `expand-path@openssh.com`, `copy-data` (server-side `cp`: read through the API and written to the destination as one atomic write), `home-directory` (the home is `/`) and `users-groups-by-id@openssh.com` (uid 0 is `root`, the agent's 643143 and the older agent's 65532 are `gameplane`, others unnamed). `posix-rename@openssh.com` and `hardlink@openssh.com` come from `pkg/sftp`.
- Writes use edit sessions. Sequential chunks share one streamed `editwrite`. The daemon holds up to 4 MiB and 128 chunks for out-of-order packets. A seek outside that window flushes pending chunks. A UID-pinned open requests an exclusive create for a missing file or `existing=true` for an existing file. The agent reports the actual copy size in `editopen`. This keeps appends at the end even when a file grows between the initial probe and open. A missing or invalid size aborts a pinned session. Upgrade agents, gateways and the API together before switching the daemon.
- A clean close commits changes atomically. A handle opened with create or truncate can commit an empty file. Closing an existing file without writing or truncating leaves the file untouched. A lost connection aborts the upload. If the client closes normally after sending only part of the file, the daemon commits the bytes it received.
- The session ID, path, caller and server UID must all match for each edit request. The API checks upload and the underlying create or write actions. Reading an edit copy also needs read and download permission. The agent checks the destination again at commit. Mode and owner changes, hard links and symbolic links need volume-wide permission for their effects. A restricted path grant never enables following a link to a different path.
- `stat`, `lstat` and listings report the entry's numeric uid and gid (the `UIDGID` attribute, and in `ls -l`) when the API sends them; with an older agent no owner is sent. `setstat` and `fsetstat` apply `chmod` (up to 0777), atime and mtime (`put -p`, `get -p`, sync tools) and truncate through `POST files/setattr` (order: size, mode, times); before this they replied OK and did nothing or were refused. `lsetstat@openssh.com` sets them, and the owner, without following a link (`nofollow=true` on `files/setattr` and `files/chown`; the owner comparison uses the link's own stat). The mode and size of a server's own folder (the game's data root) are refused; its times can change. `chown`/`chgrp` (a setstat with `UIDGID`) stat the entry and send only the id that differs from the current owner to `POST files/chown` (OpenSSH copies the unchanged id from its stat, which may be one the agent does not allow); nothing is sent when nothing changes. When this connection's last `stat`/`lstat` of the entry was answered from the listing cache (within 5 s) and the owner has changed since, a request that repeats an id that answer showed is ambiguous (OpenSSH sends back the id it leaves alone, so it may be the unchanged one or the one asked for): it fails with a general failure and the entry leaves the cache, so a retry stats the current owner and works. A `chgrp` therefore never puts back an owner another session changed after the listing, and a `chown` back to the listed owner never reports success without changing it. The agent allows only the game's uid/gid, the shared group and its own ids: 403 becomes "Permission denied", 501 (chown off, for example under the restricted workload profile) becomes "Operation unsupported". Server folders and the virtual folders are refused. A setstat with `UIDGID` but no ids is refused. `remove` refuses directories, `rmdir` refuses non-empty ones; the API delete is never recursive. `remove` sends `type=file` and `rmdir` `type=dir`, so the agent refuses (409, reported as "is a directory" / "not a directory") an entry that was swapped for the other kind after the check; an older agent ignores `type`. `rename` does not overwrite; `posix-rename@openssh.com` does.
- An open directory handle can serve pages from one listing for up to five seconds from the start of the request. Before returning more names, the daemon refreshes the same directory using the original server UID and path, including symlink paths. For the virtual root and namespace folders it refreshes the visible server inventory. If authorization fails, the names or their order change, or a server folder now points to another UID, the handle stops serving entries. Reopen the directory to see the current listing.
- Listings cache up to 20,000 entries per connection by namespace, server, UID and path. Before reusing a pinned entry, `stat` and `lstat` check current metadata permission through `listed=1`. A listing does not authorize a later standalone metadata request. A 204 from the API skips a second agent request and allows reuse for up to five seconds from the start of the listing. An earlier API returns a full stat. Invalidation or expiry during that check requires a fresh stat. A listing started before a local mutation cannot repopulate the cache afterward. Each pinned `remove` and `rmdir` sends a single typed delete that checks the current permissions and refuses a concurrent replacement with a different type. A stat that follows a symbolic link always goes to the agent. A cached lstat describes the link itself.
- For older servers without a UID, the daemon caches up to 20,000 listing entries per connection. A listing can answer `stat` and `lstat` for 5 seconds and the file-or-folder check for `remove` for 2 minutes. This lets a glob such as OpenSSH `rm *` issue one API call per listed file. Writes, mkdir, rename, rmdir and remove invalidate the affected entries. Opening a file for reading or writing always probes the API.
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
- `/metrics` is loopback-only by default. On any other address it is mTLS on TLS 1.3 and lets in the certificate of the role `monitoring` of the same install only. A refused caller is logged with the name in its certificate and nothing else from it, and counted in `gameplane_tls_refused_callers_total{reason}` (`no_certificate`, `unknown_authority`, `expired`, `role_not_allowed`). Without a certificate folder the server refuses to start there. The chart opens it only when a ServiceMonitor scrapes it, behind a NetworkPolicy rule for the scrape namespace, and never adds it to the public SFTP Service.

## Testing & coverage

Unit tests use in-process SSH clients and an `httptest` fake of the API; none needs a cluster. `main_test.go` covers flag parsing. The gate is `.testcoverage.yml` (total 70).
