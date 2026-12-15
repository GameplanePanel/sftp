# sftp — Specification

How this component works today. The feature design is spec 040 in Gameplane (`specs/040-sftp-access/`); this file follows the code as it lands.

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
- No symlinks, hard links or `readlink`; `chown` and truncate-by-attribute are refused.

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
| `--api-url` | `GAMEPLANE_SFTP_API_URL` | required | Gameplane API base URL; must be `https` unless `--allow-insecure-api` is set |
| `--allow-insecure-api` | `GAMEPLANE_SFTP_ALLOW_INSECURE_API` | `false` | accept an `http` API URL. Credentials then cross the network in clear text, so use it only for a hop inside one cluster's pod network (the chart's local mode) |
| `--service-token-file` | `GAMEPLANE_SFTP_SERVICE_TOKEN_FILE` | required | file holding the service token (`gpsftps_...`) |
| `--ca-file` | `GAMEPLANE_SFTP_CA_FILE` | none | extra PEM CA bundle for the API, added to the system roots |
| `--idle-timeout` | `GAMEPLANE_SFTP_IDLE_TIMEOUT` | `15m` | close a connection with no traffic for this long |
| `--max-sessions-per-user` | `GAMEPLANE_SFTP_MAX_SESSIONS_PER_USER` | `4` | concurrent SSH connections per user |
| `--max-preauth-connections` | `GAMEPLANE_SFTP_MAX_PREAUTH_CONNECTIONS` | `64` | concurrent connections still before authentication; further ones are closed at once |
| `--max-preauth-per-ip` | `GAMEPLANE_SFTP_MAX_PREAUTH_PER_IP` | `8` | the same, per source IP, so one address cannot take every pre-auth slot |
| `--max-transfers-per-user` | `GAMEPLANE_SFTP_MAX_TRANSFERS_PER_USER` | `8` | concurrent file transfers per user, across connections |
| `--default-namespace` | `GAMEPLANE_SFTP_DEFAULT_NAMESPACE` | `gameplane-games` | namespace shown as `/<server>`; must equal the API's default games namespace |
| `--metrics-addr` | `GAMEPLANE_SFTP_METRICS_ADDR` | `127.0.0.1:9102` | address for `/metrics` (unauthenticated, so loopback-only by default); empty disables it |

Exit code 2 with a message on stderr for a usage or startup error.

### Login

- Password: the callback sends the full SSH username (including a `+target` suffix), the password and the client address to `POST /sftp/v1/login` with the service token.
- Public key: the SSH layer verifies the signature, then (in `VerifiedPublicKeyCallback`, still during authentication) the server logs in through the API with the key's authorized_keys line. A key the API refuses fails only that authentication attempt, so the client tries its next key or falls back to the password. Each refused key is one failed login at the API.
- Every failure is a generic "permission denied" to the client; the cause is only logged at debug level and counted in metrics.
- A login as `user+server` or `user+namespace/server` roots the connection at that server. Otherwise the root lists the user's servers.

### File tree

- Tree login: `/<server>/...` for servers in the default namespace; `/_namespaces/<ns>/<server>/...` for others. The root, `/_namespaces`, `/_namespaces/<ns>` and each server's top folder are read-only virtual directories (create, rename, remove and write are refused). Kubernetes names cannot start with `_`, so `_namespaces` never collides with a server.
- Target login opens the server root at `/`. The root is read-only. A UID-pinned login needs no inventory lookup for writes. Only the legacy path without a UID consults the server list for a write hint.
- When the inventory supplies a server UID, the API checks each mutation against its path and operation. On older servers without a UID, the daemon also uses the inventory's `write` hint to refuse changes on a read-only server before opening a file for upload.
- Paths are cleaned before use, so `..` cannot leave a server and no path can reach another server. A rename between servers is refused.
- Dotfiles: any path component starting with `.` is not found for reads and stat, refused for writes, and filtered from listings.
- Reads stream with `Range` requests. For out-of-order packets the daemon can skip up to 2 MiB ahead. It keeps up to 128 skipped ranges and 4 MiB of backing storage, counting a split allocation until the last fragment is gone. A longer seek or a backward seek outside those ranges opens a new download.
- Writes stream to `PUT .../files/stream` through one request per open file. The API commits only when the body ends cleanly, so an aborted upload never replaces an existing file. A new or truncated file starts at offset 0. An existing file opened without truncation resumes at the lowest offset of the first chunks (the API copies the existing prefix). Chunks that arrive slightly out of order (bounded to 4 MiB ahead and 128 chunks, enough for the 64 writes OpenSSH `sftp` keeps in flight) are held until the gap fills; a gap that never fills, a write behind the stream, or a chunk beyond the window aborts the upload with an error. Append mode is unsupported. An empty create makes an empty file. A lost connection aborts the upload (pkg/sftp calls `TransferError`). A client that stops sending and then closes the file normally (OpenSSH `sftp` on Ctrl-C) cannot be told apart from a finished upload, so what it sent is committed.
- `chmod` and time changes are accepted as no-ops after checking the path exists; `chown` is refused; truncate by attribute is unsupported. `remove` refuses directories, `rmdir` refuses non-empty ones; the API delete is never recursive. `remove` sends `type=file` and `rmdir` `type=dir`, so the agent refuses (409, reported as "is a directory" / "not a directory") an entry that was swapped for the other kind after the check; an older agent ignores `type`. `rename` does not overwrite; `posix-rename@openssh.com` does.
- Listings cache up to 20,000 entries per connection by namespace, server, UID and path. Before reusing a pinned entry, `stat` and `lstat` check current metadata permission through `listed=1`. A 204 allows reuse for up to five seconds from the start of the listing. An earlier API returns a full stat. Invalidation or expiry during that check requires a fresh stat. A listing started before a local mutation cannot repopulate the cache afterward. Each pinned `remove` and `rmdir` sends a single typed delete that checks the current permissions and refuses a concurrent replacement with a different type.
- On UID-pinned reads, recheck skipped bytes and the existing response body after one second idle or five seconds since the last successful download or probe. A new range request checks access itself, even when the daemon holds unrelated bytes. Drop all held bytes and the open response on a failed permission check, a failed range request, cancellation or close. Reject unrepresentable read and write ranges before touching the stream.
- For older servers without a UID, the daemon caches up to 20,000 listing entries per connection. A listing can answer `stat` and `lstat` for 5 seconds and the file-or-folder check for `remove` for 2 minutes. This lets a glob such as OpenSSH `rm *` issue one API call per listed file. Writes, mkdir, rename, rmdir and remove invalidate the affected entries. Opening a file for reading or writing always probes the API.
- API errors map to SFTP statuses with fixed messages: not found, permission denied, "file exists", "no space left on server", "file too large", "server busy, try again", "server not available, try again". No URL, token or response body reaches the client.

### Metrics

On `--metrics-addr` at `GET /metrics` only (private registry; read, write and idle timeouts of 30 s): `gameplane_sftp_sessions` (gauge), `gameplane_sftp_logins_total{result="ok|denied|error|limit"}`, `gameplane_sftp_revoked_total` (closed because the API reported the session revoked, or refused it with 401 on a file request), `gameplane_sftp_unconfirmed_closed_total` (closed because the API had not confirmed the session in time), `gameplane_sftp_preauth_rejected_total` (connections closed at once because the pre-auth cap was reached), `gameplane_sftp_bytes_total{direction="read|write"}`.

## Key invariants

- Only session channels with the `sftp` subsystem are served. `shell`, `exec`, `pty-req`, `env`, `x11-req`, agent forwarding and every other request are refused; `direct-tcpip` and other channel types are rejected; global forwarding requests are discarded. Only one SFTP subsystem runs per connection, and a further session channel is accepted, but its requests (including a second `sftp` subsystem) are refused and the channel is closed right after the refusal, so it never sits idle until the idle timeout. A non-`sftp` subsystem, `shell` and `exec` are refused.
- A connection holds at most 2 session channels at once (the SFTP channel and one extra that is refused and closed). A further channel open is rejected with `resource-shortage` before it is accepted, so it costs no goroutine. An accepted session channel that has not started the SFTP subsystem within `LoginTimeout` (10 s) is closed.
- Every authenticated connection is registered by session token. Every 30 seconds the server sends the tokens to `POST /sftp/v1/sessions/check` and closes the connections whose tokens are reported revoked; the API reports expired sessions as revoked too. One failed check keeps the connections, so a short API outage does not drop users, but the server fails closed: a connection whose session the API has not confirmed for `RevalidateWithin` (2 min), or whose expiry from login (or from its last confirmation, the API's 15-minute sliding lifetime) has passed without a confirmation, is closed and counted in `gameplane_sftp_unconfirmed_closed_total`. A login whose session is already expired is refused.
- A file request the API refuses with 401 (the session token is no longer valid) closes the connection at once instead of waiting for the next check.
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
- The API URL must be `https`, with the certificate checked against the system roots plus `--ca-file`; plain `http` needs `--allow-insecure-api`, which the chart sets only in local mode, where the hop is pod to pod inside the cluster behind the SFTP NetworkPolicy. The client never follows a redirect: a 3xx answer fails the call, so the password, key or token is never re-sent to another URL.
- `/metrics` has no authentication and is loopback-only by default. The chart binds it to the pod address only when a ServiceMonitor scrapes it, behind a NetworkPolicy rule for the scrape namespace, and never adds it to the public SFTP Service.

## Testing & coverage

Unit tests use in-process SSH clients and an `httptest` fake of the API; none needs a cluster. `main_test.go` covers flag parsing. The gate is `.testcoverage.yml` (total 70).
