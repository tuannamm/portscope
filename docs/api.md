# PortScope web API v1

`portscope ui` serves a dashboard and this JSON API on `http://127.0.0.1:PORT`
(loopback only, never `0.0.0.0`). The URL printed at start-up carries a random
per-run token in the fragment: `http://127.0.0.1:PORT/#token=<token>`.

## Security model

Every request, static files included, passes these checks in order:

1. `Host` must be exactly `127.0.0.1:PORT`, `localhost:PORT` or `[::1]:PORT`, else `403 forbidden` (DNS rebinding).
2. `Origin`, if present, must be `http://127.0.0.1:PORT`, `http://localhost:PORT` or `http://[::1]:PORT`, else `403`. `POST` requires an `Origin`.
3. `Sec-Fetch-Site`, if present, must be `same-origin` or `none`, else `403`.
4. Every `/api/*` request needs `Authorization: Bearer <token>` (compared in constant time), else `401 unauthorized`. Static files need no token.
5. Only the documented method is accepted per endpoint, else `405` with an `Allow` header.
6. `POST` needs `Content-Type: application/json` (`415`), a body of at most 4 KiB (`413`) and no unknown fields or trailing data (`400`).

CORS headers (`Access-Control-*`) are never sent. All responses carry
`Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer` and `X-Frame-Options: DENY`; `/api/*` adds
`Cache-Control: no-store`.

Kill requests are processed one at a time. The web API never supports
`allow_system`: protected processes are always refused with `422 protected`, and
`allow_system` in a request is an unknown field (`400`).

## Value convention

Every metadata field is `{"value": <T>, "note"?: string, "reason"?: string}`.
If `reason` is present the value is **unknown** and `value` must be ignored. `note` (for example `"truncated"`) qualifies a known value. Times are RFC 3339 with nanoseconds.

## `GET /api/v1/meta`

```json
{ "version": "0.4.0", "server_pid": 4242, "uid": 502, "user": "alice",
  "home": "/Users/alice", "refresh_min_ms": 1000,
  "ephemeral_ports": {"first": 49152, "last": 65535},
  "docker": {"available": true, "socket": "/Users/alice/.docker/run/docker.sock"} }
```

When Docker is unavailable, `docker` has `{"available": false, "error": "…"}` instead (no `socket`).

`docker` is probed on **every** `/api/v1/meta` request, with the request context and Docker's own one-second deadline, because Docker can start or stop while the UI is open. It is not cached and is only probed for authorized requests.

`version` defaults to `0.4.0`; release builds set it with
`-ldflags "-X main.version=0.4.0"`.

## `GET /api/v1/sockets`

```json
{
  "scanned_at": "2026-11-27T23:42:00.123456789+07:00",
  "duration_ms": 41,
  "warnings": ["Some process file descriptors were unavailable; socket owners may be hidden."],
  "sockets": [
    { "proto": "tcp", "family": "4", "address": "0.0.0.0", "port": 3002,
      "holders": [
        { "pid": 86573,
          "name": {"value": "node"}, "uid": {"value": 502}, "user": {"value": "alice"},
          "ppid": {"value": 86500}, "start": {"value": "2026-11-27T21:03:11.481516+07:00"},
          "argv": {"value": ["node", "/w/app/node_modules/react-scripts/scripts/start.js"]},
          "executable": {"value": "/opt/homebrew/bin/node"},
          "cwd": {"value": "/Users/alice/w/app"}, "app": {"value": "react-scripts"},
          "branch": {"value": "main"} } ] },
    { "proto": "udp", "family": "4", "address": "0.0.0.0", "port": 5353,
      "holders": [
        { "pid": 270, "reported_only": true,
          "name": {"value": "mDNSResponder"}, "uid": {"value": 65}, "user": {"value": "_mdnsresponder"},
          "ppid": {"value": 1}, "start": {"value": "2026-11-24T09:17:11.859108+07:00"},
          "argv": {"value": null, "reason": "argv unavailable: invalid argument"},
          "executable": {"value": "/usr/sbin/mDNSResponder"},
          "cwd": {"value": "", "reason": "cwd unavailable (errno 1)"},
          "app": {"value": "", "reason": "argv unavailable: invalid argument"},
          "branch": {"value": "", "reason": "cwd unavailable (errno 1)"} } ] }
  ]
}
```

`family` is `"4"`, `"6"` or `"46"` (dual-stack); the display label is `proto + family`, such as `tcp46`. Sockets are sorted by port, proto, address; holders by PID. `warnings` and `sockets` are always arrays, never `null`.

Every holder has `category` (`"user"` or `"system"`) and an English
`category_reason`. Positive evidence makes a holder system: PID ≤ 1, a known
executable under `/System`, `/usr/libexec`, `/usr/sbin` or `/sbin`, or a known UID
different from the current user's. Missing metadata alone never makes it system.
For example, an own process without a readable executable is `"user"` with reason
`"owned by you (executable unavailable)"`. This visibility classification does
not change kill protection.

A socket has `"hidden_by_default": true` and `"hidden_reason": "system"` if all
its holders are system; otherwise UDP sockets in the inclusive ephemeral range
have reason `"ephemeral_udp"`. System takes precedence. Both fields are omitted
for visible sockets. Mixed system/user sockets remain visible unless they are
ephemeral UDP. `/sockets` and `/ports/{port}` return the complete inventory;
clients apply these annotations to control visibility. By default, clients must
also hide every holder row with `category == "system"`, including on mixed
system/user sockets. Drop sockets with no remaining visible holders. Hidden
counts are per holder row, with system taking precedence over ephemeral UDP.
The CLI applies the same row filtering to `ls` and `ls --json`; `--all` preserves
the full inventory.

`meta.ephemeral_ports` reports the kernel range from
`net.inet.ip.portrange.first` and `net.inet.ip.portrange.last`, falling back to
49152–65535 if unavailable or invalid.

A socket with a Docker backend holder and a matching published port may have
`"containers"` (otherwise omitted):

```json
[{"id":"3f2a9c1b7d4e","name":"project-management-redis-1","image":"redis:7",
  "compose_project":"project-management","compose_service":"redis",
  "container_port":6379,"exact":true}]
```

IDs are shortened to 12 characters. `exact: false` indicates a wildcard inference.
If Docker cannot be reached while a backend holder is present, warnings contain
`Docker is not reachable; container names are unavailable.` once.

Holders may have `"hints"` (otherwise omitted), for example:

```json
[{"code":"airplay_receiver","message":"Port 5000 is used by macOS AirPlay Receiver.",
  "action":"System Settings → General → AirDrop & Handoff → turn off AirPlay Receiver",
  "url":"x-apple.systempreferences:com.apple.AirDrop-Handoff-Settings.extension"}]
```

The settings path and URL are verified from macOS 26.4.1 system bundle metadata;
the URL has not been UI-tested.

Concurrent scans are merged into one, and a result is reused for at most 1 second. The cache is dropped as soon as a kill signal is sent, so a refresh right after a kill is fresh.

## `GET /api/v1/ports/{port}`

Same shape as `/sockets`, filtered to the port. `404 not_in_use` when nothing holds it; `400 invalid_request` unless the port is a decimal integer from 1 to 65535.

## `GET /api/v1/free`

`GET /api/v1/free?start=3000&count=1&proto=tcp` finds free ports at or above `start`.

| parameter | values | default |
|---|---|---|
| `start` | integer 1 to 65535 | 3000 |
| `count` | integer 1 to 20 | 1 |
| `proto` | `tcp` or `udp` (lowercase) | `tcp` |

A port is free only when the current scan shows no socket of that protocol on it at **any** address **and** real binds succeed on `127.0.0.1`, `0.0.0.0`, `[::1]` and the dual-stack wildcard (each bind is closed immediately). Go sets `SO_REUSEADDR`, so a single bind can wrongly succeed while another process holds the port on a different address; the scan covers that, and the binds cover sockets the scan cannot see. At most 2000 consecutive ports are examined, and the search never passes 65535. Ports below 1024 are only considered when `start` is below 1024.

Response `200`:

```json
{ "proto": "tcp", "start": 3000, "ports": [3003], "checked": 4,
  "note": "Ports were free at check time; another process may take them at any moment." }
```

`ports` is ascending and always an array. `checked` is how many ports were examined.

When fewer than `count` free ports exist within the limit, the response is `404` with code `none_free`, and the ports that were found are still returned beside the error:

```json
{ "error": {"code": "none_free", "message": "not enough free ports found within the search limit"},
  "proto": "tcp", "start": 65534, "ports": [65535], "checked": 2,
  "note": "Ports were free at check time; another process may take them at any moment." }
```

Unknown, repeated, signed or non-numeric parameters, and out-of-range values, return `400 invalid_request`. The request has no side effect beyond binding and immediately closing candidate ports, and it goes through every check in the security model. Only `GET` is accepted.

## `POST /api/v1/kill`

```json
{ "pid": 86573, "start": "2026-11-27T21:03:11.481516+07:00",
  "port": 3002, "signal": "TERM", "timeout_ms": 3000, "dry_run": false }
```

- `pid` (positive integer) and `start` (RFC 3339) are required. `start` must equal the process start time from the scan (compared as an instant, so any UTC offset works).
- `port` is optional. When set the server rescans (not from cache) and the PID must hold that port.
- `signal` is `"TERM"` (default) or `"KILL"`. `timeout_ms` is the TERM wait: default 3000, 1 to 10000. A KILL waits up to 1000 ms and ignores `timeout_ms`.
- `dry_run` runs every check and sends nothing.

Response `200`:

```json
{ "pid": 86573, "signal": "TERM", "dry_run": false,
  "outcome": "exited", "warnings": [], "message": "PID 86573 exited after SIGTERM" }
```

`outcome` is `would_signal` (dry run passed), `exited`, or `still_running` (the client may then send `KILL`). `warnings` may contain, for example, `"Killing com.docker.backend stops Docker as a whole, not just one container."`

## Errors

Body: `{"error": {"code": "<code>", "message": "<human text>"}}`

| HTTP | code | When |
|---|---|---|
| 400 | `invalid_request` | Bad JSON, unknown field, bad pid/start/port/signal/timeout |
| 401 | `unauthorized` | Missing or wrong token |
| 403 | `forbidden` | Bad Host / Origin / Sec-Fetch-Site, or POST without Origin |
| 403 | `permission_denied` | EPERM: process owned by another user |
| 404 | `not_found` | PID does not exist, or unknown endpoint |
| 404 | `not_in_use` | `/ports/{port}` has no socket |
| 404 | `none_free` | `/free` could not find `count` free ports (found ports are in the body) |
| 405 | `method_not_allowed` | |
| 409 | `identity_mismatch` | `start` differs (PID reused), or the process identity cannot be read |
| 409 | `not_holder` | PID no longer holds `port` (including when nothing holds it) |
| 413 | `too_large` | Body over 4 KiB |
| 415 | `unsupported_media_type` | POST without `application/json` |
| 422 | `protected` | PID 1 or lower, a system executable, or executable unknown |
| 500 | `internal` | Scan or kill failed; the message is generic and carries no internals |

## Static files and a missing UI

Files under `internal/web/static` are embedded in the binary. If
`index.html` is absent every non-API path returns `503` with `UI not built`.

## Differences from the planning contract

- `GET /api/v1/ports/{port}` returns `400` for anything but a plain decimal 1 to 65535 (`+80`, `080x`, empty).
- `not_holder` is also returned when `port` is given but nothing holds it any more.
- `identity_mismatch` is also returned when the process exists but its start time cannot be read, since identity cannot be verified.
- Unknown `/api/*` paths return `404 not_found`; `HEAD` and `OPTIONS` on the API return `405`.
- `timeout_ms` below 1 is `400`; for `KILL` it is accepted but unused.
- `401` carries a `WWW-Authenticate: Bearer` header and `405` an `Allow` header.
- The Host, Origin and Sec-Fetch-Site rules apply to static files too, not only `/api/*`.
- `protected` messages end with a hint to use the CLI.
- The kill-time scan cache is invalidated after any real signal (not in the original plan).
