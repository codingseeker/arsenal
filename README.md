# arsenal

A modular Python toolkit for authorized security work. The project is being
built in stages; this repository currently contains **Stage 4**, HTTP probing
and URL intelligence on top of the Stage 3 recon foundations, the Stage 2
Linux utilities, and the Stage 1 CLI foundation.

The toolkit is organized into three independent categories:

| Category | Key     | Description                                                        | Status  |
| -------- | ------- | ------------------------------------------------------------------ | ------- |
| Core     | `core`  | Environment checks and command discovery                           | Implemented |
| Bug Bounty Reconnaissance | `recon` | Scoped reconnaissance helpers for authorized targets | Implemented (6 of 9) |
| CTF Utilities | `ctf` | Encoding, decoding, and analysis helpers for capture-the-flag work | Planned  |
| Everyday Linux Utilities | `linux` | Read-only system inspection helpers                  | Implemented |

The `ctf` category is planned. The `recon` category implements `dns`, `http`,
`js`, `normalize`, `scope`, and `urls`; `headers`, `subdomains`, and `tls`
remain planned. The `linux` category is implemented with three read-only
commands. Run `st list` to see the exact, always-current status of every
command.

## Features (Stage 4)

- `st --help` — root help and command list.
- `st --version` — installed version.
- `st doctor` — read-only environment and installation checks.
- `st list` — toolkit categories, implemented commands, and planned commands.
- `st recon normalize` — lower-case, trim, strip one trailing dot, sort, and
  dedupe hostname lists.
- `st recon scope` — classify each input hostname as in scope or out of scope
  against an authorized-scope file.
- `st recon dns` — resolve addresses for hosts inside an authorized scope
  with a bounded per-host timeout.
- `st recon http` — probe authorized HTTP(S) targets read-only with bounded
  timeouts, request limits, and redirect reporting (never followed).
- `st recon urls` — normalize, filter, and deduplicate URL lists without any
  network activity.
- `st recon js` — extract candidate URLs, root-relative paths, and API
  endpoints from local JavaScript files without executing them.
- `st linux sysinfo` — hostname, OS/kernel, machine, Python, and uptime.
- `st linux disk` — filesystem usage table for detected mount points.
- `st linux listening` — locally listening TCP and UDP sockets via `ss`.
- Optional TOML configuration with safe defaults.
- Text and JSON output.
- Predictable exit codes.

## Requirements

- Python 3.11 or newer.
- No third-party Python runtime dependencies.
- `st linux listening` requires the `ss` executable (iproute2) on Linux.

## Installation

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

The editable install provides the `st` command:

```bash
st --version
```

## Usage

```bash
st --help
st --version
st doctor
st list
st list --format json
st recon normalize < hosts.txt
st recon scope --scope scope.txt < hosts.txt
st recon dns --scope scope.txt example.com sub.example.com
st recon dns --scope scope.txt --input hosts.txt --timeout 5
st recon http --scope scope.txt example.com
st recon http --scope scope.txt --scheme http --scheme https < urls.txt
st recon urls --filter-host example.com --filter-extension .js < urls.txt
st recon js bundle.js
st linux sysinfo
st linux disk --all
st linux disk --mount /srv
st linux listening
st linux listening --format json
```

### `st recon normalize`

Canonicalizes hostname input: lower-casing, trimming whitespace, stripping one
trailing dot, sorting, and de-duplicating. Input is read from `--input FILE`,
or from stdin when it is omitted. Invalid lines go to stderr as warnings in
text mode and into the JSON payload in `-f json` mode.

```text
$ st recon normalize < hosts.txt
api.example.com
example.com
sub.example.com
```

### `st recon scope`

Classifies each input hostname as `in scope` or `out of scope` against an
authorized-scope file using `--scope FILE`. A scope file holds one hostname
per line; blank lines and `#` comments are ignored. A hostname matches scope
rule `example.com` when it is `example.com` exactly or a subdomain such as
`api.example.com`; `example.com.attacker.test` never matches. Invalid scope
entries and empty scope files are fatal errors that name the offending line.

### `st recon dns`

Resolves addresses for hosts that are within the `--scope FILE`. Hostnames are
taken from positional arguments (`HOST ...`), or from `--input FILE`, or from
stdin; positional arguments and `--input` cannot be combined. Hostnames that
parse as invalid are reported as `invalid`, and valid hostnames outside the
scope are reported as `out_of_scope` without any lookup.

Each lookup runs on a daemon thread with a bounded wait of `--timeout SECONDS`
(default 5, maximum 60). A lookup that exceeds the timeout is reported as
`timeout`; a resolver error such as a missing name is `no_records` only when
it means the name has no addresses — other resolver failures are reported as
`error` and are never mistaken for nonexistence. Results are sorted and
de-duplicated.

```text
$ st recon dns --scope scope.txt example.com
Hostname     Status   Detail
-----------  -------  ---------------------------------------------------------
example.com  resolved 192.0.2.10, 2001:db8::1
total: 1 (resolved: 1)
```

### `st recon http`

Probes HTTP(S) targets that are within the `--scope FILE` using bounded,
read-only GET requests. Targets are taken from positional arguments
(`TARGET ...`), from `--input FILE`, or from stdin; positional arguments and
`--input` cannot be combined. Bare hostnames are probed with `--scheme`
(default `https`, repeatable for multiple schemes); URLs are probed as given.

Safety controls:

- An explicit scope file is required. Out-of-scope targets are rejected
  before any network request is made and are reported as `out_of_scope`.
- Redirects are never followed. A 3xx response is reported with its
  `redirect_to` location and whether that location is in scope
  (`redirect_in_scope`), so an open redirect can be reviewed manually.
- Every request runs with a per-request timeout (`--timeout SECONDS`, default
  5, max 60) on a daemon thread with a bounded wait, a request budget
  (`--limit COUNT`, default 50, max 1000), and a polite delay between requests
  (`--delay SECONDS`, default 0.2, max 10).
- Requests carry only a fixed `User-Agent` and `Accept` header. Credentials,
  cookies, and authorization headers are never sent, and URL userinfo is
  rejected during input validation.
- Only an allowlist of response headers (such as `server`, `content-type`,
  `location`, and security headers) is reported.

Each result reports the probed URL, status (`ok`, `timeout`, `error`,
`invalid`, `out_of_scope`, or `skipped`), HTTP status code when a response was
received, response time, selected headers, redirect information, and any
collection error. HTTP responses (including 4xx/5xx) are distinguished from
transport failures such as timeouts, DNS errors, and refused connections.
A response is an observation, not proof of a vulnerability.

```text
$ st recon http --scope scope.txt example.com
Target               Status  HTTP  Time    Redirect
-------------------  ------  ----  ------  -------
https://example.com/  ok      200   0.412s  -
total: 1 (ok: 1)
```

### `st recon urls`

Normalizes, filters, and deduplicates HTTP(S) URL lists without contacting
any URL. Input is read from `--input FILE` or stdin. Normalization lower-cases
the scheme and hostname, strips default ports (`:80` for HTTP, `:443` for
HTTPS), removes fragments, and preserves path and query content and order
verbatim. URLs with credentials, unsupported schemes, whitespace, or invalid
structure are reported as `invalid`.

- `--filter-host HOST` keeps URLs whose hostname equals HOST or is a subdomain
  (repeatable).
- `--filter-extension EXT` keeps URLs whose path ends with `.EXT`
  (repeatable; the leading dot is optional).
- `--with-query` keeps only URLs that have query parameters.

Results are de-duplicated deterministically and sorted. Invalid lines go to
stderr as warnings in text mode and into the JSON payload in `-f json` mode.

```text
$ st recon urls --filter-host example.com < urls.txt
https://example.com/app.js
https://example.com/search?q=1
```

### `st recon js`

Extracts candidate absolute HTTP(S) URLs, root-relative paths, and API
endpoint candidates from local JavaScript files. Files are read with a size
limit (10 MB); encoding errors are reported and extraction continues with
replacement characters. JavaScript is never executed and no remote files are
downloaded. Results are sorted, de-duplicated, and labelled as candidates:
finding a string does not mean the referenced endpoint exists or is reachable.

```text
$ st recon js bundle.js
URLs (2):
  https://api.example.com/v1
  https://cdn.example.net/app.js

Root-relative paths (1):
  /api/v2/users

API endpoint candidates (2):
  /api/v2/users
  /graphql
```

### Hostname and input limits

Hostnames are ASCII only, lower-cased, and limited to 253 characters total
with labels of 1-63 characters. Labels must start and end with an
alphanumeric character and may contain hyphens inside; IP addresses,
underscores, leading or trailing dots, and empty labels are rejected. Input
files are capped at 1 MB; a scope file caps at 100,000 rules and hostname
input at 100,000 lines.

### `st linux sysinfo`

Reports the hostname, operating system and kernel details, machine
architecture, Python version, and uptime when `/proc/uptime` is available.
Unavailable platform details are rendered as `unavailable` in text and `null`
in JSON.

### `st linux disk`

Reports device-backed filesystems from `/proc/self/mounts` with device source,
mount point, filesystem type, total/used/available space, and percentage used.

- `--all` also includes non-device mounts such as `tmpfs` and pseudo
  filesystems.
- `--mount PATH` adds an explicitly requested mount point (repeatable).
- A mount that cannot be read is reported with its error instead of crashing
  the report; it is never silently omitted.
- Platform limitation: mount discovery relies on `/proc/self/mounts` (Linux).
  On other platforms only the root of the current volume is reported.

### `st linux listening`

Lists locally listening TCP and UDP sockets using iproute2's `ss`, invoked
with a fixed argument list (`ss -tulnp`) — never through a shell. No privileges
are required. Process details are `null`/`unavailable` when `ss` cannot
attribute a socket to a process (for example, sockets owned by other users).

- Missing `ss` and failed or timed-out collection are reported explicitly with
  a non-zero exit code and are never reported as "no sockets listening".
- An empty result is printed as "No locally listening TCP or UDP sockets
  found." only when collection succeeded.

### `st doctor`

Runs read-only checks and exits non-zero if any fail. It reports the Python
version, the package version, whether configuration loads, and whether the
command catalog is well formed. It does not install packages, modify the
system, or use the network.

```text
$ st doctor
arsenal doctor
version: 0.4.0
  [  ok] python_version: 3.11.9 (requires >= 3.11)
  [  ok] package_version: 0.4.0
  [  ok] configuration: defaults; no file at /home/user/.config/arsenal/config.toml
  [  ok] catalog: 3 categories, 7 planned commands
All checks passed.
```

### `st list`

Shows implemented core commands and the planned commands in each category,
clearly marked as `planned`. The JSON form is available for scripting.

### Configuration

Configuration is optional and is never created automatically. The file is read
from, in order: `--config PATH`, the `SECURITY_TOOLKIT_CONFIG` environment
variable, then `$XDG_CONFIG_HOME/arsenal/config.toml`
(`~/.config/arsenal/config.toml` by default).

```toml
output_format = "text"
log_level = "warning"
```

| Key             | Default     | Allowed values            |
| --------------- | ----------- | ------------------------- |
| `output_format` | `"text"`    | `text`, `json`            |
| `log_level`     | `"warning"` | `warning`, `info`, `debug`|

Invalid configuration, unknown keys, and wrong types produce an actionable
error and exit code `3`. `--format`/`-f` overrides `output_format` per call.

### Exit codes

| Code | Meaning                          |
| ---- | -------------------------------- |
| `0`  | Success                          |
| `1`  | Doctor check failure / generic error |
| `2`  | Usage error (bad arguments)      |
| `3`  | Configuration error              |
| `4`  | Command not implemented          |

## Development setup

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
python -m unittest discover -s tests -v
```

Run all developer checks (syntax, packaging metadata, tests) with:

```bash
./scripts/check.sh
```

See `docs/architecture.md` for package boundaries and design principles, and
`docs/development.md` for the contribution workflow.

## Current limitations

- The `ctf` category and the `recon` commands `headers`, `subdomains`, and
  `tls` are planned; `recon dns`, `http`, `js`, `normalize`, `scope`, and
  `urls`, the `linux` commands, and `doctor` and `list` are implemented.
- `st recon dns` depends on the system DNS resolver and performs real network
  lookups; each lookup is bounded by `--timeout`. Invalid or out-of-scope
  hostnames are resolved without any lookup.
- `st recon http` performs real network requests, but only to targets inside
  the explicit `--scope`; request rate, timeout, and count are bounded.
  Redirects are reported, never followed. Response headers are limited to a
  fixed allowlist, and no body content is stored or reported.
- `st recon urls` and `st recon js` are fully offline; `st recon js` extracts
  candidates by pattern matching, so candidates are not verified endpoints.
- `st linux listening` depends on the system `ss` executable (iproute2) and
  runs on Linux.
- `st linux disk` and `st linux sysinfo` use Linux interfaces (`/proc/self/mounts`,
  `/proc/uptime`); on other platforms uptime is unavailable and disk reporting
  falls back to the root of the current volume.
- No plugin architecture, web framework, database, or Docker support.
- Logging is configured and used for diagnostics; each command's structured
  output goes to stdout while diagnostics go to stderr.

## Security notes

- Reconnaissance commands require an explicit authorized scope; `st recon
  dns` will not resolve hostnames outside `--scope` and `st recon http` will
  not probe targets outside `--scope`.
- No destructive commands are implemented.
- No shell execution from untrusted input.
- No vulnerability exploitation, fuzzing, or directory brute forcing.
- No network activity during `doctor` checks, `normalize`, `scope`, `urls`,
  `js`, or tests.
- No hardcoded credentials or API keys.

## License

MIT. See `LICENSE`.
