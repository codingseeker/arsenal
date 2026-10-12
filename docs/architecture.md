# Architecture

## Purpose

`arsenal` is a single installable Python package that will eventually
host three independent toolkits:

1. **Bug bounty reconnaissance** (`recon`)
2. **CTF utilities** (`ctf`)
3. **Everyday Linux utilities** (`linux`)

Stage 1 established the packaging, CLI, shared core, tests, and documentation.
Stage 2 adds the `linux` toolkit with three read-only commands (`sysinfo`,
`disk`, `listening`). Stage 3 adds online recon foundations (`dns`,
`normalize`, `scope`). Stage 4 adds HTTP probing and URL intelligence
(`http`, `urls`, `js`). The `ctf` toolkit and the remaining `recon` commands
remain planned.

## Package layout

```
src/arsenal/
    __init__.py        Package metadata exposed to callers
    __main__.py        `python -m arsenal` support
    cli.py             argparse parser, command dispatch, exit codes
    version.py         Installed version resolution
    catalog.py         Static catalog of categories and planned commands
    core/
        errors.py      Error types and exit code constants
        logging.py     Logger setup with verbosity levels
        output.py      Text and JSON rendering
        config.py      Optional user configuration loading
    linux/
        sysinfo.py     Host, kernel, Python, and uptime collection
        disk.py        Mount discovery and filesystem usage collection
        listening.py   Listening socket collection via ss
        formatting.py  Table and human-size helpers
    recon/
        hostname.py    Hostname normalization, validation, and parsing
        input.py       Bounded input file and line reading
        scope.py       Scope parsing and hostname classification
        normalize.py   Hostname canonicalization payloads
        resolve.py     Bounded DNS resolution payloads
        http.py        Bounded HTTP(S) probing within an explicit scope
        urls.py        URL normalization, filtering, and deduplication
        js.py          Candidate extraction from local JavaScript files
```

## Boundaries

- **`cli.py`** owns argument parsing, dispatch, and mapping exceptions to
  process exit codes. It is the only module that prints to stdout for command
  results; diagnostics go to stderr through the configured logger. Command
  handlers call the toolkit `collect()` functions and render the returned
  payload as text or JSON.
- **`catalog.py`** is the single source of truth for what exists versus what is
  planned. `list` renders it; `doctor` validates its shape. A command is marked
  `implemented` only when a handler is wired into the CLI.
- **`core/`** contains small, toolkit-agnostic building blocks. Nothing in
  `core/` imports from a toolkit package.
- **`linux/`** contains pure collection functions (`collect()`) that return
  JSON-serializable payloads and never print. Unavailable data is `None` in
  JSON and `unavailable` in text. The three tools never depend on each other.
- **`recon/`** contains pure collection functions (`collect()`) that return
  JSON-serializable payloads and never print. `hostname.py` owns the single
  hostname grammar: ASCII only, lower-cased, one trailing dot stripped, labels
  of 1-63 characters matching `[a-z0-9]` edges with inner hyphens, 253 total
  characters, and IP addresses rejected. `input.py` bounds input to 1 MB and
  100,000 lines. Invalid input is either a warning (hostname lists) or a fatal
  `InputError` naming the file and line (scope files); JSON output carries
  invalid entries in both cases.
- A `Scope` matches a hostname only when it equals a rule or descends from
  `"<rule>."`. A parent is never scoped by a child (com is not scoped by
  example.com), and `example.com.attacker.test` never matches `example.com`.
- DNS lookups run on daemon threads with a bounded wait (`--timeout`, default
  5s, max 60s); a lookup that exceeds the wait is reported as `timeout` and
  never blocks the process. `no_records` is reported only for resolver errors
  that mean "no addresses" (EAI_NONAME/NODATA/ADDRFAMILY); every other
  resolver failure is `error`. Tests mock `_lookup` and never touch the
  network.
- HTTP probing (`http.py`) performs bounded GET requests through the standard
  library only. An explicit scope is required and every target is checked
  against it before any request; out-of-scope targets are reported as
  `out_of_scope` and never contacted. Redirects are never followed: a 3xx is
  reported with its location and whether the location is in scope. Requests
  carry only a fixed `User-Agent` and `Accept` header — credentials, cookies,
  and authorization headers are never sent, and URL userinfo is rejected at
  input validation. Responses are distinguished from transport failures
  (`timeout`, DNS, refused, reset); only an allowlist of response headers is
  reported, bodies are discarded. Request rate (`--limit`), delay (`--delay`),
  and per-request timeout (`--timeout`) are bounded and validated. Tests mock
  the `_request` boundary and never open a socket.
- URL intelligence (`urls.py`) is fully offline: normalization lower-cases
  scheme and hostname, strips default ports and fragments, and preserves
  path and query verbatim; filters cover hostname/subdomain membership,
  path extension, and query presence; output is deterministically sorted and
  de-duplicated.
- JavaScript extraction (`js.py`) is fully offline and never executes
  JavaScript: it extracts absolute HTTP(S) URLs, root-relative paths (with
  matches inside absolute URL spans excluded), and quoted API-looking tokens
  (`api`, `graphql`, `vN`). Files are capped at 10 MB, encoding errors are
  reported and tolerated with replacement characters, and all results are
  labelled candidates rather than verified endpoints.
- Future `ctf` packages will follow the same pattern: expose `collect()`
  functions that depend only on `core/`.

## Design principles

- **Standard library first.** No Python runtime dependencies are declared.
  `linux/listening.py` shells out to the system `ss` executable (iproute2)
  with a fixed argument list and no shell; `disk.py` reads
  `/proc/self/mounts`; `sysinfo.py` reads `/proc/uptime`.
- **Explicit status.** Unimplemented commands are labelled `planned`; the tool
  never claims a capability it does not have.
- **Explicit failure.** Collection functions return error payloads
  (`ok: false`, `error: ...`) instead of raising, so a failed socket sweep is
  never shown as an empty result. Missing or failed `ss`, malformed mount
  lines, and unreadable mounts are all reported. Recon input that is invalid
  or oversized raises `InputError` (exit `1`), and DNS resolver failures are
  reported per-host as `error` or `no_records` rather than being swallowed.
- **Predictable exit codes.** `0` success, `1` generic/doctor failure and
  invalid or oversized input, `2` usage error, `3` configuration error, `4`
  not implemented.
- **No side effects on read.** Commands never create configuration files or
  write to the filesystem. `st recon dns` and `st recon http` touch the
  network, and only for targets that parse as valid and fall inside the
  explicit authorized scope. External tools are invoked read-only.
- **Fail loudly.** Expected errors become `SecurityToolkitError` subclasses or
  explicit error payloads with actionable messages; unexpected exceptions are
  not swallowed.
- **Minimal surface.** Abstractions are added only when a current command uses
  them.

## Configuration

Configuration is optional. The toolkit looks for a TOML file at, in order:

1. the path passed with `--config PATH`;
2. the `SECURITY_TOOLKIT_CONFIG` environment variable;
3. `$XDG_CONFIG_HOME/arsenal/config.toml`, defaulting to
   `~/.config/arsenal/config.toml`.

If no file exists, safe defaults are used. The file is never created
automatically. Recognised keys:

| Key             | Type   | Default     | Allowed values            |
| --------------- | ------ | ----------- | ------------------------- |
| `output_format` | string | `"text"`    | `text`, `json`            |
| `log_level`     | string | `"warning"` | `warning`, `info`, `debug`|

Unknown keys, wrong types, and out-of-range values raise a configuration error
that names the offending file and key. The `--format`/`-f` flag overrides the
configured `output_format` on a per-invocation basis.

## Doctor checks

`st doctor` reports, and fails non-zero on, the following read-only checks:

- `python_version` — runtime is Python 3.11 or newer.
- `package_version` — a version can be resolved for the distribution.
- `configuration` — configuration loads, or the reason it does not.
- `catalog` — the three categories and core commands are defined.

Doctor never installs packages, modifies the system, or accesses the network.

## Platform dependencies

- `linux/sysinfo` reads `/proc/uptime`; uptime is `null`/`unavailable` when the
  file is missing or unreadable.
- `linux/disk` reads `/proc/self/mounts`. By default only device-backed
  (`/dev/...`) mounts are reported; `--all` includes the rest. On non-Linux
  systems the report covers the root of the current volume. Each mount keeps
  its source device, mount point, and filesystem type verbatim so identities
  are never invented.
- `linux/listening` depends on the `ss` binary (iproute2). It is found on
  `PATH` and invoked as `ss -tulnp` without a shell and without privileges.
  Process information may be unavailable for sockets owned by other users and
  is then reported as `null`/`unavailable`.
- `recon/dns` depends on the system resolver via `socket.getaddrinfo`. Read
  only. Lookups are bounded by the per-host timeout in a daemon thread; the
  timeout, and results, depend on resolver behaviour and network conditions.
- `recon/http` performs bounded HTTP(S) GET requests via `urllib.request`
  with redirects disabled, a per-request timeout on a daemon thread, and a
  fixed, minimal request header set. Only targets inside the explicit
  `--scope` are contacted; results depend on remote server behaviour and
  network conditions.
- `recon/scope` and `recon/normalize` read hostname input from files and
  stdin; they perform no network activity. Input files are capped at 1 MB and
  100,000 lines to bound resource use. `recon/urls` and `recon/js` are fully
  offline; `recon/js` input files are capped at 10 MB.
