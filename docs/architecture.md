# Architecture

## Purpose

`arsenal` is a single installable Python package that hosts a family of
independent, read-only security utilities behind one CLI:

- **Bug bounty reconnaissance** (`recon`)
- **CTF utilities** (`ctf`)
- **Filesystem inspection** (`fs`)
- **Forensics and reverse engineering** (`forensics`)
- **Everyday Linux utilities** (`linux`)
- **Archive inspection** (`archive`)
- **Secret detection** (`secrets`)
- **HTTP security analysis** (`http`)
- **TLS inspection** (`tls`)
- **Local attack surface** (`surface`)
- **Unified assessment** (`assess`, a core command)

Each toolkit is developed and versioned together but kept independent. The
package is a composition of small modules that expose pure collection
functions and never print, plus one CLI module that parses arguments, dispatches
commands, renders output, and maps errors to exit codes.

## Package layout

```text
src/arsenal/
    __init__.py        Package metadata exposed to callers
    __main__.py        `python -m arsenal` support
    cli.py             argparse parser, command dispatch, rendering, exit codes
    version.py         Installed version resolution
    catalog.py         Static catalog of categories and commands
    core/
        errors.py      Error types and exit-code constants
        logging.py     Logger setup with verbosity levels
        output.py      Terminal, plain, and JSON rendering primitives
        config.py      Optional TOML configuration loading
    recon/
        hostname.py    Hostname normalization, validation, and parsing
        input.py       Bounded input file and line reading
        scope.py       Scope parsing and hostname classification
        normalize.py   Hostname canonicalization payloads
        resolve.py     Bounded DNS resolution payloads
        http.py        Bounded HTTP(S) probing within an explicit scope
        urls.py        URL normalization, filtering, and deduplication
        urlparts.py    Offline URL and query-string analysis
        js.py          Candidate extraction from local JavaScript files
        headers.py     HTTP response header block parsing
        cookies.py     Cookie parsing with redaction
        indicators.py  IPv4/domain/URL/email extraction from text
    ctf/
        codecs.py      base64, URL, and hex encode/decode
        hashing.py     String and file hashing with bounded streaming
        identify.py    Heuristic hash/encoding/file-signature guessing
        xor.py         Repeating-key XOR
    fs/
        info.py        File and directory metadata
        tree.py        Bounded directory traversal
        filetype.py    Signature and printable-text detection
    forensics/
        hexdump.py     Offset/limit byte dumping
        strings.py     Chunked printable-string extraction
        entropy.py     Byte-entropy estimation
    linux/
        sysinfo.py     Host, kernel, Python, and uptime collection
        disk.py        Mount discovery and filesystem usage
        listening.py   Listening-socket collection via `ss`
    archive/
        inspect.py     Metadata-only ZIP/TAR inspection (incl. nested)
    secrets/
        scan.py        Pattern and entropy secret detection, baselines
    web/
        findings.py    Shared web finding shape and severity ordering
        http_security.py  HTTP response security analysis
        tls.py         TLS certificate and connection inspection
    surface/
        inventory.py   Local interfaces, addresses, routes, listeners, services
        risks.py       Heuristic exposure assessment over the inventory
    assess/
        schema.py      Unified finding schema, fingerprinting, aggregation
        sources.py     Adapters from native results to unified findings
        report.py      Check orchestration and report assembly
```

## Boundaries and responsibilities

- **`cli.py`** owns argument parsing, dispatch, rendering, and mapping
  exceptions to exit codes. It is the only module that prints command results to
  stdout; diagnostics go to stderr through the configured logger. Handlers call
  a toolkit's `collect()`/`analyze()`/`inspect()` function, then render the
  returned payload as text or JSON.
- **`catalog.py`** is the single source of truth for which commands exist versus
  which are planned. `list` renders it and `doctor` validates its shape. A
  command is marked `implemented` only when a handler is wired into the CLI;
  planned commands are documented but not registered as subcommands.
- **`core/`** contains small, toolkit-agnostic building blocks. Nothing in
  `core/` imports from a toolkit package.
- Every toolkit module exposes pure functions that return JSON-serializable
  payloads and never print. Unavailable data is `None`/`null` in JSON and
  `unavailable` in text. Toolkit packages do not import each other, with two
  deliberate exceptions: the shared finding shape in `web/findings.py` (used by
  `web`, `surface`, and `assess`) and the `assess` aggregator, which imports
  `archive`, `fs`, `secrets`, `surface`, and `web`.

## Shared conventions

### Output

`core/output.py` defines the three output modes used by every command:

- `TERMINAL` — structured sections, tables, and status markers, colored only
  when stdout is an interactive terminal.
- `PLAIN` — the same structure without ANSI escape sequences.
- `JSON` — one deterministic document with stable field names and predictable
  types; never contains banners or status text.

`SUPPORTED_FORMATS` is `(terminal, plain, json)` and `LEGACY_FORMAT_ALIASES`
maps `text` to `terminal`. JSON payloads generally carry a `command` field
identifying the producing command, plus a `rules` mapping or `note` explaining
how to read the result. Color follows `NO_COLOR` and `TERM`, is disabled
automatically when stdout is piped, and can be forced off with `--no-color`.

### Errors and exit codes

`core/errors.py` defines the exit-code constants and the `ArsenalError` base
class:

| Constant | Value | Raised by |
| -------- | ----- | --------- |
| `EXIT_OK` | 0 | — |
| `EXIT_ERROR` | 1 | `ArsenalError`, `InputError` |
| `EXIT_USAGE` | 2 | `UsageError` (and argparse) |
| `EXIT_CONFIG` | 3 | `ConfigError` |
| `EXIT_NOT_IMPLEMENTED` | 4 | `NotImplementedCommandError` (reserved) |
| `EXIT_FINDINGS` | 5 | `--fail-on` threshold reached |

Expected failures raise an `ArsenalError` subclass with an actionable message
and a class-level `exit_code`; `cli.main` catches it, prints `error: <message>`
to stderr, and returns that code. Collection functions that can fail without
aborting the process return an error payload (`ok: false`, `error: ...`)
instead of raising, so a failed socket sweep or mount read is never rendered as
an empty success. `EXIT_NOT_IMPLEMENTED` is defined and tested but not raised by
the current CLI: planned commands are simply not registered as subcommands, so
argparse rejects them with `EXIT_USAGE`.

### Configuration

`core/config.py` loads an optional TOML file and exposes an immutable `Config`
with safe defaults (`output_format = "terminal"`, `log_level = "warning"`).
Resolution order: `--config PATH`, then `ARSENAL_CONFIG` (legacy
`SECURITY_TOOLKIT_CONFIG`), then `$XDG_CONFIG_HOME/arsenal/config.toml`
(falling back to the legacy `security-toolkit/config.toml` when the new file is
absent). Files are only ever read. Unknown keys, wrong types, and out-of-range
values raise `ConfigError`. `doctor` treats a `ConfigError` as a failed check
(exit `1`); any other command surfaces it as exit `3`.

## Major data flows

### Command execution

```text
argv
  └─ cli.build_parser()          argparse tree, one subparser per command
       └─ cli.main()             parse, load config, configure logging
            └─ _run_<command>()  dispatch to the toolkit
                 └─ toolkit.collect()/analyze()/inspect()
                      └─ returns a JSON-serializable payload (never prints)
                 └─ _emit(payload, text, format)
                      └─ core.output.emit()  writes stdout (text or JSON)
```

`_emit` returns `EXIT_OK`; handlers that support findings compute the exit code
themselves from the payload and the `--fail-on` threshold.

### Unified assessment

`assess` reuses existing commands rather than reimplementing them:

```text
args (--secrets/--archive/--fs/--file-type/--http/--tls/--surface/--from)
  └─ assess.report.run_checks()
       └─ per source: call the toolkit collect/analyze/inspect function
            ├─ success → Check(status="ran", findings=[...])
            └─ failure → Check(status="failed"/"unavailable", detail=...)
  └─ assess.sources            native result → unified finding
  └─ assess.schema.dedupe      merge by deterministic fingerprint
       └─ fingerprint = sha256(source \x1f category \x1f target \x1f location)[:16]
  └─ assess.schema.filter_by_severity + count_by_severity
  └─ assess.schema.overall     highest visible severity, else "none"
  └─ assess.report.build()     checks, counts, findings, complete, failed
```

A `Check` status is one of `ran`, `imported`, `failed`, `unavailable`, or
`skipped`. `complete` is true only when every selected check is `ran` or
`imported`; a failed, unavailable, or skipped check keeps it false but does not
by itself produce a non-zero exit. The exit code is `5` when a visible finding
is at or above `--fail-on`, otherwise `0`.

### Web analysis

`http security` and `tls inspect` share the finding shape in
`web/findings.py` (`make_finding`, severity ordering `high`…`info`, `assemble`).
`http_security` validates the URL (rejecting IP literals and userinfo),
performs a bounded request, follows only same-host redirects unless
`--follow-cross-host` is set, and reduces the response to security-header,
cookie, disclosure, and redirect observations. `tls` performs a verified
handshake, and on verification failure performs a second deliberately
unverified handshake so the certificate can still be reported, always
surfacing `verified: false` with a reason. The unified assessment normalizes the
web severity scale to the assess scale (`critical`…`info`).

## Design principles

- **Standard library first.** No Python runtime dependencies are declared.
  `linux/listening` and `surface` shell out to `ss` and `systemctl` with fixed
  argument lists and no shell; `linux/disk` reads `/proc/self/mounts`;
  `linux/sysinfo` reads `/proc/uptime`.
- **Explicit status and failure.** Planned commands are labelled; failed
  collection is reported with a reason; nothing is silently dropped.
- **Bounded input.** Input files, entries, requests, lookups, and traversals
  all have documented caps that are validated before use.
- **No side effects on read.** Commands do not create configuration files or
  write to the filesystem, except `secrets scan --update-baseline`, which writes
  the named baseline atomically.
- **Minimal surface.** Abstractions are added only when a current command uses
  them.

## Platform dependencies

- `linux/sysinfo` reads `/proc/uptime`; uptime is `null`/`unavailable` when the
  file is missing or unreadable.
- `linux/disk` reads `/proc/self/mounts`. By default only device-backed
  (`/dev/...`) mounts are reported; `--all` includes the rest. On non-Linux
  systems the report covers the root of the current volume.
- `linux/listening` depends on the `ss` binary (iproute2), invoked as
  `ss -tulnp` without a shell and without privileges. Process attribution may be
  unavailable for sockets owned by other users.
- `surface/inventory` reads `/proc`, interface ioctls, and, best-effort, `ss`
  and `systemctl`; it is Linux-oriented and degrades gracefully when a source is
  missing.
- `recon/dns` uses `socket.getaddrinfo` on a daemon thread with a bounded wait;
  results depend on the system resolver and network.
- `recon/http` uses `urllib.request` with redirects disabled, a bounded
  timeout, and a fixed minimal header set; only in-scope targets are contacted.
- `http security` and `tls inspect` perform real network requests to the host
  you name.
- `recon/scope`, `recon/normalize`, `recon/urls`, `recon/urlparts`,
  `recon/headers`, `recon/cookies`, `recon/indicators`, `recon/js`, the CTF
  helpers, `fs`, `forensics`, and `archive` (local files) are fully offline.
  Input files are capped (hostname input at 1 MB / 100,000 lines; `recon js`
  files at 10 MB).
