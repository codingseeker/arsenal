# Arsenal

A modular, read-only Python toolkit for **authorized** security work:
bug-bounty reconnaissance, CTF utilities, filesystem and forensics helpers,
secret detection, archive inspection, HTTP/TLS analysis, a local attack-surface
inventory, and a unified assessment that merges their findings.

Arsenal is built for defenders and learners. It never exploits a target,
brute-forces, executes a supplied file, extracts an archive, or modifies your
system. Every finding it reports is an **observation**, not proof of a
vulnerability, and the toolkit does not claim to guarantee security or to
comprehensively detect anything.

- Standard library only — no Python runtime dependencies.
- Python 3.11 or newer.
- Installable console command: `arsenal`.

## Design principles

- **Read-only.** Commands inspect local state or make bounded, explicit network
  requests. Nothing is written to disk except an explicitly requested secrets
  baseline file (written atomically).
- **Offline by default.** Only `recon dns`, `recon http`, `http security`,
  `tls inspect`, and explicit `assess` network checks touch the network. Every
  other command is fully offline.
- **Scoped.** Recon commands that contact a target require an explicit
  `--scope` file; a target that parses as invalid or falls outside scope is
  never contacted.
- **Bounded.** Every input, lookup, request, and traversal has a documented
  limit; limits are validated and never raise unbounded resource use.
- **Explicit failure.** Collection functions return `ok: false` with a reason
  instead of pretending an error was an empty result.
- **Honest output.** Uncertain conclusions are labelled `heuristic`, results
  are labelled `candidate` where appropriate, and planned commands are marked
  `planned`.

## Features

Handler groups registered by the CLI. Run `arsenal list` for the always-current
status, and see [`docs/cli.md`](docs/cli.md) for full usage.

| Group | Commands |
| ----- | -------- |
| Core | `doctor`, `list`, `assess` |
| `recon` | `dns`, `headers`, `http`, `indicators`, `js`, `normalize`, `scope`, `subdomains`, `urlparts`, `urls`, `well-known` |
| `ctf` | `decode`, `encode`, `hash`, `identify`, `jwt`, `xor` |
| `fs` | `info`, `timeline`, `tree`, `type` |
| `forensics` | `entropy`, `hexdump`, `meta`, `strings` |
| `linux` | `disk`, `listening`, `perms`, `sysinfo` |
| `archive` | `inspect` |
| `secrets` | `scan`, `install-hook` |
| `http` | `security` |
| `tls` | `inspect` |
| `surface` | `scan` |

Highlights:

- `assess` runs several checks in one pass, normalizes every finding to a
  shared severity scale, deduplicates by a deterministic fingerprint, and exits
  `5` when a finding reaches `--fail-on`.
- `secrets scan` supports baseline comparison, allowlists, severity filters,
  Git diff scanning (`--staged`, `--diff`), SARIF 2.1.0 output (`--format sarif`),
  and a findings exit code; `secrets install-hook` installs a local Git
  pre-commit hook; snippets are redacted.
- `archive inspect` is metadata-only, supports nested ZIP/TAR containers, and
  flags traversal, absolute paths, links, duplicates, and compression bombs.
- `http security` follows same-host redirects by default, stops and reports
  cross-host redirects unless `--follow-cross-host` is given, and labels each
  finding `definite` or `heuristic`.
- `surface scan` inventories local interfaces, routes, listeners, and services
  and derives heuristic exposure indicators from bind address, port, and
  process.

## Requirements

- Python 3.11 or newer.
- No third-party Python runtime dependencies.
- `linux listening` and `surface scan` use the system `ss` executable
  (iproute2) on Linux. `linux sysinfo` and `linux disk` read `/proc`.

## Installation

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

The editable install provides the `arsenal` command:

```bash
arsenal --version
```

Arsenal can also run without installation as a module:

```bash
PYTHONPATH=src python -m arsenal --version
```

## Quick start

```bash
# Check the environment and list every command.
arsenal doctor
arsenal list

# Generate shell completions (bash, zsh, or fish).
eval "$(arsenal completions bash)"
# Persistent user installs:
#   arsenal completions bash > ~/.local/share/bash-completion/completions/arsenal
#   arsenal completions zsh  > ~/.zsh/completions/_arsenal
#   arsenal completions fish > ~/.config/fish/completions/arsenal.fish

# Reconcile a hostname list and check it against an authorized scope.
arsenal recon normalize < hosts.txt
arsenal recon scope --scope scope.txt < hosts.txt
arsenal recon dns --scope scope.txt example.com
arsenal recon http --scope scope.txt example.com

# Extract indicators and candidate endpoints offline.
arsenal recon indicators 'contact admin@example.com or 192.0.2.10'
arsenal recon js bundle.js

# CTF helpers.
arsenal ctf encode --scheme base64 "hello"
arsenal ctf decode --scheme base64 aGVsbG8=
arsenal ctf hash --algorithm sha256 --text hello
arsenal ctf xor --key 2a --key-hex hello

# Inspect local files.
arsenal fs info sample.txt
arsenal fs type sample.bin
arsenal fs tree ./src --max-depth 2
arsenal forensics strings sample.bin
arsenal forensics hexdump sample.txt --length 64
arsenal forensics entropy sample.bin

# Scan for secrets, inspect archives, review host posture.
arsenal secrets scan ./src --fail-on high
arsenal archive inspect bundle.zip --recursive
arsenal linux sysinfo
arsenal linux disk --all
arsenal linux listening
arsenal surface scan

# One unified assessment.
arsenal assess --secrets ./src --fs ./dist --fail-on high
```

## Output formats

Every command supports `terminal` (default), `plain`, and `json` via the
global option `--output`/`-o`/`-f`/`--format`; `secrets scan` and `assess` also
support `sarif` (SARIF 2.1.0):

```bash
arsenal doctor --format json
arsenal list -o plain
```

- `terminal` uses structured sections and tables, colored only when stdout is
  an interactive terminal.
- `plain` renders the same structure without ANSI escape sequences.
- `json` emits a single deterministic document with stable field names.

The legacy value `text` is accepted as an alias for `terminal`. Diagnostics go
to stderr; stdout carries the command result only.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success. |
| `1` | Generic error: bad input, a failed `doctor` check, or a collection/transport failure. |
| `2` | Usage error: invalid arguments, or an unknown/planned command. |
| `3` | Configuration error. |
| `4` | Reserved for "command not implemented"; the current CLI reports planned commands as usage errors (`2`) because they are not registered subcommands. |
| `5` | Findings exit: a `--fail-on` result was detected by `secrets scan` or `assess`. |

When `doctor` is the command, an invalid configuration is reported as a failed
check (`1`) rather than `3`. See
[`docs/cli.md`](docs/cli.md#release-decisions) for the documented exit-code
behavior of `fs tree`, `ctf identify`, and `assess`.

## Configuration

Configuration is optional and is never created automatically. Arsenal looks
for a TOML file in this order:

1. the path given to `--config PATH`;
2. the `ARSENAL_CONFIG` environment variable (legacy `SECURITY_TOOLKIT_CONFIG`
   is also honoured);
3. `$XDG_CONFIG_HOME/arsenal/config.toml` (`~/.config/arsenal/config.toml`),
   falling back to the legacy `security-toolkit/config.toml` path when the new
   file does not exist.

```toml
output_format = "terminal"
log_level = "warning"
```

| Key | Type | Default | Allowed values |
| --- | ---- | ------- | -------------- |
| `output_format` | string | `"terminal"` | `terminal`, `plain`, `json` (alias `text`) |
| `log_level` | string | `"warning"` | `warning`, `info`, `debug` |

Unknown keys, wrong types, and unsupported values raise a configuration error
that names the file and key (exit `3`). The `--output`/`-o`/`-f`/`--format`
flag overrides the configured `output_format` per invocation, and `-v`
increases log verbosity.

## Safety boundaries

- No exploitation, fuzzing, credential attacks, or brute forcing.
- No destructive commands, and no modification of the local system.
- No shell commands built from untrusted input; `ss` and `systemctl` are
  invoked with fixed argument lists and no shell.
- Recon network activity is limited to explicitly scoped targets:
  `recon dns` resolves only in-scope hostnames, and `recon http` probes only
  in-scope targets with only a fixed `User-Agent`/`Accept` header (no
  credentials, cookies, or authorization headers).
- `http security` and `tls inspect` contact only the host you name; both reject
  an IP-literal target. Cross-host redirects are stopped unless explicitly
  authorized.
- Secrets, cookie values, and finding snippets are redacted in output.
- `doctor`, the CTF helpers, `fs`, `forensics`, `linux`, `archive` (local
  files), and the recon normalization commands perform no network activity.

Arsenal is intended for systems and targets you are authorized to test. You
are responsible for the scope of your authorization.

## Known limitations

- The toolkit reports its own command catalog (`arsenal list`); `recon`
  subcommands cover scoped DNS/HTTP probing, Certificate Transparency /
  wordlist subdomain enumeration, well-known endpoint parsing, and offline URL
  and text helpers.
- `recon js` and `recon indicators` return pattern-matched candidates, not
  verified endpoints.
- `archive inspect` is metadata-only; compression-ratio and size indicators are
  declared-size heuristics that a crafted archive can evade. ZIP symlink
  targets are read from a bounded entry body (see `docs/cli.md`).
- `secrets scan` is a pattern- and entropy-based heuristic; the absence of
  findings does not prove a file is free of secrets.
- `http security` and `tls inspect` findings depend on live server behavior and
  network conditions; a missing header is an observation, not a proven
  vulnerability.
- `surface scan` risk output is heuristic and derived from bind address, port,
  and process attribution only.
- `linux sysinfo`, `linux disk`, and `surface scan` rely on Linux interfaces;
  some data is `unavailable`/`null` when a platform source is missing.
- No plugin architecture, web framework, database, or container support.

## Documentation

- [`docs/cli.md`](docs/cli.md) — full command reference.
- [`docs/architecture.md`](docs/architecture.md) — package structure, module
  responsibilities, and data flows.
- [`docs/development.md`](docs/development.md) — setup, testing, and
  contribution workflow.
- [`docs/release-notes-v1.0.0.md`](docs/release-notes-v1.0.0.md) — v1.0.0
  release notes.

## License

MIT. See [`LICENSE`](LICENSE).
