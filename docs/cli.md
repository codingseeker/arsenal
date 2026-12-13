# CLI reference

This reference documents every command registered by the `arsenal` CLI, its
arguments and options, exit behavior, and at least one example. It was checked
against `arsenal --help` output and the implementation; run
`arsenal <command> --help` for the authoritative option list on your install.

Arsenal is a **read-only** toolkit for authorized security work. No command
exploits a target, brute-forces, extracts an archive, executes a supplied
file, or modifies the local system. Findings are observations, never proof of
vulnerability.

## Invocation

```text
arsenal [-h] [--version] [-v] [--config PATH] [--no-color] [--output FORMAT] command ...
```

You can run the CLI as an installed script (`arsenal`) or as a module
(`python -m arsenal`).

## Global options

| Option | Description |
| ------ | ----------- |
| `-h`, `--help` | Show help and exit `0`. |
| `--version` | Show the installed version and exit `0`. |
| `-v`, `--verbose` | Increase log verbosity. Repeat for more detail. Overrides the configured `log_level`. |
| `--config PATH` | Path to a TOML configuration file (see `README.md`). |
| `--no-color` | Disable colored terminal output. |
| `--output`, `-o`, `-f`, `--format` | Output format: `terminal`, `plain`, `json`, or `sarif` (`secrets scan` and `assess` only). Overrides the configured `output_format`. |

Every subcommand also accepts `--output`/`-o`/`-f`/`--format`, so the format
can be set before or after the command name.

## Output formats

| Format | Behavior |
| ------ | -------- |
| `terminal` (default) | Structured sections and tables, colored only when stdout is an interactive terminal. |
| `plain` | The same structure without ANSI escape sequences. |
| `json` | A single deterministic JSON document with stable field names. |
| `sarif` | SARIF 2.1.0 JSON (`secrets scan` and `assess` only). Rejected with exit `2` on other commands. |

`text` is accepted as a legacy alias for `terminal`. An unknown format is a
usage error (exit `2`). Diagnostics always go to stderr; stdout carries the
command result only.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Success. |
| `1` | Generic error: unreadable input, a failed doctor check, or a transport/collection failure reported as `ok: false`. |
| `2` | Usage error: bad arguments or an unknown/planned command. |
| `3` | Configuration error (unreadable or invalid config). |
| `4` | Reserved for "command not implemented". Defined in `arsenal.core.errors`, but the current CLI reaches `2` for planned commands because they are not registered as subcommands. |
| `5` | Findings exit: a command that supports `--fail-on` found a result at or above the threshold. |

When `doctor` is the command, an invalid configuration is reported as a failed
check (exit `1`) instead of exit `3`.

---

## Core commands

### `arsenal doctor`

Run read-only environment and installation checks and exit non-zero if any
fail.

Checks:

- `python_version` — the runtime is Python 3.11 or newer.
- `package_version` — a version can be resolved for the distribution.
- `configuration` — configuration loads, or the reason it does not.
- `catalog` — categories and core commands are well formed.

It never installs packages, modifies the system, or uses the network.

```text
$ arsenal doctor
Arsenal doctor
version: 1.0.0
  [    ok] python_version: 3.12.4 (requires >= 3.11)
  [    ok] package_version: 1.0.0
  [    ok] configuration: defaults; no file at ~/.config/arsenal/config.toml
  [    ok] catalog: 10 categories, 0 planned commands
All checks passed.
```

Exit: `0` when every check passes, `1` otherwise.

### `arsenal list`

Show implemented core commands and every category with its commands and status
(`implemented` or `planned`).

```text
$ arsenal list
Implemented commands
  doctor  Check the environment and installation health.
  list    Show Arsenal categories and command status.
  assess  Run a unified, read-only security assessment.

Toolkit categories
Bug Bounty Reconnaissance (recon) [implemented]
  ...
```

Exit: `0`.

### `arsenal completions`

Generate static shell completion scripts from the live CLI parser tree:

```bash
# Bash (current session)
eval "$(arsenal completions bash)"

# Bash (persistent user install)
mkdir -p ~/.local/share/bash-completion/completions
arsenal completions bash > ~/.local/share/bash-completion/completions/arsenal

# Zsh
mkdir -p ~/.zsh/completions
arsenal completions zsh > ~/.zsh/completions/_arsenal
# Ensure fpath=(~/.zsh/completions $fpath) and compinit are enabled in ~/.zshrc

# Fish
mkdir -p ~/.config/fish/completions
arsenal completions fish > ~/.config/fish/completions/arsenal.fish
```

Supported shells: `bash`, `zsh`, `fish` (unsupported values exit `2`). Exit: `0`.

### `arsenal assess`

Run a unified, read-only assessment. Each selected check is executed (or an
imported document is re-ingested) and all findings are merged, deduplicated,
and normalized to a common severity scale.

| Option | Description |
| ------ | ----------- |
| `--secrets PATH` | Scan a file or directory for secrets (repeatable). |
| `--archive PATH` | Inspect an archive, including nested archives (repeatable). |
| `--fs PATH` | Inspect filesystem metadata for risky permissions (repeatable). |
| `--file-type PATH` | Inspect file-type signatures for executable content (repeatable). |
| `--http URL` | Run an HTTP security analysis against an explicit URL (repeatable). |
| `--tls HOST` | Inspect a TLS certificate for an explicit host (repeatable). |
| `--surface` | Include the local attack-surface inventory. |
| `--perms` | Include local privilege-escalation permission hygiene checks (`linux perms`). |
| `--from PATH` | Import findings from a saved JSON result produced by a supported subcommand or a previous assessment (repeatable). |
| `--fail-on LEVEL` | Exit `5` when a finding is at or above `critical`, `high`, `medium`, `low`, `info`, or `none` (default `high`; `none` never fails). |
| `--min-severity LEVEL` | Exclude findings below `critical`, `high`, `medium`, `low`, or `info` from output and counts (default `info`). |
| `--timeout SECONDS` | Timeout for network-aware checks (default 5). |

The JSON payload reports `overall`, `findings`, `severity_counts`,
`check_counts`, `complete`, `failed`, and a per-check `checks` list. `complete`
is true only when every selected check ran or was imported successfully; a
failed, unavailable, or skipped check keeps it false but does not by itself
change the exit code. `failed` is true when a *visible finding* is at or above
`--fail-on` — it is what drives exit `5`, not a statement about check
execution.

```text
$ arsenal assess --secrets creds.py --fs sample.bin
Security assessment
overall   high
findings  2
failed    yes
complete  yes
fail-on   high
...
```

Exit: `0` when no finding reaches `--fail-on`, `5` when one does. Supports
`--format sarif` for SARIF 2.1.0 JSON output.

---

## Bug bounty reconnaissance (`recon`)

All recon commands are offline unless noted. Hostname input uses one grammar:
ASCII, lower-cased, one trailing dot stripped, labels of 1–63 characters, 253
characters total, and IP addresses rejected.

### `arsenal recon normalize`

Canonicalize hostname lists: lower-case, trim, strip one trailing dot, sort,
and de-duplicate. Input comes from `--input FILE` or stdin.

```text
$ printf 'API.EXAMPLE.COM.\nexample.com\n' | arsenal recon normalize
api.example.com
example.com
```

Exit: `0`; invalid lines are warnings and appear in JSON.

### `arsenal recon scope`

Classify each hostname against an authorized-scope file.

| Option | Description |
| ------ | ----------- |
| `--scope FILE` | **Required.** One authorized hostname per line; `#` comments and blank lines ignored. |
| `--input FILE` | Read hostnames from FILE instead of stdin. |

A rule matches a hostname only when it equals the rule or is a subdomain of
it; `example.com.attacker.test` never matches `example.com`. An empty or
invalid scope file is a fatal `InputError` (exit `1`) naming the line.

```text
$ printf 'api.example.com\nexample.com.attacker.test\n' | arsenal recon scope --scope scope.txt
In scope (1):
  api.example.com
Out of scope (1):
  example.com.attacker.test
```

Exit: `0`; invalid scope input exits `1`.

### `arsenal recon dns`

Resolve addresses for hosts inside `--scope`. Hostnames come from positional
arguments, `--input FILE`, or stdin (positional and `--input` are mutually
exclusive).

| Option | Description |
| ------ | ----------- |
| `--scope FILE` | **Required.** Scope file. |
| `--input FILE` | Read hostnames from FILE. |
| `--timeout SECONDS` | Per-host lookup timeout (default 5, max 60). |

Statuses: `resolved`, `no_records`, `timeout`, `error`, `invalid`,
`out_of_scope`. Lookups run on a daemon thread with a bounded wait; a
`no_records` result is reported only for resolver errors that mean "no
addresses". Out-of-scope and invalid hosts are never looked up.

```text
$ arsenal recon dns --scope scope.txt example.com
Hostname     Status    Detail
-----------  --------  -------------------
example.com  resolved  192.0.2.10
total: 1 (resolved: 1)
```

Exit: `0`; a missing `--scope` file or oversized input exits `1`.

### `arsenal recon http`

Probe HTTP(S) targets inside `--scope` with bounded, read-only GET requests.

| Option | Description |
| ------ | ----------- |
| `--scope FILE` | **Required.** Scope file. |
| `--input FILE` | Read targets from FILE. |
| `--scheme {http,https}` | Scheme for bare hostnames (default `https`; repeatable). |
| `--timeout SECONDS` | Per-request timeout (default 5, max 60). |
| `--limit N` | Maximum requests per run (default 50, max 1000). |
| `--delay SECONDS` | Delay between requests (default 0.2, max 10). |

Redirects are never followed; a 3xx is reported with its location and whether
that location is in scope. Requests carry only a fixed `User-Agent` and
`Accept` header. Credentials, cookies, and authorization headers are never
sent; URL userinfo is rejected. Only an allowlist of response headers is
reported, and response bodies are discarded.

```text
$ arsenal recon http --scope scope.txt example.com
Target                Status  HTTP  Time    Redirect
--------------------  ------  ----  ------  --------
https://example.com/  ok      200   0.412s  -
total: 1 (ok: 1)
```

Exit: `0`; a missing scope file or oversized input exits `1`.

### `arsenal recon urls`

Normalize, filter, and deduplicate HTTP(S) URL lists without any network
activity. Input comes from `--input FILE` or stdin.

| Option | Description |
| ------ | ----------- |
| `--input FILE` | Read URLs from FILE. |
| `--filter-host HOST` | Keep URLs whose hostname equals HOST or is a subdomain (repeatable). |
| `--filter-extension EXT` | Keep URLs whose final path segment ends with `.EXT` (repeatable; leading dot optional). |
| `--with-query` | Keep only URLs that have query parameters. |

Normalization lower-cases the scheme and hostname, strips default ports and
fragments, and preserves path and query verbatim. URLs with credentials,
unsupported schemes, whitespace, or an IP hostname are reported as `invalid`.

```text
$ printf 'HTTP://EXAMPLE.COM:80/a?b=1#f\n' | arsenal recon urls
http://example.com/a?b=1
```

Exit: `0`.

### `arsenal recon urlparts`

Analyze URLs and query strings offline: scheme, hostname, port, path, path
depth, query, fragment, and query parameters. Input comes from positional
arguments, `--input FILE`, or stdin.

```text
$ arsenal recon urlparts 'https://example.com:8443/a/b?x=1&y=two#frag'
scheme      https
hostname    example.com
port        8443
path        /a/b
path depth  2
query       x=1&y=two
fragment    frag
  parameters (2):
    x=1
    y=two
```

Exit: `0`.

### `arsenal recon headers`

Parse an HTTP response header block from local input. Input comes from
positional arguments, `--input FILE`, or stdin. The status line is recognized
when present; duplicate headers are marked.

```text
$ printf 'HTTP/1.1 200 OK\nServer: nginx\n' | arsenal recon headers
status line: HTTP/1.1 200 OK
Header  Value
------  -----
Server  nginx
total: 1 header(s)
```

Exit: `0`.

### `arsenal recon cookies`

Parse `Set-Cookie` headers or bare cookie strings from local input. Cookie
values are hidden and redacted by default.

| Option | Description |
| ------ | ----------- |
| `--show-values` | Display cookie values (hidden/redacted by default). |
| `--input FILE` | Read cookie input from FILE. |

```text
$ printf 'session=abc; Secure; HttpOnly\n' | arsenal recon cookies
Kind    Name     Value       Attributes
------  -------  ----------  ----------
cookie  session  <redacted>  -
cookie values redacted (use --show-values to display)
total: 1 cookie(s)
```

Exit: `0`.

### `arsenal recon indicators`

Extract IPv4 addresses, domains, URLs, and email addresses from text. Input
comes from positional arguments, `--input FILE`, or stdin.

```text
$ arsenal recon indicators 'contact admin@example.com or 192.0.2.10'
IPv4 addresses (1):
  192.0.2.10

Domains (1):
  example.com

Email addresses (1):
  admin@example.com
```

Exit: `0`.

### `arsenal recon js`

Extract candidate absolute HTTP(S) URLs, root-relative paths, and API endpoint
candidates from local JavaScript files (one or more `PATH` arguments, required).

Files are read with a 10 MB size limit. JavaScript is never executed and no
remote files are downloaded. Results are candidates, not verified endpoints.

```text
$ arsenal recon js bundle.js
URLs (1):
  https://api.example.com/v1

Root-relative paths (1):
  /api/v2/users

API endpoint candidates (1):
  /graphql
```

Exit: `0`; an unreadable or oversized file exits `1`.

### `arsenal recon subdomains DOMAIN`

Enumerate subdomains for a target domain using passive Certificate Transparency
logs (`--passive`) and/or bounded active DNS resolution (`--wordlist FILE`).
At least one mode must be selected.

| Option | Description |
| ------ | ----------- |
| `--passive` | Query `crt.sh` Certificate Transparency JSON logs (strips `*.` prefixes). |
| `--wordlist FILE` | Resolve candidate labels from `FILE` concurrently using a thread pool. |
| `--scope FILE` | Optional scope file; out-of-scope candidates are excluded before active lookups. |
| `--timeout SECONDS` | Per-request or per-lookup timeout (default `10`, max `60`). |
| `--workers N` | Concurrent DNS workers for `--wordlist` (default `10`, max `32`). |
| `--limit N` | Maximum wordlist candidates / returned subdomains (default `200`, max `5000`). |

```bash
arsenal recon subdomains example.com --passive --scope scope.txt
arsenal recon subdomains example.com --wordlist words.txt --workers 10 --format json
```

Exit: `0`; missing mode or out-of-range options exit `2`; invalid domain,
unreadable files, or failed passive queries exit `1`.

### `arsenal recon well-known TARGET`

Fetch and parse `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`
for a URL or bare hostname with strict timeouts, bounded reads, and no
cross-host redirects by default. Outputs sorted, normalized URLs in text/plain
mode for piping into `recon urls` or `recon http`.

| Option | Description |
| ------ | ----------- |
| `--scheme {http,https}` | Scheme for bare hostnames (default `https`). |
| `--timeout SECONDS` | Per-request timeout (default `5`, max `60`). |
| `--max-bytes BYTES` | Maximum response size per file (default `262144`, max `5242880`). |
| `--follow-cross-host` | Follow redirects onto another hostname (off by default). |

```bash
arsenal recon well-known https://example.com
arsenal recon well-known example.com --format json
```

Exit: `0` (404s, malformed XML, and stopped redirects are recorded per file);
out-of-range options exit `2`; invalid targets exit `1`.

---

## CTF utilities (`ctf`)

### `arsenal ctf encode`

| Option | Description |
| ------ | ----------- |
| `--scheme {base64,url,hex}` | **Required.** Encoding scheme. |
| `--input FILE` | Read data from FILE instead of stdin. |
| `DATA ...` | Text to encode (stdin when omitted and `--input` is absent). |

```text
$ arsenal ctf encode --scheme hex hello
68656c6c6f
```

Exit: `0`; unknown scheme or unreadable input exits `1`.

### `arsenal ctf decode`

| Option | Description |
| ------ | ----------- |
| `--scheme {base64,url,hex}` | **Required.** Decoding scheme. |
| `--input FILE` | Read data from FILE. |
| `DATA ...` | Encoded data (stdin when omitted). |

Decoding validates strictly. Malformed base64, odd-length or non-hex input,
and — for the `url` scheme — any `%` not followed by two hexadecimal digits,
are rejected. In text mode each malformed input is reported on stderr as a
warning and the process exits `1`; valid inputs are still decoded. In JSON mode
the failures appear in `errors` with their count in `error_count`.

```text
$ arsenal ctf decode --scheme base64 aGVsbG8=
hello
$ arsenal ctf decode --scheme url '%zz'; echo "rc=$?"
WARNING: %zz: invalid URL-encoded input: malformed percent escape at position 0
rc=1
```

Exit: `0` when every input decoded, `1` when any input was malformed.

### `arsenal ctf hash`

| Option | Description |
| ------ | ----------- |
| `--algorithm`, `-a NAME` | **Required.** One of `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`, `sha3_256`, `sha3_512`, `blake2b`, `blake2s`. |
| `--text STRING` | Hash a string instead of files. |
| `FILES ...` | Files to hash (stdin when omitted). |

`md5` and `sha1` are marked legacy in the payload. Files are streamed in
bounded chunks.

```text
$ arsenal ctf hash --algorithm sha256 --text hello
2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  hello
algorithm: sha256
```

Exit: `0`; unknown algorithm or unreadable file exits `1`.

### `arsenal ctf identify`

Heuristically guess hash formats, encodings, and file signatures. Inputs come
from positional arguments (stdin when omitted); `--file PATH` inspects a local
file (repeatable).

```text
$ arsenal ctf identify 5d41402abc4b2a76b9719d911017c592
5d41402abc4b2a76b9719d911017c592
  hash candidates: md4, md5, ntlm
  encoding candidates: plain text

Heuristic guesses only; identical lengths and encodings make definitive identification impossible.
```

Exit: `0`, **including when `--file` names a missing or unreadable path** (the
error is recorded in the payload). See *Release decisions* below.

### `arsenal ctf xor`

| Option | Description |
| ------ | ----------- |
| `--key KEY` | Repeating XOR key; required unless `--bruteforce` is set. |
| `--bruteforce` | Try all 256 single-byte keys (`0x00`–`0xFF`) and rank readable candidates. |
| `--top N` | Maximum brute-force candidates to show (default `5`, max `256`). |
| `--key-hex` | Interpret `--key` as hexadecimal. |
| `--hex` | Interpret the input data as hexadecimal. |
| `--input FILE` | Read data from FILE. |
| `DATA ...` | Data to XOR (stdin when omitted). |

```text
$ arsenal ctf xor --key 2a --key-hex hello
424f464645
  text: BOFFE
XOR is reversible, not encryption: applying the same key again restores the original data.
```

```bash
arsenal ctf xor --bruteforce --hex --top 5 1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736
```

Exit: `0`; conflicting `--bruteforce`/`--key` flags exit `2`; empty or
oversized key, out-of-range `--top`, or empty/malformed input exits `1`.

### `arsenal ctf jwt`

Decode and inspect a JWT offline without verifying cryptographic signatures or
fetching remote `jku`/`x5u` URLs. Formats numeric `iat`, `nbf`, and `exp`
claims in UTC and flags common weaknesses (`alg: none`, missing `exp`, empty
signature, `alg`/signature mismatches, unusual headers).

| Option | Description |
| ------ | ----------- |
| `--input FILE` | Read the JWT from FILE instead of stdin. |
| `TOKEN` | JWT string to inspect (stdin when omitted). |

```bash
arsenal ctf jwt --input token.jwt
```

Exit: `0`; providing both `TOKEN` and `--input` exits `2`; empty or malformed
JWTs exit `1`.

---

## Filesystem inspection (`fs`)

### `arsenal fs info PATHS ...`

Show metadata for files and directories: type, size, mode, owner, group,
`mtime`/`atime`/`ctime`, inode, link count, and, for symlinks, the target.
Symlinks are reported without following them.

```text
$ arsenal fs info sample.txt
sample.txt
  type      file
  size      24B
  mode      0o644
  owner     user
  group     user
  modified  2026-01-01T00:00:00+00:00
  ...
```

Exit: `0` when every path was readable, `1` when any path failed.

### `arsenal fs type PATHS ...`

Inspect a small, well-known signature table plus a printable-UTF-8 heuristic.
Unknown content is reported as unknown, never guessed.

```text
$ arsenal fs type sample.bin
Path        Size  Detected    MIME
----------  ----  ----------  ------------------------
sample.bin  60B   ELF binary  application/x-executable
```

Exit: `0` when every path was readable, `1` otherwise.

### `arsenal fs tree PATH`

Enumerate a directory tree within explicit limits. Symlinks are never
followed.

| Option | Description |
| ------ | ----------- |
| `--max-depth N` | Maximum directory depth (default 10). |
| `--max-entries N` | Maximum entries to visit (default 10000). |

Per-entry permission errors and broken symlinks are recorded in the payload
under `errors` and do not abort the walk.

Exit: **`0` even when the root path is missing or unreadable** (the error is
recorded in the payload). See *Release decisions* below.

### `arsenal fs timeline PATH`

Walk a directory without following symlinks and list entries whose `mtime` or
`ctime` falls within `--since`, sorted newest-first.

| Option | Description |
| ------ | ----------- |
| `--since DURATION` | Time window such as `30m`, `24h`, or `7d` (default `24h`). |
| `--sort {mtime,ctime}` | Timestamp field to filter and sort by (default `mtime`). |
| `--max-depth N` | Maximum directory depth (default `10`, max `50`). |
| `--max-entries N` | Maximum entries to visit (default `10000`, max `100000`). |

```bash
arsenal fs timeline ./workspace --since 24h --sort mtime
```

Exit: `0`; invalid `--since`/`--sort` exits `2`; missing, symlink, or
non-directory targets exit `1`.

---

## Forensics and reverse engineering (`forensics`)

### `arsenal forensics hexdump PATH`

Dump file bytes with an offset and a length limit.

| Option | Description |
| ------ | ----------- |
| `--offset N` | Byte offset to start at (default 0). |
| `--length N` | Maximum bytes to dump (default 4096, max 1 MiB). |

Offsets past the end of the file yield an empty dump with an explicit note
rather than an error.

```text
$ arsenal forensics hexdump sample.txt --length 32
00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 0a 73 65 63 6f  |hello world.seco|
00000010  6e 64 20 6c 69 6e 65 0a                            |nd line.|
```

Exit: `0`; an unreadable file or an out-of-range `--length` exits `1`.

### `arsenal forensics strings PATH`

Extract printable strings. Uses a chunked scan so large files never load
fully into memory.

| Option | Description |
| ------ | ----------- |
| `--min-length N` | Minimum string length (default 4). |
| `--max-strings N` | Maximum strings to report (default and maximum 1000). |

```text
$ arsenal forensics strings sample.bin --min-length 4
8   rest of bytes here for entropy and strings
```

Exit: `0`; an unreadable file or out-of-range option exits `1`.

### `arsenal forensics entropy PATHS ...`

Estimate byte entropy as a heuristic indicator (bits per byte).

```text
$ arsenal forensics entropy sample.bin
Path        Size  Entropy  Assessment
----------  ----  -------  -----------------------------------
sample.bin  60B   4.290    low (likely uncompressed or text)
Heuristic indicator only; high entropy does not prove encryption or malware, and low entropy does not prove safety.
```

Exit: `0`; an unreadable file exits `1`.

### `arsenal forensics meta FILE`

Read-only, bounded metadata inspection for PNG (`tEXt`, `zTXt`, `iTXt`), JPEG
(`COM`, basic `APP1`/EXIF ASCII tags), and PDF (`/Title`, `/Author`, `/Creator`,
`/Producer`, `/CreationDate`, `/ModDate` Info dictionary fields) using only
the Python standard library.

```bash
arsenal forensics meta image.png
```

Exit: `0` (unsupported or partially corrupt files are reported cleanly in the
payload); missing, unreadable, or directory paths exit `1`.

---

## Everyday Linux utilities (`linux`)

### `arsenal linux sysinfo`

Hostname, OS/kernel, machine architecture, Python version, and uptime.
Unavailable platform details render as `unavailable`/`null`.

```text
$ arsenal linux sysinfo
hostname        host
os              Linux 6.x #1 SMP ...
machine         x86_64
python version  3.12.4
uptime          1:06:11
```

Exit: `0`.

### `arsenal linux disk`

Report device-backed filesystem usage from `/proc/self/mounts`.

| Option | Description |
| ------ | ----------- |
| `--all` | Include non-device mounts such as tmpfs and pseudo filesystems. |
| `--mount PATH` | Also report usage for the given mount point (repeatable). |

A mount that cannot be read is reported with its error, never silently
omitted. On non-Linux systems only the root of the current volume is reported.

Exit: `0`.

### `arsenal linux listening`

List locally listening TCP and UDP sockets via iproute2 `ss -tulnp` (fixed
argument list, no shell, no privileges). Process details are `unavailable`
when `ss` cannot attribute a socket (for example, sockets owned by other
users).

Missing `ss`, a failed execution, and a timeout are reported as `ok: false`
with a reason and a non-zero exit code — never as "no sockets listening".

Exit: `0` when collection succeeds (even if the list is empty), `1` when
collection fails.

### `arsenal linux perms`

Run bounded, read-only local privilege-escalation hygiene checks via `os.lstat`
without following symlinks: world-writable `$PATH` directories, SUID/SGID
binaries under bounded roots, and world-writable `/etc/cron*` or
`/etc/systemd/system` entries when present.

| Option | Description |
| ------ | ----------- |
| `--path DIR` | Directory to check instead of `$PATH` (repeatable). |
| `--roots PATH ...` | Root directories to scan for SUID/SGID binaries (defaults to `/usr/local/bin`, `/usr/local/sbin`, `/opt`). |
| `--max-depth N` | Maximum directory depth (default `4`, max `20`). |
| `--max-entries N` | Maximum entries per check group (default `5000`, max `50000`). |

```bash
arsenal linux perms --format json
```

Exit: `0` (per-path permission errors are recorded in `errors`); invalid
limits exit `2`. Can also be enabled in `arsenal assess` via `--perms`.

---

## Archive inspection (`archive`)

### `arsenal archive inspect PATH`

Metadata-only inspection of a ZIP or TAR archive (including gzip/bzip2/xz
TAR). Entries are never extracted, executed, decompressed to disk, or
followed.

| Option | Description |
| ------ | ----------- |
| `--max-entries N` | Stop listing after N entries (default 10000). |
| `--max-total-size BYTES` | Stop listing after total declared size exceeds BYTES (default 2 GiB). |
| `--max-entry-size BYTES` | Flag entries whose declared size exceeds BYTES (default 1 GiB). |
| `--recursive` | Inspect nested ZIP and TAR archives found inside entries. |
| `--max-depth N` | Maximum nested archive depth (default 2, max 5). |
| `--max-nested-archives N` | Maximum nested archives inspected (default 100). |

Reported indicators include `absolute-path`, `path-traversal`,
`windows-traversal`, `link-entry`, `link-target-escape`, `duplicate-name`,
`entry-size-limit`, `total-size-limit`, `high-compression-ratio`, and
`nested-archive-invalid`. Indicators are observations, not proof of malicious
intent.

```text
$ arsenal archive inspect a.zip
Archive: a.zip
format               zip
entries              2 (2 files, 0 dirs, 0 links, 0 special)
Suspicious indicators
  path-traversal: ../etc/passwd (entry name contains '..' components)
...
```

Exit: `0` on a successful inspection; an unreadable or unrecognized archive
exits `1`.

See *Release decisions* below for ZIP symlink handling.

---

## Secret detection (`secrets`)

### `arsenal secrets scan [TARGET]`

Scan a file, directory, or Git diff additions for likely secrets. Findings are
redacted in both terminal and JSON output.

Provide either a `TARGET` path, `--staged` (staged additions via
`git diff --cached`), or `--diff REF` (additions against a Git ref or range).

| Option | Description |
| ------ | ----------- |
| `--staged` | Scan staged Git additions (`git diff --cached --unified=0 --no-color`). |
| `--diff REF` | Scan additions against a Git ref or range (`git diff --unified=0 --no-color REF`). |
| `--exclude PATTERN` | Skip directories or diff paths whose name or fnmatch pattern matches (repeatable). |
| `--max-size BYTES` | Skip files larger than BYTES (default 1 MiB). |
| `--max-results N` | Stop after N findings (default 200). |
| `--min-severity LEVEL` | Report only findings at or above `low`/`medium`/`high`/`critical` (default `low`). |
| `--fail-on LEVEL` | Exit `5` when a finding is at or above LEVEL; `none` never fails (default `high`). |
| `--baseline FILE` | Compare against a baseline; only new, non-allowlisted findings are reported and drive the exit code. |
| `--update-baseline FILE` | Write current findings to a baseline file (atomic write) and report them normally. |
| `--allowlist FILE` | Suppress matching findings using a versioned allowlist; suppressed findings stay visible as suppressed. |

```text
$ arsenal secrets scan creds.py
creds.py:1  high  aws-access-key  (confirmed)
    AWS access key ID
    aws = "<redacted>"

files scanned: 1, detected: 1 (new 1, known 0, allowlisted 0)
shown 1 (confirmed 1, candidates 0)
Scan completed. Absence of findings does not prove that a file is free of secrets.
```

```bash
arsenal secrets scan --staged
arsenal secrets scan --diff main..HEAD --fail-on high
arsenal secrets scan ./src --format sarif
```

Exit: `0`, or `5` when a reported finding is at or above `--fail-on`.
Conflicting or missing target/Git flags exit `2`. Malformed baseline/allowlist
documents, unreadable targets, and Git diff failures exit `1`.

### `arsenal secrets install-hook`

Install, update, or uninstall a local Git `pre-commit` hook that runs
`arsenal secrets scan --staged`. Resolves the repository hooks directory via
`git rev-parse --git-path hooks`.

| Option | Description |
| ------ | ----------- |
| `--force` | Overwrite an existing non-Arsenal `pre-commit` hook. |
| `--dry-run` | Report the planned hook path and action without modifying files. |
| `--uninstall` | Remove the Arsenal `pre-commit` hook if the Arsenal marker is present. |

```bash
arsenal secrets install-hook --dry-run
arsenal secrets install-hook
arsenal secrets install-hook --uninstall
```

Exit: `0` on success (including idempotent no-ops), `2` for conflicting flags
(`--force` with `--uninstall`), and `1` when outside a Git repository, `git` is
unavailable, or refusing to overwrite/remove a non-Arsenal hook.

---

## HTTP security analysis (`http`)

### `arsenal http security URL`

Analyze HTTP response security headers, cookies, information disclosure, and
redirect behavior. This command performs a real network request.

| Option | Description |
| ------ | ----------- |
| `--timeout SECONDS` | Per-request timeout (default 5, max 60). |
| `--max-redirects N` | Maximum redirects to follow (default 5, max 10). |
| `--max-size BYTES` | Maximum response body bytes to read (default 256 KiB, max 5 MiB). |
| `--follow-cross-host` | Explicitly authorize following redirects to another host (off by default). |

Same-host redirects are followed up to the limit; cross-host redirects are
**stopped** and reported unless `--follow-cross-host` is given. Non-HTTP(S)
redirect targets are stopped. An IP-literal URL is rejected during input
validation. Findings are labeled `definite` or `heuristic`.

```text
$ arsenal http security https://example.com/
Target: https://example.com/
status      200
scheme      https
redirects   0
assessment  high
...
```

Exit: `0` when the analysis completed (even if it reports findings), `2` for an
invalid option value or URL, `1` when the request could not be completed.

---

## TLS inspection (`tls`)

### `arsenal tls inspect HOSTNAME`

Inspect a TLS certificate and negotiated connection parameters. An IP address
is not accepted.

| Option | Description |
| ------ | ----------- |
| `--port PORT` | TLS port (default 443). |
| `--timeout SECONDS` | Connection timeout (default 5, max 60). |

Certificate verification uses the system trust store. A verification failure
is reported (terminal `verification  failed`; JSON `verified: false`) and the
certificate is still retrieved on a second, deliberately unverified handshake
so its details can be shown. Findings cover expired and expiring-soon
certificates, not-yet-valid certificates, hostname mismatch, an untrusted
chain, a weak negotiated TLS version, and a weak cipher.

```text
$ arsenal tls inspect example.com
Host: example.com:443
verification     verified
verify error     unavailable
hostname match   True
tls version      TLSv1.3
cipher           TLS_AES_256_GCM_SHA384
subject          CN=example.com
...
```

Exit: `0` when the handshake completed (verified or not), `1` when the
connection or DNS lookup failed.

---

## Local attack surface (`surface`)

### `arsenal surface scan`

Inventory locally observable network interfaces, addresses, routes, listeners,
and services. Reads only local sources (`/proc`, ioctls, `ss`, `systemctl`); it
sends no probes and modifies nothing. Linux-only.

| Option | Description |
| ------ | ----------- |
| `--timeout SECONDS` | Bound for helper subprocesses such as `systemctl` (default 10). |
| `--no-services` | Skip best-effort running-service enumeration. |

Risk findings are heuristic indicators derived from bind address, port, and
process attribution. A loopback-only listener yields no exposure finding; a
reported indicator is never proof of a vulnerability.

```text
$ arsenal surface scan
Local attack surface
hostname         host
platform         Linux
release          6.x.y
interfaces       3
routes           11
risk assessment  high
...
```

Exit: `0`.

---

## Release decisions

These behaviors are documented deliberately. They are established behavior,
verified by tests; changing them is out of scope for the documentation release.

### `fs tree`, `ctf identify`, and `assess` exit codes

- `arsenal fs tree PATH` exits `0` even when `PATH` is missing or unreadable.
  The failure is recorded in the payload's `errors`/`error_count`. `fs tree` is
  a best-effort walker whose contract is to report per-entry errors and never
  abort, so a tree with one unreadable subdirectory is still a successful walk.
  By contrast, `fs info` and `fs type` are single-object inspections and exit
  `1` when any path fails.
- `arsenal ctf identify --file PATH` exits `0` when a named file is missing or
  unreadable; the error is recorded on that file's entry. Identification is
  heuristic and partial by design.
- `arsenal assess` applies `--fail-on` (default `high`) to the merged findings
  only. A check that `failed`, was `unavailable`, or was `skipped` sets
  `complete: false` and is reported explicitly, but does not by itself produce
  a non-zero exit code. Inspect `complete` and `check_counts` when the
  difference between "no findings" and "not fully tested" matters.

These exit codes are intentional and covered by the test suite; they are
documented here rather than changed for consistency.

### Strict URL decoding

`arsenal ctf decode --scheme url` validates input strictly: any `%` not
followed by exactly two hexadecimal digits (`%zz`, a trailing `%`) is rejected
with an `InputError` and exit `1`, instead of being passed through literally.
This is a user-visible behavior change from earlier versions that used
`urllib.parse.unquote` semantics. It affects only the `ctf decode` command;
`arsenal recon` URL handling is unchanged.

### Archive inspection limitations

- Inspection is metadata-only: entry contents are never extracted to disk,
  executed, or followed. Nested inspection is limited to nested ZIP/TAR
  containers, sniffed from a bounded header read.
- TAR symlink and hard-link targets are read from the TAR link metadata. ZIP
  symlink targets are read from the entry body (bounded to 4096 bytes), because
  ZIP has no dedicated link-metadata field; a target that cannot be read is
  reported as unavailable rather than guessed.
- Compression-ratio and size indicators are declared-size heuristics and can be
  evaded by a crafted archive; they are indicators, not guarantees.
- Deeply nested or very large archives are bounded by `--max-depth`,
  `--max-nested-archives`, `--max-entries`, `--max-total-size`, and
  `--max-entry-size`; when a limit is reached the payload sets `truncated` and
  `limit_reached` rather than continuing.
