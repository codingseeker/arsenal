# Arsenal v1.0.0 release notes

Arsenal 1.0.0 is the first release that brings the whole toolkit together
behind one stable `arsenal` command: bug-bounty reconnaissance, CTF utilities,
filesystem and forensics helpers, secret detection, archive inspection,
HTTP/TLS analysis, a local attack-surface inventory, and a unified assessment.

This is a read-only, standard-library-only toolkit for **authorized** security
work. It does not exploit targets, brute-force credentials, execute supplied
files, or extract archives, and it does not claim to guarantee security or to
comprehensively detect vulnerabilities. Every finding is an observation.

## Significant capabilities

- **Unified assessment** (`assess`). Runs several checks in one pass and
  normalizes, deduplicates, and summarizes their findings on a shared
  `critical`–`info` severity scale. Findings are merged by a deterministic
  fingerprint over source, category, target, and location, so re-running a
  check or importing a saved result yields the same identifier instead of
  duplicates. Supports a `--fail-on` findings exit code and reports check
  status and completeness separately from findings.
- **Bug bounty reconnaissance** (`recon`). Scoped hostname normalization and
  classification, bounded DNS resolution, bounded HTTP probing, offline URL
  normalization/filtering/deduplication, offline URL and query analysis, HTTP
  header and cookie parsing with redaction, indicator extraction, and candidate
  extraction from local JavaScript. Network commands require an explicit
  `--scope` file and never contact out-of-scope targets.
- **CTF utilities** (`ctf`). base64/URL/hex encode and decode, string and file
  hashing with bounded streaming, heuristic hash/encoding/file-signature
  identification, and repeating-key XOR.
- **Filesystem and forensics** (`fs`, `forensics`). File/directory metadata,
  bounded tree traversal, signature detection, hexdump with offset/limit,
  chunked string extraction, and byte-entropy estimation.
- **Everyday Linux utilities** (`linux`). Host/kernel/uptime summary, mount
  usage reporting, and listening-socket listing via `ss`.
- **Secret detection** (`secrets scan`). Pattern- and entropy-based scanning
  with severity filtering, a findings exit code, baseline comparison, a
  versioned allowlist, and output redaction.
- **Archive inspection** (`archive inspect`). Metadata-only inspection of ZIP
  and TAR archives, including nested ZIP/TAR containers, with indicators for
  traversal, absolute paths, links, duplicates, size limits, and high
  compression ratios.
- **HTTP and TLS analysis** (`http security`, `tls inspect`). Response security
  headers, cookies, disclosure, and redirect behavior; certificate and
  negotiated-parameter inspection with explicit verification status.
- **Local attack surface** (`surface scan`). Local interfaces, addresses,
  routes, listeners, and best-effort services, with heuristic exposure
  indicators.
- **Consistent output and errors.** `terminal`, `plain`, and `json` output for
  every command; optional TOML configuration; documented exit codes; and
  collection functions that report `ok: false` with a reason instead of hiding
  failures.

## User-visible behavior changes

- **Secret scanning reports every occurrence.** A line or file that contains
  more than one match for the same rule now reports each match, and every
  reported snippet is redacted. Previously a second match on the same line
  could be missed or could leave an unredacted secret in the snippet.
- **ZIP symlink targets are inspected.** `archive inspect` now reads a bounded
  ZIP symlink entry body to recover the link target and flags a
  `link-target-escape` indicator when the target resolves outside the archive.
  ZIP archives with symlink entries (previously only described as `link-entry`)
  may now show an additional indicator.
- **Symlinks are no longer misreported as risky permissions.** The assessment's
  filesystem check no longer raises world-writable/setuid/setgid findings for
  symbolic links (whose permission bits are not meaningful); it treats them as
  link entries. This removes a false positive from `assess --fs`.
- **Unavailable listening-socket collection is reported, not fatal.** When
  `linux listening` cannot run `ss` because of an OS-level error, it now returns
  a structured `ok: false` payload with a reason and a non-zero exit code
  instead of an unhandled error.
- **Strict URL decoding.** `arsenal ctf decode --scheme url` now rejects any `%`
  that is not followed by exactly two hexadecimal digits (for example `%zz` or
  a trailing `%`) with an `InputError` and exit `1`. Earlier versions used
  `urllib.parse.unquote` semantics and passed malformed escapes through
  literally. This affects only `ctf decode`; `recon` URL handling is unchanged.

## Documented release decisions

These behaviors are established and covered by tests. They are documented here
rather than changed for consistency.

- **`fs tree` exits `0` on a missing or unreadable root.** It is a best-effort
  walker whose contract is to record per-entry errors (in the payload's
  `errors`/`error_count`) and never abort, so a tree with one unreadable
  subdirectory is still a successful walk. `fs info` and `fs type`, which
  inspect single objects, exit `1` when a path fails.
- **`ctf identify` exits `0` when a named `--file` is missing or unreadable.**
  The error is recorded on that file's entry; identification is heuristic and
  partial by design.
- **`assess` applies `--fail-on` to merged findings only.** A check that
  failed, was unavailable, or was skipped sets `complete: false` and is reported
  explicitly, but does not by itself produce a non-zero exit code. Inspect
  `complete` and `check_counts` when the difference between "no findings" and
  "not fully tested" matters.

See [`docs/cli.md`](cli.md#release-decisions) for the full statement of each.

## Known limitations

- `recon subdomains` is planned and not registered as a command; invoking it is
  a usage error (exit `2`). The reserved "not implemented" exit code (`4`) is
  defined but not reached by the current CLI.
- `recon js` and `recon indicators` return pattern-matched candidates, not
  verified endpoints or complete inventories.
- `secrets scan` is heuristic; the absence of findings does not prove a file is
  free of secrets.
- `archive inspect` is metadata-only. Compression-ratio and size indicators use
  declared sizes and can be evaded by a crafted archive. TAR link targets come
  from TAR link metadata; ZIP symlink targets come from a bounded (4096-byte)
  entry-body read and are reported as unavailable when they cannot be read.
  Deep or large archives are bounded by `--max-depth`, `--max-nested-archives`,
  `--max-entries`, `--max-total-size`, and `--max-entry-size`; reaching a limit
  sets `truncated`/`limit_reached` rather than continuing.
- `http security` and `tls inspect` depend on live server behavior and network
  conditions. `tls inspect` reports `verified: false` with a reason and still
  shows the certificate; a missing HTTP header is an observation, not proof of a
  vulnerability.
- `surface scan` risk output is heuristic, derived from bind address, port, and
  process attribution only.
- `linux` and `surface` platform reads are Linux-oriented; some fields are
  `unavailable`/`null` when a source is missing.
- No plugin architecture, web framework, database, or container support.

## Verification

The v1.0.0 tree passes `scripts/check.sh`: a `compileall` syntax check, the
packaging-metadata assertions (version pinned to `1.0.0`), and the full
`unittest` suite. The suite is offline and requires no root privileges.
