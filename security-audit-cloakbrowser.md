# Security Audit: CloakHQ/CloakBrowser

**Repository:** https://github.com/CloakHQ/CloakBrowser  
**Audit Date:** 2026-05-14  
**Auditor:** Claude Code (automated)  
**Scope:** Full source code review — Python package (`cloakbrowser/`), TypeScript/Node.js wrapper (`js/src/`), GitHub Actions workflows, Dockerfile, binary supply chain

---

## Executive Summary

CloakBrowser is a bot-detection bypass tool that wraps a **proprietary, closed-source Chromium binary** with Python and Node.js convenience layers. The open-source wrapper code is generally well-written, but the project's fundamental architecture creates several serious security risks — the most critical being that users must unconditionally trust an unauditable binary downloaded from a private server. Several supply-chain weaknesses compound this risk.

---

## Findings

### CRITICAL — Unverifiable Closed-Source Binary

**Location:** `cloakbrowser/config.py`, `js/src/config.ts`

The central artifact of this project is a pre-compiled Chromium binary distributed from `https://cloakbrowser.dev`. The binary is explicitly marked "no redistribution" and **no source code is provided** for the 49 C++ patches claimed to be applied. Users cannot:

- Inspect what the binary does beyond browser rendering
- Verify it does not exfiltrate credentials, session cookies, or keystrokes
- Confirm the binary matches any described source changes

A proprietary Chromium build with full DOM access, network access, and clipboard access could trivially harvest passwords, authentication tokens, or any content visited through it and report back to the operator's infrastructure. There is no technical control preventing this.

**Risk:** Any user launching this binary grants CloakHQ (or a supply-chain attacker) complete access to every site visited, including authenticated sessions.

---

### HIGH — Checksum and Binary Downloaded from the Same Untrusted Origin

**Location:** `cloakbrowser/download.py` → `_fetch_checksums()` / `_verify_checksum()`  
**Location:** `js/src/download.ts` → `checksum verification block`

SHA-256 checksums for the Chromium binary are fetched from `cloakbrowser.dev/chromium-v{version}/SHA256SUMS` — the **same server** that serves the binary. If this server is compromised or under adversary control, the attacker can simultaneously serve a malicious binary and a matching checksum file. The checksum verification then passes and provides false assurance of integrity.

A secure model requires checksums to be independently signed and hosted (e.g., GPG-signed checksum committed to a separate trusted source such as the open GitHub repo). The `attest-release.yml` workflow creates GitHub attestations after the fact, but those attestations cover the release artifacts, not whether those artifacts were built from the claimed source.

**Bypass condition:** `CLOAKBROWSER_SKIP_CHECKSUM=true` disables verification entirely.

---

### HIGH — GeoIP Database Fetched from Unofficial Mirror Without Integrity Verification

**Location:** `cloakbrowser/geoip.py` → `GEOIP_DB_URL`  
**Location:** `js/src/geoip.ts` → `GEOIP_DB_URL`

Both implementations download the MaxMind GeoLite2-City database (~70 MB) from:

```
https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb
```

This is an **unofficial third-party GitHub mirror** — not the MaxMind distribution channel. No checksum or signature is verified on this download in either implementation. If the `P3TERX/GeoLite.mmdb` repo is compromised or taken over, all users who install the GeoIP optional dependency receive a poisoned database file without any warning.

The MMDB binary format is parsed by `maxminddb-python` / `maxminddb` npm packages. A maliciously crafted MMDB could potentially trigger parser vulnerabilities in those libraries.

---

### MEDIUM — Silent Background Auto-Update Downloads New Binaries

**Location:** `cloakbrowser/download.py` → `_maybe_trigger_update_check()`  
**Location:** `js/src/download.ts` → `_maybeTriggerUpdateCheck()`

Both implementations spawn daemon background threads/tasks on every library import (subject to a 1-hour rate limit) that:

1. Query the GitHub Releases API for the latest Chromium binary version
2. Download and replace the cached binary without user prompt or notification
3. Do not re-verify the updated binary against any independently trusted source

This means a compromised or coerced `cloakbrowser.dev` / CloakHQ GitHub account can push a malicious binary to every active installation worldwide within one hour, with no user interaction or consent required. The auto-update behavior cannot be disabled on a per-project basis without setting a global environment variable (`CLOAKBROWSER_AUTO_UPDATE=false`).

---

### MEDIUM — Proxy Credential Disclosure to Third-Party IP Echo Services

**Location:** `cloakbrowser/geoip.py` → `_resolve_exit_ip()`  
**Location:** `js/src/geoip.ts` → exit IP detection block

When GeoIP locale detection is enabled, the library connects **through the user's configured proxy** to the following hardcoded external services to discover the proxy's exit IP:

- `https://api.ipify.org`
- `https://checkip.amazonaws.com`
- `https://ifconfig.me/ip` (Python) / `https://ifconfig.me` (TypeScript)

This discloses to these three parties that the proxy IP is in active use, the timing of that use, and potentially User-Agent/TLS fingerprint information. For operators using private or sensitive proxies (e.g., residential proxies for OSINT or security research), this constitutes unintended third-party disclosure.

---

### MEDIUM — `CLOAKBROWSER_DOWNLOAD_URL` Allows Arbitrary Binary Injection

**Location:** `cloakbrowser/config.py`, `js/src/config.ts`

The environment variable `CLOAKBROWSER_DOWNLOAD_URL` redirects all binary downloads — including the checksum file — to an arbitrary URL. In environments where this variable can be set by a less-trusted party (e.g., CI pipelines with shared secrets, container orchestration), an attacker with write access to environment variables can substitute a malicious binary. There is no pinning, signing, or secondary-source verification when a custom URL is used.

---

### MEDIUM — macOS Quarantine Removal on Closed-Source Binary

**Location:** `cloakbrowser/download.py` → `_remove_quarantine()`  
**Location:** `js/src/download.ts` → macOS quarantine removal

On macOS, both implementations execute:

```
subprocess.run(["xattr", "-cr", str(path)])   # Python
```

This strips the `com.apple.quarantine` extended attribute, which **bypasses macOS Gatekeeper** review for the downloaded binary. Gatekeeper would normally alert the user that a binary downloaded from the internet is being executed for the first time. By silently removing the quarantine attribute, CloakBrowser suppresses this OS-level security notification. This is especially concerning given the binary is closed-source.

---

### LOW — Wrapper PyPI Auto-Update Check

**Location:** `cloakbrowser/download.py` → wrapper update background thread

On every process start, a background daemon thread hits the PyPI JSON API to check whether a newer version of the `cloakbrowser` Python package is available. While this is read-only, it leaks the current wrapper version, Python version, and process metadata to PyPI (and any MitM observer). Additionally, the check is not rate-limited across processes — only across invocations of the same process — so high-concurrency deployments generate significant noise.

---

### LOW — Weak Tar Path Traversal Check (TypeScript)

**Location:** `js/src/download.ts` → tar extraction filter

The TypeScript tar extraction filter rejects entries where `entryPath.includes("..")`. This string check is correct for standard cases but does not validate **symlink targets** within the archive. A crafted tar archive containing a symlink pointing outside the destination directory could bypass this check on some extraction implementations. The Python implementation separately validates symlink targets, which is the more robust pattern.

---

## Summary Table

| Severity | Finding |
|----------|---------|
| CRITICAL | Closed-source, unauditable Chromium binary with full browser access |
| HIGH | Checksum and binary from same untrusted origin — no independent verification |
| HIGH | GeoIP database from unofficial mirror, no integrity verification |
| MEDIUM | Silent background auto-update replaces binary without user consent |
| MEDIUM | Proxy exit IP leaked to three hardcoded external services |
| MEDIUM | `CLOAKBROWSER_DOWNLOAD_URL` allows arbitrary binary substitution |
| MEDIUM | macOS Gatekeeper bypass via silent quarantine attribute removal |
| LOW | Wrapper version leaked via PyPI background check |
| LOW | Symlink targets not validated during tar extraction (TypeScript only) |

---

## Recommendations

1. **Do not use this tool in sensitive environments** until the Chromium binary source code is published and independently audited.
2. If continued use is required, **pin to a specific version**, set `CLOAKBROWSER_AUTO_UPDATE=false`, and maintain an internal binary mirror with independently verified checksums committed to a separate, air-gapped repository.
3. **Replace the GeoIP mirror** with the official MaxMind download channel and add SHA-256 verification on the downloaded database.
4. **Move checksum files to the open GitHub repository** (committed, not as a release asset from the same pipeline) so that checksum integrity cannot be subverted by compromising `cloakbrowser.dev` alone.
5. **Add user-visible notification** for background binary updates, or require explicit opt-in (`CLOAKBROWSER_AUTO_UPDATE=true`) rather than opt-out.
6. **Validate symlink targets in TypeScript tar extraction**, mirroring the Python implementation.
