# CloakBrowser Security Patches

Drop-in replacements for the two highest-impact patchable issues found in the
[CloakBrowser security audit](../security-audit-cloakbrowser.md).

## What is patched

| File | Change |
|------|--------|
| `geoip.py` | Removes calls to `api.ipify.org`, `checkip.amazonaws.com`, `ifconfig.me`. Uses DNS-only IP resolution. Adds optional SHA-256 pinning for the GeoIP database. |
| `download.py` | Makes auto-update **opt-in** (`CLOAKBROWSER_AUTO_UPDATE=true`) instead of opt-out. Prevents silent background binary replacement. |
| `geoip.ts` | Same as `geoip.py` but for the Node.js wrapper. |
| `apply_patches.sh` | Installs the patches into your existing `cloakbrowser` Python/npm installation. |

## What cannot be patched

> **The Chromium binary is closed-source.** No source-level fix can be applied
> to the binary itself.  It has full DOM, network, and clipboard access and
> cannot be independently audited.  Do not enter credentials you cannot afford
> to lose into any site opened through CloakBrowser unless you fully trust
> CloakHQ.

## Quick start

```bash
# 1. Apply the patches
chmod +x patches/apply_patches.sh
./patches/apply_patches.sh

# 2. Load safe environment defaults before running your scripts
source .env.cloakbrowser

# 3. Use cloakbrowser normally — the patched files are now active
python your_job_scraper.py
```

## Manual installation (Python)

```bash
# Find where cloakbrowser is installed
CB_DIR=$(python3 -c "import cloakbrowser, os; print(os.path.dirname(cloakbrowser.__file__))")

# Back up originals
cp "$CB_DIR/geoip.py"    "$CB_DIR/geoip.py.orig"
cp "$CB_DIR/download.py" "$CB_DIR/download.py.orig"

# Copy patches
cp patches/geoip.py    "$CB_DIR/geoip.py"
cp patches/download.py "$CB_DIR/download.py"
```

## Environment variables (set in `.env.cloakbrowser`)

| Variable | Safe value | Effect |
|----------|-----------|--------|
| `CLOAKBROWSER_AUTO_UPDATE` | `false` | Prevent silent binary replacement |
| `CLOAKBROWSER_SKIP_CHECKSUM` | `false` | Always verify SHA-256 of downloaded binary |
| `CLOAKBROWSER_GEOIP_EXPECTED_SHA256` | `<sha256>` | Pin the GeoIP database to a known-good hash |

To find your GeoIP database hash after first run:
```bash
sha256sum ~/.cloakbrowser/geoip/GeoLite2-City.mmdb
```

## Re-applying after pip/npm upgrade

Patches are overwritten when you upgrade `cloakbrowser`.  Re-run
`apply_patches.sh` after each upgrade.
