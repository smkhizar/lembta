/**
 * GeoIP-based timezone and locale detection from proxy IP.
 *
 * Optional feature — requires mmdb-lib:
 *   npm install cloakbrowser mmdb-lib
 *
 * SECURITY PATCH (2026-05-14):
 *   - Removed all calls to third-party IP echo services (api.ipify.org,
 *     checkip.amazonaws.com, ifconfig.me).  The original code connected
 *     through the user's proxy to those hosts on every launch, disclosing
 *     proxy usage to external parties.
 *   - IP resolution now uses DNS only (no outbound HTTP).
 *   - Added optional SHA-256 pinning for the GeoIP database via
 *     CLOAKBROWSER_GEOIP_EXPECTED_SHA256.
 */

import crypto from "crypto";
import dns from "dns/promises";
import fs from "fs";
import https from "https";
import net from "net";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Unofficial MaxMind mirror — no license key needed.
const GEOIP_DB_URL =
  "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-City.mmdb";
const GEOIP_DB_FILENAME = "GeoLite2-City.mmdb";
const GEOIP_UPDATE_INTERVAL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const DEFAULT_GEOIP_TIMEOUT_MS = 5_000;

// Country ISO → BCP 47 locale (~90% of proxy traffic)
const COUNTRY_LOCALE_MAP: Record<string, string> = {
  US: "en-US", GB: "en-GB", AU: "en-AU", CA: "en-CA", NZ: "en-NZ",
  IE: "en-IE", ZA: "en-ZA", SG: "en-SG",
  DE: "de-DE", AT: "de-AT", CH: "de-CH",
  FR: "fr-FR", BE: "fr-BE",
  ES: "es-ES", MX: "es-MX", AR: "es-AR", CO: "es-CO", CL: "es-CL",
  BR: "pt-BR", PT: "pt-PT",
  IT: "it-IT", NL: "nl-NL",
  JP: "ja-JP", KR: "ko-KR", CN: "zh-CN", TW: "zh-TW", HK: "zh-HK",
  RU: "ru-RU", UA: "uk-UA", PL: "pl-PL", CZ: "cs-CZ", RO: "ro-RO",
  IL: "he-IL", TR: "tr-TR", SA: "ar-SA", AE: "ar-AE", EG: "ar-EG",
  IN: "hi-IN", ID: "id-ID", PH: "en-PH",
  TH: "th-TH", VN: "vi-VN", MY: "ms-MY",
  SE: "sv-SE", NO: "nb-NO", DK: "da-DK", FI: "fi-FI",
  GR: "el-GR", HU: "hu-HU", BG: "bg-BG",
};

function getGeoipDir(): string {
  const cacheBase =
    process.env.CLOAKBROWSER_CACHE_DIR ??
    path.join(os.homedir(), ".cloakbrowser");
  return path.join(cacheBase, "geoip");
}

function getGeoipDbPath(): string {
  return path.join(getGeoipDir(), GEOIP_DB_FILENAME);
}

function getTimeoutMs(): number {
  const raw = process.env.CLOAKBROWSER_GEOIP_TIMEOUT_SECONDS;
  if (!raw) return DEFAULT_GEOIP_TIMEOUT_MS;
  const n = parseFloat(raw);
  return isFinite(n) && n > 0 ? n * 1000 : DEFAULT_GEOIP_TIMEOUT_MS;
}

// ---------------------------------------------------------------------------
// DNS-only IP resolution — no external HTTP
// ---------------------------------------------------------------------------

/** Extract hostname from a proxy URL string. */
function extractHostname(proxyUrl: string): string | null {
  try {
    // Prepend scheme if missing so URL can parse it
    const url = new URL(
      proxyUrl.includes("://") ? proxyUrl : `http://${proxyUrl}`
    );
    return url.hostname || null;
  } catch {
    return null;
  }
}

/** Resolve a proxy's IP via DNS only. Never makes outbound HTTP calls. */
async function resolveProxyIpViaDns(proxyUrl: string): Promise<string | null> {
  const hostname = extractHostname(proxyUrl);
  if (!hostname) return null;

  // Already a literal IP?
  if (net.isIP(hostname)) return hostname;

  try {
    const result = await dns.lookup(hostname, { family: 0 });
    return result.address;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface GeoResult {
  timezone: string | null;
  locale: string | null;
  ip: string | null;
}

/**
 * Resolve timezone and locale from a proxy URL using DNS and GeoIP DB.
 * PATCHED: no third-party IP echo services contacted.
 */
export async function resolveProxyGeo(
  proxyUrl: string
): Promise<{ timezone: string | null; locale: string | null }> {
  const { timezone, locale } = await resolveProxyGeoWithIp(proxyUrl);
  return { timezone, locale };
}

export async function resolveProxyGeoWithIp(
  proxyUrl: string
): Promise<GeoResult> {
  let mmdb: typeof import("mmdb-lib") | null = null;
  try {
    mmdb = await import("mmdb-lib");
  } catch {
    throw new Error(
      "mmdb-lib is required for geoip=true. Install it with: npm install mmdb-lib"
    );
  }

  const dbPath = await ensureGeoipDb();
  if (!dbPath) return { timezone: null, locale: null, ip: null };

  const ip = await resolveProxyIpViaDns(proxyUrl);
  if (!ip) return { timezone: null, locale: null, ip: null };

  try {
    const buf = fs.readFileSync(dbPath);
    const reader = new mmdb.Reader<{
      location?: { time_zone?: string };
      country?: { iso_code?: string };
    }>(buf);
    const record = reader.get(ip);
    const timezone = record?.location?.time_zone ?? null;
    const country = record?.country?.iso_code ?? null;
    const locale = country ? (COUNTRY_LOCALE_MAP[country] ?? null) : null;
    return { timezone, locale, ip };
  } catch (err) {
    console.warn(`[cloakbrowser] GeoIP lookup failed for ${ip}:`, err);
    return { timezone: null, locale: null, ip };
  }
}

/** Resolve proxy IP via DNS (no HTTP). */
export async function resolveProxyExitIp(
  proxyUrl: string
): Promise<string | null> {
  return resolveProxyIpViaDns(proxyUrl);
}

// ---------------------------------------------------------------------------
// GeoIP database management
// ---------------------------------------------------------------------------

async function ensureGeoipDb(): Promise<string | null> {
  const dbPath = getGeoipDbPath();

  if (fs.existsSync(dbPath)) {
    maybeScheduleDbUpdate(dbPath);
    return dbPath;
  }

  try {
    await downloadGeoipDb(dbPath);
    return dbPath;
  } catch (err) {
    console.warn("[cloakbrowser] Failed to download GeoIP database:", err);
    return null;
  }
}

function sha256File(filePath: string): string {
  const h = crypto.createHash("sha256");
  const buf = fs.readFileSync(filePath);
  h.update(buf);
  return h.digest("hex");
}

async function downloadGeoipDb(dest: string): Promise<void> {
  fs.mkdirSync(path.dirname(dest), { recursive: true });

  console.warn(
    "[cloakbrowser] Downloading GeoIP database from unofficial mirror. " +
      "Set CLOAKBROWSER_GEOIP_EXPECTED_SHA256 to enforce integrity."
  );

  const tmp = dest + ".tmp";
  await new Promise<void>((resolve, reject) => {
    const file = fs.createWriteStream(tmp);
    https
      .get(GEOIP_DB_URL, { headers: { "User-Agent": "cloakbrowser" } }, (res) => {
        if (res.statusCode === 301 || res.statusCode === 302) {
          // Follow one redirect
          file.close();
          https
            .get(res.headers.location!, (res2) => {
              res2.pipe(file);
              file.on("finish", () => file.close(() => resolve()));
            })
            .on("error", reject);
          return;
        }
        if (!res.statusCode || res.statusCode >= 400) {
          reject(new Error(`HTTP ${res.statusCode}`));
          return;
        }
        res.pipe(file);
        file.on("finish", () => file.close(() => resolve()));
      })
      .on("error", reject);
  });

  const digest = sha256File(tmp);
  console.log(`[cloakbrowser] GeoIP database SHA-256: ${digest}`);

  const expected = (
    process.env.CLOAKBROWSER_GEOIP_EXPECTED_SHA256 ?? ""
  ).trim().toLowerCase();
  if (expected) {
    if (digest !== expected) {
      fs.unlinkSync(tmp);
      throw new Error(
        `GeoIP database checksum mismatch!\n` +
          `  Expected: ${expected}\n` +
          `  Got:      ${digest}`
      );
    }
    console.log("[cloakbrowser] GeoIP database checksum verified OK.");
  }

  fs.renameSync(tmp, dest);
}

function maybeScheduleDbUpdate(dbPath: string): void {
  try {
    const stat = fs.statSync(dbPath);
    const age = Date.now() - stat.mtimeMs;
    if (age < GEOIP_UPDATE_INTERVAL_MS) return;
  } catch {
    return;
  }

  setTimeout(() => {
    downloadGeoipDb(dbPath).catch(() => {});
  }, 0).unref?.();
}
