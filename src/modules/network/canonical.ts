/**
 * Канонізація значень, які приходять із різних джерел у різних записах:
 * IP-адреси (IPv4, IPv6, IPv4-mapped), коди країн, версії TLS.
 * Модуль без залежностей — працює і на сервері, і в браузері.
 */

export type IpFamily = 4 | 6;

function parseIpv4(raw: string): number[] | null {
  const m = raw.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const parts = m.slice(1, 5).map(Number);
  return parts.every((p) => p >= 0 && p <= 255) ? parts : null;
}

/** Повертає 8 16-бітних груп або null. */
function parseIpv6(raw: string): number[] | null {
  let s = raw.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  if (!/^[0-9a-f:.]+$/.test(s)) return null;

  // Вбудований IPv4 у кінці (::ffff:1.2.3.4) → дві 16-бітні групи.
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    const v4 = parseIpv4(s.slice(lastColon + 1));
    if (!v4) return null;
    const g1 = ((v4[0] << 8) | v4[1]).toString(16);
    const g2 = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon + 1)}${g1}:${g2}`;
  }

  const dbl = s.split("::");
  if (dbl.length > 2) return null;
  const toGroups = (part: string): number[] | null => {
    if (part === "") return [];
    const groups = part.split(":");
    const out: number[] = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = toGroups(dbl[0] ?? "");
  const rest = dbl.length === 2 ? toGroups(dbl[1] ?? "") : [];
  if (!head || !rest) return null;

  const total = head.length + rest.length;
  if (dbl.length === 1) {
    return total === 8 ? head : null;
  }
  if (total > 7) return null;
  return [...head, ...new Array<number>(8 - total).fill(0), ...rest];
}

function formatIpv6(groups: number[]): string {
  // RFC 5952: найдовша послідовність нулів (≥2) стискається в "::".
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i += 1;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j += 1;
    if (j - i > bestLen && j - i >= 2) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart < 0) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

export interface CanonicalIp {
  ip: string;
  family: IpFamily;
}

/**
 * Канонічний запис IP: IPv4 у десятковому вигляді, IPv4-mapped IPv6 → IPv4,
 * IPv6 у стислому нижньому регістрі (RFC 5952). Невалідне значення → null.
 */
export function canonicalizeIp(raw: string | null | undefined): CanonicalIp | null {
  if (!raw) return null;
  let s = raw.trim();
  if (s.startsWith("[") && s.includes("]")) s = s.slice(1, s.indexOf("]"));
  if (!s) return null;

  const v4 = parseIpv4(s);
  if (v4) return { ip: v4.join("."), family: 4 };

  const v6 = parseIpv6(s);
  if (!v6) return null;
  // ::ffff:a.b.c.d
  if (v6.slice(0, 5).every((g) => g === 0) && v6[5] === 0xffff) {
    const a = v6[6] ?? 0;
    const b = v6[7] ?? 0;
    return {
      ip: [a >> 8, a & 0xff, b >> 8, b & 0xff].join("."),
      family: 4,
    };
  }
  return { ip: formatIpv6(v6), family: 6 };
}

export function isPrivateOrLoopbackIp(ip: string | null | undefined): boolean {
  if (!ip) return false;
  const canonical = canonicalizeIp(ip);
  const normalized = canonical ? canonical.ip : ip.trim().toLowerCase();

  if (
    normalized === "::1" ||
    normalized === "::" ||
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe80:")
  ) {
    return true;
  }

  const ipv4Match = normalized.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4Match) {
    return false;
  }

  const a = Number(ipv4Match[1]);
  const b = Number(ipv4Match[2]);
  if (a === 127 || a === 10 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function sameIp(a: string | null | undefined, b: string | null | undefined): boolean {
  const ca = canonicalizeIp(a);
  const cb = canonicalizeIp(b);
  return Boolean(ca && cb && ca.ip === cb.ip);
}

// ---------------------------------------------------------------------------
// Країни → ISO 3166-1 alpha-2
// ---------------------------------------------------------------------------

const COUNTRY_ALIASES: Record<string, string> = {
  uk: "GB",
  "great britain": "GB",
  england: "GB",
  "united states of america": "US",
  usa: "US",
  america: "US",
  russia: "RU",
  "russian federation": "RU",
  "czech republic": "CZ",
  turkey: "TR",
  "türkiye": "TR",
  turkiye: "TR",
  "south korea": "KR",
  "korea, republic of": "KR",
  "republic of korea": "KR",
  "north korea": "KP",
  "iran, islamic republic of": "IR",
  "viet nam": "VN",
  "moldova, republic of": "MD",
  "republic of moldova": "MD",
  "hong kong sar": "HK",
  "hong kong sar china": "HK",
  "macao sar china": "MO",
  "taiwan, province of china": "TW",
  holland: "NL",
  "the netherlands": "NL",
  "ivory coast": "CI",
  "côte d’ivoire": "CI",
  "cote d'ivoire": "CI",
  "syrian arab republic": "SY",
  "lao people's democratic republic": "LA",
  "bolivia, plurinational state of": "BO",
  "venezuela, bolivarian republic of": "VE",
  "tanzania, united republic of": "TZ",
  "united republic of tanzania": "TZ",
  "palestine, state of": "PS",
  "macedonia": "MK",
  "north macedonia": "MK",
  "swaziland": "SZ",
  "eswatini": "SZ",
  "burma": "MM",
  "cape verde": "CV",
  "kyiv": "UA",
};

let nameToCode: Map<string, string> | null = null;

function normalizeCountryKey(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/^the\s+/, "")
    .replace(/\s+/g, " ");
}

function buildNameMap(): Map<string, string> {
  const map = new Map<string, string>();
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  let names: Intl.DisplayNames | null = null;
  try {
    names = new Intl.DisplayNames(["en"], { type: "region" });
  } catch {
    names = null;
  }
  if (names) {
    for (const a of letters) {
      for (const b of letters) {
        const code = a + b;
        let label: string | undefined;
        try {
          label = names.of(code);
        } catch {
          label = undefined;
        }
        // Невідомі коди DisplayNames повертає як є.
        if (label && label !== code) {
          map.set(normalizeCountryKey(label), code);
        }
      }
    }
  }
  for (const [alias, code] of Object.entries(COUNTRY_ALIASES)) {
    map.set(normalizeCountryKey(alias), code);
  }
  return map;
}

/**
 * Зводить код або назву країни до ISO 3166-1 alpha-2 (UA, "Ukraine",
 * "ukraine" → "UA"). Невідоме значення → null ("географія невідома").
 */
export function toIsoCountryCode(value: string | null | undefined): string | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (/^[A-Za-z]{2}$/.test(trimmed)) {
    const code = trimmed.toUpperCase();
    return code === "UK" ? "GB" : code;
  }
  nameToCode ??= buildNameMap();
  return nameToCode.get(normalizeCountryKey(trimmed)) ?? null;
}

// ---------------------------------------------------------------------------
// TLS version
// ---------------------------------------------------------------------------

const TLS_CODES: Record<number, string> = {
  0x0300: "SSL 3.0",
  0x0301: "TLS 1.0",
  0x0302: "TLS 1.1",
  0x0303: "TLS 1.2",
  0x0304: "TLS 1.3",
};

/**
 * Нормалізує версію TLS з різних форматів: число 772, рядок "772",
 * "0x0304", "TLS 1.3", "TLSv1.3", "1.3", "13" → "TLS 1.3".
 */
export function normalizeTlsVersion(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "number" && Number.isFinite(value)) {
    return TLS_CODES[value] ?? null;
  }
  if (typeof value !== "string") return null;
  const s = value.trim().toLowerCase();
  if (!s) return null;

  if (/^0x[0-9a-f]{3,4}$/.test(s)) return TLS_CODES[parseInt(s, 16)] ?? null;
  if (/^\d{3,4}$/.test(s)) return TLS_CODES[Number(s)] ?? null;

  const m = s.match(/^(?:tls\s*v?|tlsv)?\s*1[._]?([0-3])$/);
  if (m) return `TLS 1.${m[1]}`;
  if (/^1[0-3]$/.test(s)) return `TLS 1.${s[1]}`;
  if (/^ssl\s*v?3(\.0)?$/.test(s)) return "SSL 3.0";
  return null;
}
