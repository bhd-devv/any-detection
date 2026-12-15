/**
 * Еталони мережевих відбитків Chrome і Firefox (інші браузери не підтримуються).
 *
 * Значення зняті з живих прогонів через Go-проксі (2026-12-13):
 *   Chrome 157 (macOS):  JA4 t13d1518h2_8daaf6152771_…,
 *     H2 1:65536;2:0;4:6291456;6:262144 | 15663105 | m,a,s,p
 *   Firefox 162 (macOS): JA4 t13d1517h2_8daaf6152771_…,
 *     H2 1:65536;2:0;4:131072;5:16384 | 12517377 | m,p,a,s
 * Модуль без залежностей — його покривають unit-тести.
 */

export type ReferenceBrowser = "chrome" | "firefox";
export type TcpOsFamily = "windows" | "linux" | "macos";

/** SETTINGS + WINDOW_UPDATE першого з'єднання HTTP/2 (основний + відомі варіанти версій). */
export const H2_REFERENCES: Record<
  ReferenceBrowser,
  Array<{ settings: string; windowUpdate: string }>
> = {
  chrome: [
    { settings: "1:65536;2:0;4:6291456;6:262144", windowUpdate: "15663105" },
    { settings: "1:65536;2:0;3:1000;4:6291456;6:262144", windowUpdate: "15663105" },
    { settings: "1:65536;4:6291456;6:262144", windowUpdate: "15663105" },
  ],
  firefox: [
    { settings: "1:65536;2:0;4:131072;5:16384", windowUpdate: "12517377" },
    { settings: "1:65536;4:131072;5:16384", windowUpdate: "12517377" },
  ],
};

export function getPrimaryH2Reference(browser: ReferenceBrowser): {
  settings: string;
  windowUpdate: string;
} {
  return H2_REFERENCES[browser][0]!;
}

/**
 * JA4_b (хеш відсортованих шифрів без GREASE). У Chrome 157 і Firefox 162
 * 8daaf6152771 збігається; старіші Firefox мають 17 шифрів (5b57614c22b0).
 */
export const BROWSER_JA4_CIPHER_HASH = "8daaf6152771";

export const BROWSER_JA4_CIPHER_HASHES: Record<ReferenceBrowser, Set<string>> = {
  chrome: new Set(["8daaf6152771"]),
  firefox: new Set(["8daaf6152771", "5b57614c22b0"]),
};

export function isKnownBrowserCipherHash(
  browser: ReferenceBrowser,
  hash: string | null | undefined,
): boolean {
  if (!hash) return false;
  return BROWSER_JA4_CIPHER_HASHES[browser].has(hash.toLowerCase());
}

export function classifyH2Settings(
  settings: string | null,
  windowUpdate: string | null,
): ReferenceBrowser | null {
  if (!settings) return null;
  const normalized = settings.replace(/\s+/g, "");
  for (const browser of Object.keys(H2_REFERENCES) as ReferenceBrowser[]) {
    for (const ref of H2_REFERENCES[browser]) {
      if (
        normalized === ref.settings &&
        (windowUpdate === null || windowUpdate === ref.windowUpdate)
      ) {
        return browser;
      }
    }
  }
  // Structural fallback: ignore extra future SETTINGS (e.g. 9:1 no-RFC7540-priorities)
  // while matching each engine's core flow-control / header-table parameters.
  const map = new Map<string, string>();
  for (const pair of normalized.split(";")) {
    const [k, v] = pair.split(":");
    if (k && v) map.set(k, v);
  }
  if (
    map.get("4") === "6291456" &&
    map.get("6") === "262144" &&
    (windowUpdate === null || windowUpdate === "15663105")
  ) {
    return "chrome";
  }
  if (
    map.get("4") === "131072" &&
    map.get("5") === "16384" &&
    (windowUpdate === null || windowUpdate === "12517377")
  ) {
    return "firefox";
  }
  return null;
}

/** Розширення ClientHello з JA4_r (третя секція: hex-коди через кому). */
export function parseJa4RawExtensions(ja4Raw: string | null): Set<string> | null {
  if (!ja4Raw) return null;
  const parts = ja4Raw.split("_");
  if (parts.length < 3) return null;
  return new Set(
    (parts[2] ?? "")
      .split(",")
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean),
  );
}

/** signature_algorithms з JA4_r (четверта секція: впорядковані hex-коди через кому). */
export function parseJa4RawSigAlgs(ja4Raw: string | null): string[] | null {
  if (!ja4Raw) return null;
  const parts = ja4Raw.split("_");
  if (parts.length < 4 || !parts[3]) return null;
  const items = parts[3]
    .split(",")
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
  return items.length > 0 ? items : null;
}

export interface TlsStackClassification {
  /** chrome / firefox — характерні маркери саме цього стеку; null — жодного. */
  stack: ReferenceBrowser | null;
  markers: string[];
}

/**
 * Маркери TLS-стеку:
 *  - Chrome (BoringSSL): ALPS (0x44cd або старий 0x4469), GREASE, compress_certificate=2 (brotli),
 *    відсутність SHA-1 (0201/0203) у signature_algorithms, опціонально ML-DSA (0904/0905/0906);
 *  - Firefox (NSS): record_size_limit (0x001c) і delegated_credentials (0x0022), без GREASE,
 *    SHA-1 у signature_algorithms або мульти-алгоритмне стиснення сертифікатів (1,2 / 1,2,3).
 */
export function classifyTlsStack(
  ja4Raw: string | null,
  hasGrease: boolean | null,
  certCompression?: string[] | null,
): TlsStackClassification | null {
  const ext = parseJa4RawExtensions(ja4Raw);
  if (!ext) return null;
  const sigAlgs = parseJa4RawSigAlgs(ja4Raw);
  const alps = ext.has("44cd") || ext.has("4469");
  const nss = ext.has("001c") && ext.has("0022");

  const markers: string[] = [];
  if (alps && !nss) {
    markers.push(ext.has("44cd") ? "ALPS 0x44cd" : "ALPS 0x4469");
    if (hasGrease) markers.push("GREASE");
    if (sigAlgs?.some((s) => s === "0904" || s === "0905" || s === "0906")) {
      markers.push("ML-DSA sigAlgs");
    }
    if (certCompression && certCompression.join(",") === "2") {
      markers.push("cert_comp=brotli");
    }
    return { stack: "chrome", markers };
  }
  if (nss && !alps && hasGrease !== true) {
    markers.push("record_size_limit 0x001c", "delegated_credentials 0x0022");
    if (sigAlgs?.some((s) => s === "0201" || s === "0203")) {
      markers.push("NSS sigAlgs (0203/0201)");
    }
    if (certCompression && certCompression.length > 1) {
      markers.push(`cert_comp=${certCompression.join(",")}`);
    }
    return { stack: "firefox", markers };
  }
  return { stack: null, markers: [] };
}

const TCP_OPTION_KINDS: Record<string, string> = {
  eol: "0",
  nop: "1",
  mss: "2",
  ws: "3",
  wscale: "3",
  sok: "4",
  sackok: "4",
  sack_perm: "4",
  sack: "5",
  ts: "8",
  timestamp: "8",
  timestamps: "8",
};

/** "2-4-8-1-3", "2,4,8,1,3" або "mss,sok,ts,nop,ws" → ["2","4","8","1","3"]. */
export function normalizeTcpOptions(raw: string | null): string[] | null {
  if (!raw) return null;
  const tokens = raw
    .toLowerCase()
    .split(/[-,\s]+/)
    .map((t) => t.replace(/[^a-z0-9_]/g, ""))
    .filter(Boolean)
    .map((t) => (/^\d+$/.test(t) ? String(Number(t)) : (TCP_OPTION_KINDS[t] ?? t)));
  return tokens.length > 0 ? tokens : null;
}

/**
 * Порядок TCP-опцій SYN за ОС (JA4T, друга секція):
 *  - Windows 10/11: MSS,NOP,WS,NOP,NOP,SACK_PERM            2-1-3-1-1-4 (або 2-1-3-1-1-8-1-1-4 з TS)
 *  - Linux/Android: MSS,SACK_PERM,TS,NOP,WS                 2-4-8-1-3
 *  - macOS/iOS:     MSS,NOP,WS,NOP,NOP,TS,SACK_PERM,EOL,EOL 2-1-3-1-1-8-4-0-0
 */
const TCP_OPTION_VARIANTS: Array<{ os: TcpOsFamily; sig: string }> = [
  { os: "windows", sig: "2-1-3-1-1-4" },
  { os: "windows", sig: "2-1-3-1-1-8-1-1-4" },
  { os: "linux", sig: "2-4-8-1-3" },
  { os: "macos", sig: "2-1-3-1-1-8-4" },
];

export function classifyTcpOptions(raw: string | null): TcpOsFamily | null {
  const tokens = normalizeTcpOptions(raw);
  if (!tokens) return null;
  // Хвостові EOL (вирівнювання) не впливають на ОС.
  while (tokens.length > 0 && tokens[tokens.length - 1] === "0") tokens.pop();
  const sig = tokens.join("-");
  for (const variant of TCP_OPTION_VARIANTS) {
    if (sig === variant.sig) return variant.os;
  }
  return null;
}

export function isLegacyChromeAlps(ja4Raw: string | null | undefined): boolean {
  const ext = parseJa4RawExtensions(ja4Raw ?? null);
  if (!ext) return false;
  return ext.has("4469") && !ext.has("44cd");
}

export function isTcpWScalePlausible(os: TcpOsFamily, wscale: number | null): boolean {
  if (wscale === null || !Number.isFinite(wscale)) return true;
  if (os === "windows") return wscale >= 2 && wscale <= 12;
  if (os === "linux") return wscale >= 4 && wscale <= 12;
  if (os === "macos") return wscale >= 4 && wscale <= 10;
  return wscale >= 1 && wscale <= 14;
}

/** Заявлена ОС → сімейство TCP-стеку. */
export function tcpFamilyOfClaimedOs(os: string): TcpOsFamily | null {
  if (os === "windows") return "windows";
  if (os === "linux" || os === "android") return "linux";
  if (os === "macos" || os === "ios") return "macos";
  return null;
}

/** Класифікація стеку QUIC Initial за ClientHello (ALPS vs NSS) і transport_parameters. */
export function classifyQuicStack(input: {
  ja4Raw?: string | null;
  hasGoogleParam?: boolean | null;
}): ReferenceBrowser | null {
  const ext = parseJa4RawExtensions(input.ja4Raw ?? null);
  const alps = Boolean(ext && (ext.has("44cd") || ext.has("4469")));
  const nss = Boolean(ext && ext.has("001c") && ext.has("0022"));
  if ((alps || input.hasGoogleParam === true) && !nss) {
    return "chrome";
  }
  if (nss && !alps && input.hasGoogleParam !== true) {
    return "firefox";
  }
  return null;
}

/**
 * Структурні інваріанти порядку HTTP-заголовків:
 * - Firefox ставить user-agent до accept і accept-language, і ніколи не шле sec-ch-ua*;
 * - сучасний Chrome ставить sec-ch-ua* або content-type раніше за user-agent і sec-fetch-* після user-agent.
 */
export function checkHttpHeaderOrderConsistency(
  browser: ReferenceBrowser,
  headerOrder: string | null | undefined,
): string | null {
  if (!headerOrder) return null;
  const list = headerOrder
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (list.length < 3) return null;

  if (browser === "firefox") {
    const ch = list.filter((h) => h.startsWith("sec-ch-ua"));
    if (ch.length > 0) {
      return `виявлено ${ch.join(", ")} у заголовках Firefox`;
    }
    const uaIdx = list.indexOf("user-agent");
    const accIdx = list.indexOf("accept");
    const langIdx = list.indexOf("accept-language");
    if (uaIdx >= 0 && accIdx >= 0 && uaIdx > accIdx) {
      return `accept перед user-agent (${list.slice(0, 6).join(", ")})`;
    }
    if (uaIdx >= 0 && langIdx >= 0 && uaIdx > langIdx) {
      return `accept-language перед user-agent`;
    }
  } else if (browser === "chrome") {
    const uaIdx = list.indexOf("user-agent");
    const accIdx = list.indexOf("accept");
    const secFetchIdx = list.findIndex((h) => h.startsWith("sec-fetch-"));
    if (secFetchIdx >= 0 && uaIdx >= 0 && secFetchIdx < uaIdx) {
      return `sec-fetch-* іде до user-agent`;
    }
    if (secFetchIdx >= 0 && accIdx >= 0 && secFetchIdx < accIdx) {
      return `sec-fetch-* іде до accept`;
    }
  }
  return null;
}

/** Перевірка навігаційного Accept: Chrome включає image/apng, Firefox — без image/apng, але з text/html,application/xhtml+xml. */
export function checkNavAcceptConsistency(
  browser: ReferenceBrowser,
  browserVersion: number | null,
  navAccept: string | null | undefined,
): string | null {
  if (!navAccept) return null;
  const lower = navAccept.toLowerCase();
  if (browser === "firefox") {
    if (lower.includes("image/apng") || lower.includes("signed-exchange")) {
      return `навігаційний Accept містить Chromium-токени (image/apng / signed-exchange)`;
    }
  } else if (browser === "chrome" && (browserVersion ?? 0) >= 120) {
    if (!lower.includes("image/avif") || !lower.includes("image/webp")) {
      return `навігаційний Accept Chrome не містить image/avif або image/webp`;
    }
  }
  return null;
}

/**
 * Класифікація pre-sent груп TLS key_share (0x0033):
 * - Chrome 131+ (BoringSSL): PQ (11ec/6399) + X25519 (001d), без P-256 (0017) (рівно 2 non-GREASE групи).
 * - Firefox 132+ (NSS): PQ (11ec/6399) + X25519 (001d) + P-256 (0017).
 */
export function classifyTlsKeyShareGroups(
  groups: string[] | null | undefined,
): ReferenceBrowser | null {
  if (!groups || groups.length === 0) return null;
  const normalized = groups.map((g) => g.trim().toLowerCase()).filter(Boolean);
  const set = new Set(normalized);
  const hasPq = set.has("11ec") || set.has("6399");
  const hasX25519 = set.has("001d");
  const hasP256 = set.has("0017");
  if (!hasPq || !hasX25519) return null;
  if (hasP256) return "firefox";
  if (normalized.length === 2) return "chrome";
  return null;
}
