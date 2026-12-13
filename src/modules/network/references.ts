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

/** SETTINGS + WINDOW_UPDATE першого з'єднання HTTP/2. */
export const H2_REFERENCES: Record<ReferenceBrowser, { settings: string; windowUpdate: string }> = {
  chrome: { settings: "1:65536;2:0;4:6291456;6:262144", windowUpdate: "15663105" },
  firefox: { settings: "1:65536;2:0;4:131072;5:16384", windowUpdate: "12517377" },
};

/**
 * JA4_b (хеш відсортованих шифрів без GREASE). У Chrome 157 і Firefox 162
 * він збігається, тож відрізняє лише «браузерний» набір шифрів від інших
 * TLS-бібліотек (Go, Python, OpenSSL за замовчуванням).
 */
export const BROWSER_JA4_CIPHER_HASH = "8daaf6152771";

export function classifyH2Settings(
  settings: string | null,
  windowUpdate: string | null,
): ReferenceBrowser | null {
  if (!settings) return null;
  const normalized = settings.replace(/\s+/g, "");
  for (const browser of Object.keys(H2_REFERENCES) as ReferenceBrowser[]) {
    const ref = H2_REFERENCES[browser];
    if (normalized === ref.settings && (windowUpdate === null || windowUpdate === ref.windowUpdate)) {
      return browser;
    }
  }
  return null;
}

/** Розширення ClientHello з JA4_r (друга секція: hex-коди через кому). */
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

export interface TlsStackClassification {
  /** chrome / firefox — характерні маркери саме цього стеку; null — жодного. */
  stack: ReferenceBrowser | null;
  markers: string[];
}

/**
 * Маркери TLS-стеку:
 *  - Chrome (BoringSSL): ALPS (0x44cd або старий 0x4469) і GREASE;
 *  - Firefox (NSS): record_size_limit (0x001c) і delegated_credentials (0x0022), без GREASE.
 */
export function classifyTlsStack(
  ja4Raw: string | null,
  hasGrease: boolean | null,
): TlsStackClassification | null {
  const ext = parseJa4RawExtensions(ja4Raw);
  if (!ext) return null;
  const alps = ext.has("44cd") || ext.has("4469");
  const nss = ext.has("001c") && ext.has("0022");
  if (alps && !nss) {
    return {
      stack: "chrome",
      markers: [ext.has("44cd") ? "ALPS 0x44cd" : "ALPS 0x4469", ...(hasGrease ? ["GREASE"] : [])],
    };
  }
  if (nss && !alps && hasGrease !== true) {
    return { stack: "firefox", markers: ["record_size_limit 0x001c", "delegated_credentials 0x0022"] };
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
 *  - Windows 10/11: MSS,NOP,WS,NOP,NOP,SACK_PERM            2-1-3-1-1-4
 *  - Linux/Android: MSS,SACK_PERM,TS,NOP,WS                 2-4-8-1-3
 *  - macOS/iOS:     MSS,NOP,WS,NOP,NOP,TS,SACK_PERM,EOL,EOL 2-1-3-1-1-8-4-0-0
 */
const TCP_OPTION_SIGNATURES: Record<TcpOsFamily, string> = {
  windows: "2-1-3-1-1-4",
  linux: "2-4-8-1-3",
  macos: "2-1-3-1-1-8-4",
};

export function classifyTcpOptions(raw: string | null): TcpOsFamily | null {
  const tokens = normalizeTcpOptions(raw);
  if (!tokens) return null;
  // Хвостові EOL (вирівнювання) не впливають на ОС.
  while (tokens.length > 0 && tokens[tokens.length - 1] === "0") tokens.pop();
  const sig = tokens.join("-");
  for (const os of Object.keys(TCP_OPTION_SIGNATURES) as TcpOsFamily[]) {
    if (sig === TCP_OPTION_SIGNATURES[os]) return os;
  }
  return null;
}

/** Заявлена ОС → сімейство TCP-стеку. */
export function tcpFamilyOfClaimedOs(os: string): TcpOsFamily | null {
  if (os === "windows") return "windows";
  if (os === "linux" || os === "android") return "linux";
  if (os === "macos" || os === "ios") return "macos";
  return null;
}
