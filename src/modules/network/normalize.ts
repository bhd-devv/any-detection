import { timingSafeEqual } from "node:crypto";
import { getNetworkProbeConfig } from "@/lib/env";
import {
  canonicalizeIp,
  isPrivateOrLoopbackIp,
  normalizeTlsVersion,
} from "@/modules/network/canonical";

export { isPrivateOrLoopbackIp };
import type {
  ClaimedBrowser,
  ClaimedOs,
  InferredTcpOs,
  NormalizedTlsH2Tcp,
  UserAgentSummary,
} from "@/modules/network/types";

const GREASE_DECIMAL_SET = new Set([
  "2570",
  "6682",
  "10794",
  "14906",
  "19018",
  "23130",
  "27242",
  "31354",
  "35466",
  "39578",
  "43690",
  "47802",
  "51914",
  "56026",
  "60138",
  "64250",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0
    ? value.trim()
    : null;
}

function asNumber(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

export function stripIpPort(raw: string | undefined | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // Bracketed IPv6 with optional port: [2001:db8::1]:443
  if (trimmed.startsWith("[")) {
    const endBracket = trimmed.indexOf("]");
    if (endBracket > 1) {
      return trimmed.slice(1, endBracket).trim();
    }
  }

  // IPv4 with port: 1.2.3.4:54321
  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount === 1) {
    const idx = trimmed.indexOf(":");
    const hostPart = trimmed.slice(0, idx).trim();
    const portPart = trimmed.slice(idx + 1).trim();
    if (/^\d+$/.test(portPart) && hostPart.includes(".")) {
      return hostPart;
    }
  }

  return trimmed;
}

export function parsePlatformHint(raw: string | undefined | null): ClaimedOs {
  if (!raw) return "other";
  const p = raw.toLowerCase().replace(/["']/g, "").trim();
  // Розбір за токенами: "darwin" містить підрядок "win", тому порядок
  // перевірок і межі слів важливі.
  if (/\bandroid\b/.test(p)) return "android";
  if (/\b(ios|iphone|ipad|ipod)\b/.test(p)) return "ios";
  if (/\b(mac|macos|macintosh|macintel|darwin|mac os x)\b/.test(p) || p.startsWith("mac"))
    return "macos";
  if (/\b(win|win32|win64|windows|wow64)\b/.test(p) || p.startsWith("win"))
    return "windows";
  if (/\b(linux|x11|ubuntu|fedora|debian|cros|chrome os|chromeos)\b/.test(p))
    return "linux";
  return "other";
}

export function parseUserAgentSummary(
  ua: string,
  chPlatform?: string | null,
): UserAgentSummary {
  const lower = ua.toLowerCase();

  let browser: ClaimedBrowser = "unsupported";
  let browserVersion: number | null = null;

  // Лише Chrome (Blink) і Firefox (Gecko). Браузери, що додають власний токен
  // до UA Chromium, та iOS-обгортки на WebKit (CriOS/FxiOS) не підтримуються.
  const foreignToken = /\b(?:Edg|EdgA|EdgiOS|OPR|Opera|YaBrowser|SamsungBrowser|CriOS|FxiOS|UCBrowser)\//.test(ua);
  const ffMatch = ua.match(/\bFirefox\/(\d+)/);
  const chromeMatch = ua.match(/\bChrome\/(\d+)/);

  if (!foreignToken && ffMatch) {
    browser = "firefox";
    browserVersion = Number(ffMatch[1]);
  } else if (!foreignToken && chromeMatch) {
    browser = "chrome";
    browserVersion = Number(chromeMatch[1]);
  }

  let os: ClaimedOs = "other";
  if (lower.includes("windows")) {
    os = "windows";
  } else if (lower.includes("android")) {
    os = "android";
  } else if (
    lower.includes("iphone") ||
    lower.includes("ipad") ||
    lower.includes("ipod")
  ) {
    os = "ios";
  } else if (lower.includes("mac os x") || lower.includes("macintosh")) {
    os = "macos";
  } else if (lower.includes("linux") || lower.includes("x11")) {
    os = "linux";
  }

  if (os === "other" && chPlatform) {
    os = parsePlatformHint(chPlatform);
  }

  return { browser, browserVersion, os };
}

function parseTcpOsHint(raw: string | null): InferredTcpOs | null {
  if (!raw) return null;
  const p = raw.toLowerCase();
  if (/\b(linux|mac|macos|ios|darwin|freebsd|android)\b/.test(p) || p.includes("linux/macos"))
    return "linux_or_macos";
  if (/\bwindows\b/.test(p) || /^win/.test(p)) return "windows";
  if (/network device/.test(p)) return "network_device";
  return null;
}

export function secretsEqual(a: string, b: string): boolean {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

function inferInitialTtl(ttl: number | null): {
  initialTtl: number | null;
  inferredOs: InferredTcpOs;
} {
  if (ttl === null || ttl <= 0) {
    return { initialTtl: null, inferredOs: "unknown" };
  }
  if (ttl <= 64) {
    return { initialTtl: 64, inferredOs: "linux_or_macos" };
  }
  if (ttl <= 128) {
    return { initialTtl: 128, inferredOs: "windows" };
  }
  return { initialTtl: 255, inferredOs: "network_device" };
}

function parseAkamaiParts(akamai: string | null): {
  settings: string | null;
  windowUpdate: number | null;
  pseudoHeaderOrder: string | null;
} {
  if (!akamai) {
    return { settings: null, windowUpdate: null, pseudoHeaderOrder: null };
  }
  const parts = akamai.split("|");
  const settings = parts[0]?.trim() || null;
  const windowUpdate = asNumber(parts[1]);
  const pseudoHeaderOrder = parts[3]?.trim() || null;
  return { settings, windowUpdate, pseudoHeaderOrder };
}

function parseJa4Details(ja4: string | null): {
  version: string | null;
  alpn: string | null;
  ciphersCount: number | null;
  extensionsCount: number | null;
} {
  if (!ja4) {
    return {
      version: null,
      alpn: null,
      ciphersCount: null,
      extensionsCount: null,
    };
  }
  const firstSegment = ja4.split("_")[0] ?? "";
  // Example: t13d1516h2 or q13d...
  const match = firstSegment.match(/^[tq](\d{2})[di](\d{2})(\d{2})([a-z0-9]{2})?$/i);
  if (!match) {
    return {
      version: null,
      alpn: null,
      ciphersCount: null,
      extensionsCount: null,
    };
  }

  const verCode = match[1];
  const version =
    verCode === "13"
      ? "TLS 1.3"
      : verCode === "12"
        ? "TLS 1.2"
        : verCode === "11"
          ? "TLS 1.1"
          : verCode === "10"
            ? "TLS 1.0"
            : null;
  const ciphersCount = Number(match[2]);
  const extensionsCount = Number(match[3]);
  const alpnRaw = match[4]?.toLowerCase() ?? null;
  const alpn = alpnRaw === "00" ? "none" : alpnRaw;

  return { version, alpn, ciphersCount, extensionsCount };
}

const JA3_STRING = /^\d+,[\d-]*,[\d-]*,[\d-]*,[\d-]*$/;

/** Кількість шифрів і розширень з рядка JA3 (без GREASE — як у JA4). */
function parseJa3Counts(ja3Text: string | null): {
  ciphers: number | null;
  extensions: number | null;
} {
  if (!ja3Text || !JA3_STRING.test(ja3Text)) return { ciphers: null, extensions: null };
  const parts = ja3Text.split(",");
  const count = (field: string | undefined) =>
    (field ?? "")
      .split("-")
      .filter((t) => t !== "" && !GREASE_DECIMAL_SET.has(t)).length;
  return { ciphers: count(parts[1]), extensions: count(parts[2]) };
}

function detectGrease(
  ja3Text: string | null,
  ciphersArr: unknown[] | null,
  extensionsArr: unknown[] | null,
): boolean | null {
  if (ciphersArr) {
    for (const item of ciphersArr) {
      if (typeof item === "string" && item.toUpperCase().includes("GREASE")) {
        return true;
      }
    }
  }
  if (extensionsArr) {
    for (const item of extensionsArr) {
      if (typeof item === "string" && item.toUpperCase().includes("GREASE")) {
        return true;
      }
      if (isRecord(item) && typeof item.name === "string" && item.name.toUpperCase().includes("GREASE")) {
        return true;
      }
    }
  }
  if (ja3Text) {
    const parts = ja3Text.split(",");
    const cipherTokens = (parts[1] ?? "").split("-");
    const extTokens = (parts[2] ?? "").split("-");
    for (const token of [...cipherTokens, ...extTokens]) {
      if (GREASE_DECIMAL_SET.has(token.trim())) {
        return true;
      }
    }
    // Стандартний JA3 вилучає GREASE, тож його відсутність у рядку JA3
    // нічого не доводить.
    return null;
  }
  return ciphersArr || extensionsArr ? false : null;
}

export function normalizeTlsProbePayload(
  raw: unknown,
  proxyHeaders: Headers,
  siteNextHopProtocol: string | null,
  probeError?: string,
): NormalizedTlsH2Tcp {
  // 1. Prefer trusted proxy/edge headers if an upstream Go proxy is configured
  const { proxySharedSecret } = getNetworkProbeConfig();
  const providedSecret = (proxyHeaders.get("x-proxy-secret") ?? "").trim();
  // Без PROXY_SHARED_SECRET службовим заголовкам не довіряємо: інакше будь-хто,
  // хто дістанеться до порту застосунку напряму, підставить свої X-TLS-*/X-TCP-*.
  const proxyTrusted =
    Boolean(proxySharedSecret) &&
    secretsEqual(providedSecret, proxySharedSecret);

  const hdrJa4 = proxyTrusted ? asString(proxyHeaders.get("x-tls-ja4")) : null;
  const hdrJa4Raw = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-ja4-raw"))
    : null;
  const hdrJa3 = proxyTrusted ? asString(proxyHeaders.get("x-tls-ja3")) : null;
  const hdrJa3Text = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-ja3-text"))
    : null;
  const hdrGreaseRaw = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-grease"))
    : null;
  const hdrAlpn = proxyTrusted ? asString(proxyHeaders.get("x-tls-alpn")) : null;

  const hdrH2 = proxyTrusted ? asString(proxyHeaders.get("x-h2-fp")) : null;
  const hdrH2Hash = proxyTrusted
    ? asString(proxyHeaders.get("x-h2-akamai-hash"))
    : null;
  const hdrJa4h = proxyTrusted
    ? asString(proxyHeaders.get("x-http-ja4h"))
    : null;
  const hdrHeaderOrder = proxyTrusted
    ? asString(proxyHeaders.get("x-http-header-order"))
    : null;
  const hdrHttpVersion = proxyTrusted
    ? asString(proxyHeaders.get("x-http-version"))
    : null;

  const hdrTtl = proxyTrusted ? asNumber(proxyHeaders.get("x-tcp-ttl")) : null;
  const hdrMss = proxyTrusted ? asNumber(proxyHeaders.get("x-tcp-mss")) : null;
  const hdrWindow = proxyTrusted
    ? asNumber(proxyHeaders.get("x-tcp-window"))
    : null;
  const hdrWscale = proxyTrusted
    ? asNumber(proxyHeaders.get("x-tcp-wscale"))
    : null;
  const hdrMtu = proxyTrusted ? asNumber(proxyHeaders.get("x-tcp-mtu")) : null;
  const hdrTcpOptions = proxyTrusted
    ? asString(proxyHeaders.get("x-tcp-options"))
    : null;
  const hdrJa4t = proxyTrusted ? asString(proxyHeaders.get("x-tcp-ja4t")) : null;
  const hdrIpVer = proxyTrusted
    ? asNumber(proxyHeaders.get("x-tcp-ip-version"))
    : null;
  const hdrOs = proxyTrusted ? asString(proxyHeaders.get("x-tcp-os")) : null;
  const hdrTlsVersion = proxyTrusted
    ? normalizeTlsVersion(proxyHeaders.get("x-tls-version"))
    : null;
  const hdrTlsOffered = proxyTrusted
    ? normalizeTlsVersion(proxyHeaders.get("x-tls-offered-version"))
    : null;
  const hdrNegotiatedAlpn = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-negotiated-alpn"))
    : null;
  const hdrPseudoOrder = proxyTrusted
    ? asString(proxyHeaders.get("x-h2-pseudo-order"))
    : null;
  const hdrFpScope = proxyTrusted
    ? asString(proxyHeaders.get("x-http-fp-scope"))
    : null;
  const hdrTcpSource = proxyTrusted
    ? asString(proxyHeaders.get("x-tcp-source"))
    : null;
  const hdrRttUs = proxyTrusted ? asNumber(proxyHeaders.get("x-tcp-rtt-us")) : null;
  const hdrTlsGroups = proxyTrusted ? asString(proxyHeaders.get("x-tls-groups")) : null;
  const hdrTlsCertComp = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-cert-comp"))
    : null;
  const hdrTlsEch = proxyTrusted ? asString(proxyHeaders.get("x-tls-ech")) : null;
  const hdrTlsPq = proxyTrusted ? asString(proxyHeaders.get("x-tls-pq")) : null;
  const hdrTlsLegacyKyber = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-legacy-kyber"))
    : null;
  const hdrTlsFirstCipher = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-first-cipher"))
    : null;
  const hdrTlsKsGroups = proxyTrusted ? asString(proxyHeaders.get("x-tls-key-share-groups")) : null;
  const hdrTlsKsLen = proxyTrusted ? asNumber(proxyHeaders.get("x-tls-key-share-len")) : null;
  const hdrTlsPqKs = proxyTrusted ? asString(proxyHeaders.get("x-tls-pq-key-share")) : null;
  const hdrTlsPadding = proxyTrusted ? asString(proxyHeaders.get("x-tls-padding")) : null;
  const hdrTlsExtOrder = proxyTrusted ? asString(proxyHeaders.get("x-tls-ext-order")) : null;
  const hdrTlsExtChanged = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-ext-order-changed"))
    : null;
  const hdrTlsConnCount = proxyTrusted ? asNumber(proxyHeaders.get("x-tls-conn-count")) : null;
  const hdrTlsSidLen = proxyTrusted ? asNumber(proxyHeaders.get("x-tls-sid-len")) : null;
  const hdrTlsSessionTicket = proxyTrusted
    ? asString(proxyHeaders.get("x-tls-session-ticket"))
    : null;
  const hdrTlsPsk = proxyTrusted ? asString(proxyHeaders.get("x-tls-psk")) : null;
  const hdrTlsEarlyData = proxyTrusted ? asString(proxyHeaders.get("x-tls-early-data")) : null;
  const hdrTlsPskModes = proxyTrusted ? asString(proxyHeaders.get("x-tls-psk-modes")) : null;
  const hdrTlsDidResume = proxyTrusted ? asString(proxyHeaders.get("x-tls-did-resume")) : null;
  const hdrTlsRttUs = proxyTrusted ? asNumber(proxyHeaders.get("x-tls-rtt-us")) : null;
  const hdrH2HeaderPrio = proxyTrusted
    ? asString(proxyHeaders.get("x-h2-header-priority"))
    : null;
  const hdrH2InitWindow = proxyTrusted ? asNumber(proxyHeaders.get("x-h2-init-window")) : null;
  const hdrH2ConnWuCount = proxyTrusted ? asNumber(proxyHeaders.get("x-h2-conn-wu-count")) : null;
  const hdrH2StreamWuCount = proxyTrusted ? asNumber(proxyHeaders.get("x-h2-stream-wu-count")) : null;
  const hdrH2StreamWus = proxyTrusted ? asString(proxyHeaders.get("x-h2-stream-wus")) : null;
  const hdrH2TeTrailers = proxyTrusted ? asString(proxyHeaders.get("x-h2-te-trailers")) : null;
  const hdrH2HpackHuffman = proxyTrusted ? asString(proxyHeaders.get("x-h2-hpack-huffman")) : null;
  const hdrH2HpackStats = proxyTrusted ? asString(proxyHeaders.get("x-h2-hpack-stats")) : null;
  const hdrNavAccept = proxyTrusted ? asString(proxyHeaders.get("x-nav-accept")) : null;
  const hdrNavOrder = proxyTrusted ? asString(proxyHeaders.get("x-nav-header-order")) : null;
  const hdrNavSecFetchUser = proxyTrusted
    ? asString(proxyHeaders.get("x-nav-sec-fetch-user"))
    : null;
  const hdrNavUir = proxyTrusted ? asString(proxyHeaders.get("x-nav-uir")) : null;
  const hdrNavPriority = proxyTrusted ? asString(proxyHeaders.get("x-nav-priority")) : null;
  const hdrHttpPriority = proxyTrusted ? asString(proxyHeaders.get("x-http-priority")) : null;
  const hdrQuicVersion = proxyTrusted ? asString(proxyHeaders.get("x-quic-version")) : null;
  const hdrQuicJa4 = proxyTrusted ? asString(proxyHeaders.get("x-quic-ja4")) : null;
  const hdrQuicJa4Raw = proxyTrusted ? asString(proxyHeaders.get("x-quic-ja4-raw")) : null;
  const hdrQuicTp = proxyTrusted ? asString(proxyHeaders.get("x-quic-tp")) : null;
  const hdrQuicGrease = proxyTrusted ? asString(proxyHeaders.get("x-quic-grease-bit")) : null;
  const hdrQuicGoogle = proxyTrusted ? asString(proxyHeaders.get("x-quic-google-param")) : null;
  const hdrQuicMaxData = proxyTrusted ? asNumber(proxyHeaders.get("x-quic-max-data")) : null;
  const hdrQuicIdle = proxyTrusted ? asNumber(proxyHeaders.get("x-quic-idle-timeout")) : null;
  const hdrTcpDf = proxyTrusted ? asString(proxyHeaders.get("x-tcp-df")) : null;
  const hdrTcpEcn = proxyTrusted ? asString(proxyHeaders.get("x-tcp-ecn")) : null;
  const hdrTcpTsVal = proxyTrusted ? asNumber(proxyHeaders.get("x-tcp-ts-val")) : null;

  const parseBoolStr = (raw: string | null): boolean | null => {
    if (!raw) return null;
    const lower = raw.toLowerCase();
    if (lower === "true") return true;
    if (lower === "false") return false;
    return null;
  };
  const parseCsvList = (raw: string | null): string[] | null => {
    if (!raw) return null;
    const items = raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    return items.length > 0 ? items : null;
  };

  // Зовнішня проба — незалежне спостереження; парсимо її завжди, навіть коли
  // є дані від проксі, щоб не втрачати адресу проби.
  const externalProbe = isRecord(raw) ? parseExternalProbe(raw, siteNextHopProtocol) : null;
  const hdrP0f = proxyTrusted ? asString(proxyHeaders.get("x-tcp-p0f")) : null;

  if (hdrJa4 || hdrJa3 || hdrH2 || hdrJa4h || hdrJa4t || hdrTtl !== null || hdrTlsVersion) {
    const ja4Info = parseJa4Details(hdrJa4);
    const akamaiInfo = parseAkamaiParts(hdrH2);
    const ttlInfo = inferInitialTtl(hdrTtl);
    const ipVersion = hdrIpVer ?? 4;
    const ipOverhead = ipVersion === 6 ? 60 : 40;
    const estimatedMtu =
      hdrMtu ?? (hdrMss !== null && hdrMss > 0 ? hdrMss + ipOverhead : null);
    const hasGrease =
      hdrGreaseRaw?.toLowerCase() === "true"
        ? true
        : hdrGreaseRaw?.toLowerCase() === "false"
          ? false
          : null;

    return {
      probeSource: "proxy_headers",
      probeIp: externalProbe?.probeIp ?? null,
      probeError: externalProbe ? undefined : probeError,
      tls: {
        version: hdrTlsVersion ?? ja4Info.version,
        offeredVersion: hdrTlsOffered ?? ja4Info.version,
        negotiatedAlpn: hdrNegotiatedAlpn,
        ja3: hdrJa3Text ?? hdrJa3,
        ja3Hash: hdrJa3,
        ja4: hdrJa4,
        ja4Raw: hdrJa4Raw,
        peetprint: null,
        alpn: hdrAlpn ?? ja4Info.alpn ?? siteNextHopProtocol,
        ciphersCount: ja4Info.ciphersCount,
        extensionsCount: ja4Info.extensionsCount,
        hasGrease,
        supportedGroups: parseCsvList(hdrTlsGroups),
        certCompression: parseCsvList(hdrTlsCertComp),
        hasEch: parseBoolStr(hdrTlsEch),
        hasPqKeyExchange: parseBoolStr(hdrTlsPq),
        hasLegacyKyber: parseBoolStr(hdrTlsLegacyKyber),
        firstCipher: hdrTlsFirstCipher,
        keyShareGroups: parseCsvList(hdrTlsKsGroups),
        keyShareLen: hdrTlsKsLen,
        hasPqKeyShare: parseBoolStr(hdrTlsPqKs),
        hasPadding: parseBoolStr(hdrTlsPadding),
        extOrder: hdrTlsExtOrder,
        extOrderChanged: parseBoolStr(hdrTlsExtChanged),
        connCount: hdrTlsConnCount,
        sessionIdLen: hdrTlsSidLen,
        hasSessionTicket: parseBoolStr(hdrTlsSessionTicket),
        hasPsk: parseBoolStr(hdrTlsPsk),
        hasEarlyData: parseBoolStr(hdrTlsEarlyData),
        pskModes: hdrTlsPskModes,
        didResume: parseBoolStr(hdrTlsDidResume),
        handshakeRttMs:
          hdrTlsRttUs !== null && hdrTlsRttUs > 0
            ? Number((hdrTlsRttUs / 1000).toFixed(2))
            : null,
      },
      http: {
        version: hdrHttpVersion ?? siteNextHopProtocol,
        akamaiFingerprint: hdrH2,
        akamaiHash: hdrH2Hash,
        pseudoHeaderOrder: hdrPseudoOrder ?? akamaiInfo.pseudoHeaderOrder,
        fingerprintScope:
          hdrFpScope === "request" ? "request" : hdrJa4h ? "connection" : "unavailable",
        windowUpdate: akamaiInfo.windowUpdate,
        settings: akamaiInfo.settings,
        siteNextHopProtocol,
        ja4h: hdrJa4h,
        headerOrder: hdrHeaderOrder,
        headerPriority: hdrH2HeaderPrio,
        initialWindowSize: hdrH2InitWindow,
        connWindowUpdateCount: hdrH2ConnWuCount,
        streamWindowUpdateCount: hdrH2StreamWuCount,
        streamWindowUpdates: hdrH2StreamWus,
        hasTeTrailers: parseBoolStr(hdrH2TeTrailers),
        hpackHuffman: parseBoolStr(hdrH2HpackHuffman),
        hpackStats: hdrH2HpackStats,
        navAccept: hdrNavAccept,
        navHeaderOrder: hdrNavOrder,
        navSecFetchUser: hdrNavSecFetchUser,
        navUpgradeInsecureRequests: hdrNavUir,
        navPriority: hdrNavPriority,
        reqPriority: hdrHttpPriority,
      },
      quic:
        hdrQuicJa4 || hdrQuicTp || hdrQuicVersion
          ? {
              version: hdrQuicVersion,
              ja4: hdrQuicJa4,
              ja4Raw: hdrQuicJa4Raw,
              transportParams: hdrQuicTp,
              hasGreaseBit: parseBoolStr(hdrQuicGrease),
              hasGoogleParam: parseBoolStr(hdrQuicGoogle),
              initialMaxData: hdrQuicMaxData,
              maxIdleTimeout: hdrQuicIdle,
            }
          : null,
      tcpIp: {
        ipVersion,
        ttl: hdrTtl,
        initialTtl: ttlInfo.initialTtl,
        inferredOs: parseTcpOsHint(hdrOs) ?? ttlInfo.inferredOs,
        source: hdrTcpSource,
        windowSize: hdrWindow,
        mss: hdrMss,
        estimatedMtu,
        wscale: hdrWscale,
        p0f: hdrP0f,
        ja4t: hdrJa4t,
        tcpOptions: hdrTcpOptions,
        df: parseBoolStr(hdrTcpDf),
        ecn: parseBoolStr(hdrTcpEcn),
        tsVal: hdrTcpTsVal,
        rttMs: hdrRttUs !== null && hdrRttUs > 0 ? Number((hdrRttUs / 1000).toFixed(1)) : null,
      },
    };
  }

  if (!externalProbe) {
    return {
      probeSource: "unavailable",
      probeIp: null,
      probeError: probeError ?? "Дані TLS/HTTP2/TCP недоступні.",
      tls: {
        version: null,
        offeredVersion: null,
        negotiatedAlpn: null,
        ja3: null,
        ja3Hash: null,
        ja4: null,
        ja4Raw: null,
        peetprint: null,
        alpn: null,
        ciphersCount: null,
        extensionsCount: null,
        hasGrease: null,
      },
      http: {
        version: siteNextHopProtocol,
        akamaiFingerprint: null,
        akamaiHash: null,
        pseudoHeaderOrder: null,
        windowUpdate: null,
        settings: null,
        siteNextHopProtocol,
        ja4h: null,
        headerOrder: null,
        fingerprintScope: "unavailable",
      },
      tcpIp: {
        ipVersion: null,
        ttl: null,
        initialTtl: null,
        inferredOs: "unknown",
        source: null,
        windowSize: null,
        mss: null,
        estimatedMtu: null,
        wscale: null,
        p0f: null,
        ja4t: null,
        tcpOptions: null,
      },
    };
  }

  return externalProbe;
}

// Парсинг TrackMe / tls.peet.ws (вкладені та пласкі формати).
function parseExternalProbe(
  raw: Record<string, unknown>,
  siteNextHopProtocol: string | null,
): NormalizedTlsH2Tcp {
  const tlsObj = isRecord(raw.tls) ? raw.tls : null;
  const http2Obj = isRecord(raw.http2) ? raw.http2 : null;
  const tcpipObj = isRecord(raw.tcpip) ? raw.tcpip : null;
  const tcpipIpObj = tcpipObj && isRecord(tcpipObj.ip) ? tcpipObj.ip : null;
  const tcpipTcpObj = tcpipObj && isRecord(tcpipObj.tcp) ? tcpipObj.tcp : null;
  // tls.peet.ws: tcpip.tcp_syn — параметри саме SYN-пакета (початкове вікно,
  // TTL, MSS, window_scale, порядок опцій); tcpip.tcp — поточний сегмент.
  const tcpSynObj = tcpipObj && isRecord(tcpipObj.tcp_syn) ? tcpipObj.tcp_syn : null;

  const probeIp = canonicalizeIp(stripIpPort(asString(raw.ip)))?.ip ?? stripIpPort(asString(raw.ip));
  const ja4 = asString(tlsObj?.ja4) ?? asString(raw.ja4);
  const ja4Raw = asString(tlsObj?.ja4_r) ?? asString(raw.ja4_r);
  // Проби, що віддають лише JA3 (напр. check.ja3.zone: { hash, fingerprint }).
  const rawFingerprint = asString(raw.fingerprint);
  const ja3Text =
    asString(tlsObj?.ja3) ??
    asString(tlsObj?.ja3_string) ??
    asString(raw.ja3_text) ??
    (rawFingerprint && JA3_STRING.test(rawFingerprint) ? rawFingerprint : null);
  const ja3Counts = parseJa3Counts(ja3Text);
  const ja3Hash =
    asString(tlsObj?.ja3_hash) ??
    asString(raw.ja3) ??
    (ja3Text === rawFingerprint && /^[a-f0-9]{32}$/i.test(asString(raw.hash) ?? "")
      ? asString(raw.hash)
      : null) ??
    (ja3Text && /^[a-f0-9]{32}$/i.test(ja3Text) ? ja3Text : null);
  const peetprint = asString(tlsObj?.peetprint) ?? asString(raw.peetprint);

  const ciphersArr = Array.isArray(tlsObj?.ciphers)
    ? tlsObj.ciphers
    : Array.isArray(tlsObj?.cipher_suites)
      ? tlsObj.cipher_suites
      : null;
  const extensionsArr = Array.isArray(tlsObj?.extensions)
    ? tlsObj.extensions
    : null;

  const ja4Info = parseJa4Details(ja4);
  // "772" = 0x0304 = TLS 1.3. Узгоджену версію й пропозицію клієнта (JA4)
  // зберігаємо окремо.
  const tlsVersion =
    normalizeTlsVersion(tlsObj?.tls_version_negotiated) ??
    normalizeTlsVersion(tlsObj?.version) ??
    null;
  const offeredVersion = ja4Info.version;

  const httpVersion =
    asString(raw.http_version) ?? asString(raw.httpVersion) ?? siteNextHopProtocol;

  const akamaiFingerprint =
    asString(http2Obj?.akamai_fingerprint) ?? asString(raw.akamai_fingerprint);
  const akamaiHash =
    asString(http2Obj?.akamai_fingerprint_hash) ?? asString(raw.akamai_hash);
  const akamaiParts = parseAkamaiParts(akamaiFingerprint);

  const ttl =
    asNumber(tcpSynObj?.ttl) ?? asNumber(tcpipIpObj?.ttl) ?? asNumber(tcpipObj?.ttl);
  const windowSize =
    asNumber(tcpSynObj?.window) ??
    asNumber(tcpSynObj?.window_size) ??
    asNumber(tcpipTcpObj?.window) ??
    asNumber(tcpipObj?.window_size) ??
    asNumber(tcpipObj?.window);
  const mss =
    asNumber(tcpSynObj?.mss) ?? asNumber(tcpipTcpObj?.mss) ?? asNumber(tcpipObj?.mss);
  const wscale =
    asNumber(tcpSynObj?.window_scale) ??
    asNumber(tcpSynObj?.wscale) ??
    asNumber(tcpipTcpObj?.wscale) ??
    asNumber(tcpipObj?.wscale);
  const p0f = asString(tcpipObj?.p0f);
  const synOptions =
    asString(tcpSynObj?.option_order) ??
    (Array.isArray(tcpSynObj?.options)
      ? (tcpSynObj.options as unknown[])
          .map((o) =>
            isRecord(o) ? (asString(o.name) ?? asString(o.kind) ?? String(o.kind ?? "")) : String(o),
          )
          .filter(Boolean)
          .join(",")
      : null);

  const ipVersion =
    asNumber(tcpipObj?.ip_version) ??
    (probeIp?.includes(":") ? 6 : probeIp ? 4 : null);

  const ttlInfo = inferInitialTtl(ttl);
  const ipOverhead = ipVersion === 6 ? 60 : 40;
  const estimatedMtu = mss !== null && mss > 0 ? mss + ipOverhead : null;

  // ALPN беремо лише з ClientHello (JA4). Виводити його з версії HTTP не
  // можна: HTTP/1.1-відповідь не означає, що клієнт не пропонував h2.
  const alpn = ja4Info.alpn;

  return {
    probeSource: "tls_probe",
    probeIp,
    tls: {
      version: tlsVersion,
      offeredVersion,
      negotiatedAlpn: null,
      ja3: ja3Text,
      ja3Hash,
      ja4,
      ja4Raw,
      peetprint,
      alpn,
      ciphersCount: ciphersArr
        ? ciphersArr.length
        : (ja4Info.ciphersCount ?? ja3Counts.ciphers),
      extensionsCount: extensionsArr
        ? extensionsArr.length
        : (ja4Info.extensionsCount ?? ja3Counts.extensions),
      hasGrease: detectGrease(ja3Text, ciphersArr, extensionsArr),
    },
    http: {
      version: httpVersion,
      akamaiFingerprint,
      akamaiHash,
      pseudoHeaderOrder: akamaiParts.pseudoHeaderOrder,
      windowUpdate: akamaiParts.windowUpdate,
      settings: akamaiParts.settings,
      siteNextHopProtocol,
      ja4h: asString(raw.ja4h) ?? null,
      headerOrder: null,
      fingerprintScope: asString(raw.ja4h) ? "request" : "unavailable",
    },
    tcpIp: {
      ipVersion,
      ttl,
      initialTtl: ttlInfo.initialTtl,
      inferredOs: ttlInfo.inferredOs,
      source: tcpSynObj ? "tls_probe_syn" : tcpipObj ? "tls_probe" : null,
      windowSize,
      mss,
      estimatedMtu,
      wscale,
      p0f,
      ja4t: asString(tcpipObj?.ja4t) ?? asString(raw.ja4t) ?? null,
      tcpOptions:
        synOptions ??
        asString(tcpipTcpObj?.options) ??
        asString(tcpipObj?.options) ??
        null,
    },
  };
}
