import type { AutomationSubmission } from "@/modules/automation/types";
import type { HardwareSubmission } from "@/modules/hardware/types";
import type { LieDetectionSubmission } from "@/modules/lieDetection/types";
import {
  canonicalizeIp,
  isPrivateOrLoopbackIp,
  toIsoCountryCode,
} from "@/modules/network/canonical";
import { parsePlatformHint, parseUserAgentSummary } from "@/modules/network/normalize";
import { buildScore } from "@/modules/network/scoring";
import {
  BROWSER_JA4_CIPHER_HASH,
  H2_REFERENCES,
  classifyH2Settings,
  classifyTcpOptions,
  classifyTlsStack,
  tcpFamilyOfClaimedOs,
} from "@/modules/network/references";
import type {
  CheckSeverity,
  ClientContext,
  DnsLeakResult,
  IpIntelResult,
  NetworkAnalysisReport,
  NetworkCategory,
  NetworkCheck,
  NetworkCheckDetail,
  NormalizedTlsH2Tcp,
  WebRtcProbeResult,
} from "@/modules/network/types";

const CATEGORY_LABELS: Record<NetworkCategory, string> = {
  tls: "TLS (JA3 / JA4)",
  http_protocol: "HTTP/2 (Akamai) & HTTP/3",
  tcp_ip: "TCP/IP (p0f / TTL / MTU)",
  ip_intel: "IP & Консистентність",
  dns_leak: "DNS Leak",
  webrtc: "WebRTC Leak",
  realm_consistency: "Main vs Iframe / Workers",
  prototype_tamper: "Прототипи та Proxy",
  headers_js_api: "HTTP Headers vs JS API",
  canvas_fp: "Canvas 2D & Noise",
  webgl_webgpu: "WebGL / WebGL2 / WebGPU",
  audio_fp: "AudioContext",
  fonts_rects: "Шрифти & ClientRects",
  os_env_engine: "ОС, Екран, Голоси, JS Engine",
  automation_cdp: "Автоматизація, WebDriver & CDP",
  behavior_biometrics: "Поведінка та Біометрія",
};

const ANYCAST_DNS_KEYWORDS = [
  "google",
  "cloudflare",
  "quad9",
  "opendns",
  "cisco",
  "nextdns",
  "adguard",
  "controld",
  "control d",
  "mullvad",
];

const ANYCAST_DNS_PREFIXES = [
  "8.8.8.",
  "8.8.4.",
  "1.1.1.",
  "1.0.0.",
  "9.9.9.",
  "149.112.112.",
  "208.67.222.",
  "208.67.220.",
  "76.76.2.",
  "94.140.14.",
  "94.140.15.",
  "2001:4860:4860:",
  "2606:4700:4700:",
  "2620:fe::",
];

const TIMEZONE_ALIASES: Record<string, string> = {
  "europe/kiev": "Europe/Kyiv",
  "asia/calcutta": "Asia/Kolkata",
  "asia/saigon": "Asia/Ho_Chi_Minh",
  "america/buenos_aires": "America/Argentina/Buenos_Aires",
  "us/eastern": "America/New_York",
  "us/central": "America/Chicago",
  "us/mountain": "America/Denver",
  "us/pacific": "America/Los_Angeles",
};

function makeCheck(
  id: string,
  category: NetworkCategory,
  severity: CheckSeverity,
  title: string,
  summary: string,
  details: NetworkCheckDetail[],
): NetworkCheck {
  return {
    id,
    category,
    categoryLabel: CATEGORY_LABELS[category],
    title,
    severity,
    summary,
    details,
  };
}

function canonicalizeTimeZone(tz: string): string {
  const trimmed = tz.trim();
  const alias = TIMEZONE_ALIASES[trimmed.toLowerCase()];
  if (alias) return alias;
  try {
    return new Intl.DateTimeFormat("en-US", { timeZone: trimmed }).resolvedOptions()
      .timeZone;
  } catch {
    return trimmed;
  }
}

function getTimeZoneOffsetMinutes(timeZone: string, date = new Date()): number | null {
  try {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    }).formatToParts(date);

    const map: Record<string, string> = {};
    for (const part of parts) {
      if (part.type !== "literal") {
        map[part.type] = part.value;
      }
    }

    const utcTs = Date.UTC(
      Number(map.year),
      Number(map.month) - 1,
      Number(map.day),
      Number(map.hour),
      Number(map.minute),
      Number(map.second),
    );
    const localUtc = Math.floor(date.getTime() / 1000) * 1000;
    return Math.round((utcTs - localUtc) / 60000);
  } catch {
    return null;
  }
}

function isKnownAnycastDns(ip: string, asnOrIsp: string | undefined): boolean {
  const canonical = canonicalizeIp(ip)?.ip ?? ip.toLowerCase();
  if (ANYCAST_DNS_PREFIXES.some((prefix) => canonical.startsWith(prefix))) {
    return true;
  }
  const lower = (asnOrIsp ?? "").toLowerCase();
  return ANYCAST_DNS_KEYWORDS.some((kw) => lower.includes(kw));
}

export interface AnalyzeNetworkInput {
  /** IP, з якого прийшов запит на сайт (null, якщо лише локальний). */
  httpIp: string | null;
  httpUserAgent: string;
  httpSecChUaPlatform: string | null;
  clientContext: ClientContext;
  tlsH2Tcp: NormalizedTlsH2Tcp;
  ipIntel: IpIntelResult;
  dnsLeak: DnsLeakResult;
  webrtc: WebRtcProbeResult;
  extraChecks?: NetworkCheck[];
  skipBasicHeadersCheck?: boolean;
  lieDetection?: LieDetectionSubmission | null;
  hardware?: HardwareSubmission | null;
  automation?: AutomationSubmission | null;
}

export function analyzeNetworkSignals(
  input: AnalyzeNetworkInput,
): NetworkAnalysisReport {
  const checks: NetworkCheck[] = [];
  const {
    httpIp,
    httpUserAgent,
    httpSecChUaPlatform,
    clientContext,
    tlsH2Tcp,
    ipIntel,
    dnsLeak,
    webrtc,
    extraChecks,
    skipBasicHeadersCheck,
    lieDetection,
    hardware,
    automation,
  } = input;

  const uaSummary = parseUserAgentSummary(
    clientContext.userAgent || httpUserAgent,
    clientContext.uaPlatform || httpSecChUaPlatform,
  );
  const isKnownBrowser = uaSummary.browser !== "unsupported";

  // ---------------------------------------------------------------------------
  // 1. TLS (JA3 / JA4)
  // ---------------------------------------------------------------------------
  const { tls } = tlsH2Tcp;
  const tlsDetails: NetworkCheckDetail[] = [
    { label: "TLS (узгоджено)", value: tls.version ?? "невідомо" },
    { label: "TLS (запропоновано)", value: tls.offeredVersion ?? "невідомо" },
    { label: "JA4", value: tls.ja4 ?? "невідомо" },
    { label: "JA3 Hash", value: tls.ja3Hash ?? "невідомо" },
    { label: "ALPN (ClientHello)", value: tls.alpn ?? "невідомо" },
    ...(tls.negotiatedAlpn
      ? [{ label: "ALPN (узгоджено)", value: tls.negotiatedAlpn }]
      : []),
    {
      label: "Ciphers / Ext",
      value: `${tls.ciphersCount ?? "?"} / ${tls.extensionsCount ?? "?"}`,
    },
    {
      label: "GREASE",
      value: tls.hasGrease === null ? "невідомо" : tls.hasGrease ? "так" : "ні",
    },
    { label: "Джерело", value: tlsH2Tcp.probeSource },
  ];

  if (tlsH2Tcp.probeSource === "unavailable") {
    checks.push(
      makeCheck(
        "tls_unavailable",
        "tls",
        "unknown",
        "TLS-відбиток (JA3 / JA4) недоступний",
        tlsH2Tcp.probeError ??
          "Не вдалося отримати TLS ClientHello від проби або reverse-proxy.",
        tlsDetails,
      ),
    );
  } else {
    const negotiated = tls.version;
    const offered = tls.offeredVersion;
    if (!negotiated && !offered) {
      checks.push(
        makeCheck(
          "tls_version_unknown",
          "tls",
          "unknown",
          "Не вдалося визначити версію TLS",
          "Проба не повернула ні узгоджену версію, ні JA4 з пропозицією клієнта.",
          tlsDetails,
        ),
      );
    } else if (
      isKnownBrowser &&
      ((offered && offered !== "TLS 1.3") || (!offered && negotiated !== "TLS 1.3"))
    ) {
      checks.push(
        makeCheck(
          "tls_downgrade",
          "tls",
          "problem",
          "Клієнт не пропонує TLS 1.3",
          `Найвища запропонована/узгоджена версія — ${offered ?? negotiated}, хоча сучасний ${uaSummary.browser} завжди пропонує TLS 1.3. Типово для нестандартного клієнта або MITM-проксі.`,
          tlsDetails,
        ),
      );
    } else if (isKnownBrowser && negotiated && negotiated !== "TLS 1.3") {
      checks.push(
        makeCheck(
          "tls_negotiated_lower",
          "tls",
          "inaccuracy",
          "Узгоджено нижчу версію TLS, ніж запропонував клієнт",
          `Клієнт пропонував ${offered}, а з'єднання узгоджено як ${negotiated}. Можливий проміжний вузол між браузером і сервером.`,
          tlsDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tls_version_ok",
          "tls",
          "ok",
          "TLS 1.3 узгоджено коректно",
          `Узгоджено ${negotiated ?? offered}.`,
          tlsDetails,
        ),
      );
    }

    const lowCiphers = tls.ciphersCount !== null && tls.ciphersCount < 10;
    const lowExtensions = tls.extensionsCount !== null && tls.extensionsCount < 8;
    const badAlpn = tls.alpn === "none" || tls.alpn === "http/1.1" || tls.alpn === "h1";
    const profileKnown =
      Boolean(tls.ja4 || tls.ja3) || tls.ciphersCount !== null || tls.alpn !== null;

    if (!profileKnown) {
      checks.push(
        makeCheck(
          "tls_profile_incomplete",
          "tls",
          "unknown",
          "Профіль ClientHello не отримано",
          "Немає JA3/JA4, списку шифрів чи ALPN — профіль TLS не перевірено.",
          tlsDetails,
        ),
      );
    } else if (isKnownBrowser && (badAlpn || lowCiphers || lowExtensions)) {
      checks.push(
        makeCheck(
          "tls_profile_anomaly",
          "tls",
          "problem",
          "Аномалія TLS ClientHello (ALPN або набір шифрів)",
          badAlpn
            ? `Перший ALPN у ClientHello — "${tls.alpn}", хоча браузер на HTTPS пропонує h2 першим.`
            : `Замало cipher suites (${tls.ciphersCount}) або розширень (${tls.extensionsCount}) для браузера.`,
          tlsDetails,
        ),
      );
    } else if (
      uaSummary.browser === "chrome" &&
      tls.hasGrease === false
    ) {
      checks.push(
        makeCheck(
          "tls_grease_missing",
          "tls",
          "inaccuracy",
          "Відсутній GREASE у TLS ClientHello",
          `Для ${uaSummary.browser} характерні GREASE-значення у шифрах та розширеннях.`,
          tlsDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tls_fingerprint_ok",
          "tls",
          "ok",
          "Параметри ClientHello без аномалій",
          `Порівняно: ALPN, кількість шифрів/розширень${tls.hasGrease !== null ? ", GREASE" : ""}. JA4: ${tls.ja4 ?? "—"}.`,
          tlsDetails,
        ),
      );
    }
  }

  // Еталон TLS-стеку: маркери BoringSSL (Chrome) / NSS (Firefox) у JA4_r і
  // спільний для обох браузерний набір шифрів (JA4_b).
  if (tlsH2Tcp.probeSource !== "unavailable" && isKnownBrowser) {
    const claimed = uaSummary.browser as "chrome" | "firefox";
    const stack = classifyTlsStack(tls.ja4Raw, tls.hasGrease);
    const cipherHash = tls.ja4?.split("_")[1] ?? null;
    const stackDetails: NetworkCheckDetail[] = [
      ...tlsDetails,
      { label: "JA4_r", value: tls.ja4Raw ?? "невідомо" },
      { label: "Маркери стеку", value: stack?.markers.join(", ") || "немає" },
    ];
    if (!stack) {
      checks.push(
        makeCheck(
          "tls_stack_unknown",
          "tls",
          "unknown",
          "Склад розширень ClientHello невідомий",
          "Немає JA4_r (сирого списку розширень) — TLS-стек з еталоном Chrome/Firefox не звірено.",
          stackDetails,
        ),
      );
    } else if (stack.stack && stack.stack !== claimed) {
      checks.push(
        makeCheck(
          "tls_stack_mismatch",
          "tls",
          "problem",
          `TLS-стек ${stack.stack === "chrome" ? "Chrome" : "Firefox"} під User-Agent ${claimed === "chrome" ? "Chrome" : "Firefox"}`,
          `ClientHello містить маркери ${stack.stack === "chrome" ? "BoringSSL/Chrome" : "NSS/Firefox"} (${stack.markers.join(", ")}), а заявлено ${claimed}. Мережевий стек належить іншому браузеру.`,
          stackDetails,
        ),
      );
    } else if (!stack.stack) {
      checks.push(
        makeCheck(
          "tls_stack_unrecognized",
          "tls",
          "inaccuracy",
          "ClientHello не схожий ні на Chrome, ні на Firefox",
          `У розширеннях немає ні ALPS (Chrome), ні пари record_size_limit + delegated_credentials (Firefox). Так виглядають інші TLS-бібліотеки (Go, Python, OpenSSL) або сильно змінений профіль.`,
          stackDetails,
        ),
      );
    } else if (cipherHash && cipherHash !== BROWSER_JA4_CIPHER_HASH) {
      checks.push(
        makeCheck(
          "tls_cipher_set_unusual",
          "tls",
          "inaccuracy",
          "Набір шифрів відрізняється від еталонного",
          `JA4_b = ${cipherHash}, для актуальних Chrome і Firefox — ${BROWSER_JA4_CIPHER_HASH}. Можлива корпоративна політика шифрів або інша TLS-бібліотека з браузерними розширеннями.`,
          stackDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tls_stack_ok",
          "tls",
          "ok",
          `TLS-стек відповідає ${claimed === "chrome" ? "Chrome" : "Firefox"}`,
          `Маркери: ${stack.markers.join(", ")}; JA4_b ${cipherHash ?? "—"} збігається з еталоном. curl-impersonate та подібні інструменти відтворюють і це — перевірка відсікає лише чужі TLS-стеки.`,
          stackDetails,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 2. HTTP/2 (Akamai FP) & HTTP/3
  // ---------------------------------------------------------------------------
  const { http } = tlsH2Tcp;
  const httpDetails: NetworkCheckDetail[] = [
    { label: "HTTP версія (проба/проксі)", value: http.version ?? "невідомо" },
    {
      label: "Протокол сайту (NextHop)",
      value: http.siteNextHopProtocol ?? "невідомо",
    },
    { label: "Akamai FP", value: http.akamaiFingerprint ?? "невідомо" },
    { label: "Псевдозаголовки", value: http.pseudoHeaderOrder ?? "невідомо" },
    {
      label: "WINDOW_UPDATE",
      value: http.windowUpdate !== null ? String(http.windowUpdate) : "невідомо",
    },
    { label: "JA4H", value: http.ja4h ?? "невідомо" },
    { label: "JA4H scope", value: http.fingerprintScope },
    { label: "Порядок заголовків", value: http.headerOrder ?? "невідомо" },
  ];

  const protoRaw = (http.version ?? "").toLowerCase();
  const connProto: "h3" | "h2" | "h1" | null = /h3|http\/3|quic/.test(protoRaw)
    ? "h3"
    : /h2|http\/2/.test(protoRaw)
      ? "h2"
      : /1\.1|http\/1|h1/.test(protoRaw)
        ? "h1"
        : null;

  if (tlsH2Tcp.probeSource === "unavailable" || connProto === null) {
    checks.push(
      makeCheck(
        "http2_unavailable",
        "http_protocol",
        "unknown",
        "Дані HTTP/2-з'єднання недоступні",
        "Немає даних про протокол і фрейми з'єднання.",
        httpDetails,
      ),
    );
  } else if (connProto === "h3") {
    // HTTP/3 (QUIC) — правила HTTP/2 і TCP до цього з'єднання не застосовні.
    checks.push(
      makeCheck(
        "http3_observed",
        "http_protocol",
        "unknown",
        "З'єднання по HTTP/3 (QUIC)",
        "Правила HTTP/2 (SETTINGS, псевдозаголовки) до QUIC-з'єднання не застосовуються.",
        httpDetails,
      ),
    );
  } else if (connProto === "h1") {
    if (!isKnownBrowser) {
      checks.push(
        makeCheck(
          "http1_unknown_client",
          "http_protocol",
          "unknown",
          "HTTP/1.1 для невідомого клієнта",
          "Тип клієнта не визначено — очікуваний протокол невідомий.",
          httpDetails,
        ),
      );
    } else if (tls.alpn && tls.alpn !== "h2") {
      checks.push(
        makeCheck(
          "http2_downgrade",
          "http_protocol",
          "problem",
          "Клієнт не пропонує HTTP/2",
          `ClientHello не містить h2 першим протоколом (ALPN "${tls.alpn}"), тож з'єднання пішло по HTTP/1.1. Для браузера це нетипово.`,
          httpDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "http1_despite_h2",
          "http_protocol",
          "inaccuracy",
          "З'єднання по HTTP/1.1, хоча клієнт пропонує h2",
          "Клієнт пропонував h2 (або ALPN невідомий), але обмін ішов по HTTP/1.1 — можливий проміжний вузол.",
          httpDetails,
        ),
      );
    }
  } else if (http.pseudoHeaderOrder) {
    const order = http.pseudoHeaderOrder.toLowerCase();
    const expectedOrder =
      uaSummary.browser === "chrome"
        ? ["m,a,s,p"]
        : uaSummary.browser === "firefox"
          ? ["m,p,a,s"]
          : null;

    if (!expectedOrder) {
      checks.push(
        makeCheck(
          "http2_pseudo_unknown_client",
          "http_protocol",
          "unknown",
          "Порядок псевдозаголовків не з чим порівняти",
          `Отримано "${order}", але для клієнта ${uaSummary.browser} еталону немає.`,
          httpDetails,
        ),
      );
    } else if (!expectedOrder.includes(order)) {
      checks.push(
        makeCheck(
          "http2_pseudo_mismatch",
          "http_protocol",
          "problem",
          "Порядок HTTP/2 псевдозаголовків не відповідає браузеру",
          `Отримано "${order}", для ${uaSummary.browser} очікується ${expectedOrder.join(" або ")}. Ознака іншого мережевого стеку під чужим User-Agent.`,
          httpDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "http2_pseudo_order_ok",
          "http_protocol",
          "ok",
          "Порядок псевдозаголовків HTTP/2 відповідає браузеру",
          `Порядок ${order} збігається з очікуваним для ${uaSummary.browser}.`,
          httpDetails,
        ),
      );
    }
  } else {
    checks.push(
      makeCheck(
        "http2_akamai_partial",
        "http_protocol",
        "unknown",
        "Неповний HTTP/2 Akamai Fingerprint",
        "З'єднання по HTTP/2, але порядок псевдозаголовків не виміряно.",
        httpDetails,
      ),
    );
  }

  // Еталон SETTINGS / WINDOW_UPDATE першого HTTP/2-з'єднання.
  if (http.settings && isKnownBrowser && connProto !== "h3") {
    const claimed = uaSummary.browser as "chrome" | "firefox";
    const observedFamily = classifyH2Settings(
      http.settings,
      http.windowUpdate !== null ? String(http.windowUpdate) : null,
    );
    const ref = H2_REFERENCES[claimed];
    const h2RefDetails: NetworkCheckDetail[] = [
      ...httpDetails,
      { label: "SETTINGS (факт.)", value: http.settings },
      { label: "SETTINGS (еталон)", value: `${ref.settings} | ${ref.windowUpdate}` },
    ];
    if (observedFamily === claimed) {
      checks.push(
        makeCheck(
          "http2_settings_ok",
          "http_protocol",
          "ok",
          "HTTP/2 SETTINGS відповідають еталону",
          `SETTINGS і WINDOW_UPDATE збігаються з ${claimed === "chrome" ? "Chrome" : "Firefox"}.`,
          h2RefDetails,
        ),
      );
    } else if (observedFamily) {
      checks.push(
        makeCheck(
          "http2_settings_other_browser",
          "http_protocol",
          "problem",
          "HTTP/2 SETTINGS належать іншому браузеру",
          `SETTINGS (${http.settings} | ${http.windowUpdate ?? "?"}) — еталон ${observedFamily === "chrome" ? "Chrome" : "Firefox"}, а заявлено ${claimed}.`,
          h2RefDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "http2_settings_unusual",
          "http_protocol",
          "inaccuracy",
          "HTTP/2 SETTINGS не збігаються з еталоном",
          `Отримано ${http.settings} | ${http.windowUpdate ?? "?"}, очікується ${ref.settings} | ${ref.windowUpdate}. Так поводяться HTTP-клієнти не з браузера або проміжні проксі з власним HTTP/2.`,
          h2RefDetails,
        ),
      );
    }
  }

  // JA4H оцінюємо лише тоді, коли він належить саме цьому запиту.
  if (http.ja4h && isKnownBrowser && http.fingerprintScope === "request") {
    const ja4hSectionA = http.ja4h.split("_")[0] ?? "";
    const ja4hMatch = ja4hSectionA.match(
      /^[a-z]{2}\d{2}[cn][rn](\d{2})([a-z0-9]{4})$/i,
    );
    if (ja4hMatch) {
      const headerCount = Number(ja4hMatch[1]);
      const lang = (ja4hMatch[2] ?? "").toLowerCase();

      if (Number.isFinite(headerCount) && headerCount < 5) {
        checks.push(
          makeCheck(
            "http_ja4h_sparse_headers",
            "http_protocol",
            "inaccuracy",
            "Замало HTTP-заголовків у JA4H",
            `JA4H цього запиту містить ${headerCount} заголовків (крім Cookie/Referer), що нетипово для ${uaSummary.browser}.`,
            httpDetails,
          ),
        );
      }
      if (lang === "0000") {
        checks.push(
          makeCheck(
            "http_ja4h_no_lang",
            "http_protocol",
            "inaccuracy",
            "Відсутній Accept-Language у JA4H",
            "Запит не містить Accept-Language (мовний маркер JA4H = 0000).",
            httpDetails,
          ),
        );
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 3. TCP/IP (p0f / TTL / Window Size / MSS / MTU)
  // ---------------------------------------------------------------------------
  const { tcpIp } = tlsH2Tcp;
  const tcpDetails: NetworkCheckDetail[] = [
    {
      label: "TTL (спостереж. / початк.)",
      value:
        tcpIp.ttl !== null ? `${tcpIp.ttl} / ~${tcpIp.initialTtl ?? "?"}` : "невідомо",
    },
    { label: "ОС за TCP", value: tcpIp.inferredOs },
    { label: "Заявлена ОС", value: uaSummary.os },
    {
      label: "Window Size (SYN)",
      value: tcpIp.windowSize !== null ? String(tcpIp.windowSize) : "невідомо",
    },
    {
      label: "MSS / Оцінка MTU",
      value: `${tcpIp.mss ?? "?"} / ${tcpIp.estimatedMtu ?? "?"}`,
    },
    { label: "JA4T", value: tcpIp.ja4t ?? "невідомо" },
    {
      label: "WScale",
      value: tcpIp.wscale !== null ? String(tcpIp.wscale) : "невідомо",
    },
    { label: "TCP Options", value: tcpIp.tcpOptions ?? "невідомо" },
    { label: "p0f", value: tcpIp.p0f ?? "немає" },
    { label: "Джерело TCP", value: tcpIp.source ?? "невідомо" },
  ];

  if (tlsH2Tcp.probeSource === "unavailable" || connProto === "h3") {
    checks.push(
      makeCheck(
        "tcp_unavailable",
        "tcp_ip",
        "unknown",
        "TCP/IP параметри недоступні",
        connProto === "h3"
          ? "З'єднання по QUIC (UDP) — TCP SYN відсутній."
          : "Зовнішня проба або проксі не повернули дані TCP SYN.",
        tcpDetails,
      ),
    );
  } else {
    const claimsWindows = uaSummary.os === "windows";
    const claimsUnixLike =
      uaSummary.os === "macos" ||
      uaSummary.os === "linux" ||
      uaSummary.os === "android" ||
      uaSummary.os === "ios";

    if (tcpIp.ttl === null) {
      checks.push(
        makeCheck(
          "tcp_ttl_unknown",
          "tcp_ip",
          "unknown",
          "TTL SYN-пакета не виміряно",
          "Немає точного збігу SYN для цього з'єднання — TTL не порівнюється з ОС.",
          tcpDetails,
        ),
      );
    } else if (claimsWindows && tcpIp.inferredOs === "linux_or_macos") {
      checks.push(
        makeCheck(
          "tcp_ttl_os_mismatch",
          "tcp_ip",
          "problem",
          "TCP-стек не відповідає Windows",
          `Заявлено Windows, але TTL (${tcpIp.ttl}, початковий ~${tcpIp.initialTtl}) і параметри SYN характерні для Linux/macOS. Буває і тоді, коли TCP-з'єднання встановлює проксі/VPN-вузол.`,
          tcpDetails,
        ),
      );
    } else if (claimsUnixLike && tcpIp.inferredOs === "windows") {
      checks.push(
        makeCheck(
          "tcp_ttl_os_mismatch",
          "tcp_ip",
          "problem",
          "TCP-стек не відповідає заявленій ОС",
          `Заявлено ${uaSummary.os}, але початковий TTL (~${tcpIp.initialTtl}, факт. ${tcpIp.ttl}) відповідає стеку Windows.`,
          tcpDetails,
        ),
      );
    } else if (tcpIp.inferredOs === "network_device") {
      checks.push(
        makeCheck(
          "tcp_ttl_unusual",
          "tcp_ip",
          "inaccuracy",
          "Нетиповий початковий TCP TTL (~255)",
          `Зафіксовано високий TTL (${tcpIp.ttl}), нехарактерний для користувацьких ОС.`,
          tcpDetails,
        ),
      );
    } else if (tcpIp.inferredOs === "unknown" || uaSummary.os === "other") {
      checks.push(
        makeCheck(
          "tcp_ttl_unclassified",
          "tcp_ip",
          "unknown",
          "TTL не класифіковано",
          "ОС за TCP або заявлену ОС не визначено — порівняння неможливе.",
          tcpDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tcp_ttl_ok",
          "tcp_ip",
          "ok",
          "TCP TTL відповідає заявленій ОС",
          `Початковий TTL (~${tcpIp.initialTtl}) узгоджується з ${uaSummary.os}.`,
          tcpDetails,
        ),
      );
    }

    // Порядок TCP-опцій SYN — підпис мережевого стеку ОС, незалежний від TTL.
    const optionsFamily = classifyTcpOptions(tcpIp.tcpOptions);
    const claimedFamily = tcpFamilyOfClaimedOs(uaSummary.os);
    if (!tcpIp.tcpOptions) {
      checks.push(
        makeCheck(
          "tcp_options_unknown",
          "tcp_ip",
          "unknown",
          "TCP-опції SYN не виміряно",
          "Немає захопленого SYN цього з'єднання — порядок опцій з ОС не звірено.",
          tcpDetails,
        ),
      );
    } else if (!optionsFamily || !claimedFamily) {
      checks.push(
        makeCheck(
          "tcp_options_unclassified",
          "tcp_ip",
          "unknown",
          "Порядок TCP-опцій не класифіковано",
          `Опції ${tcpIp.tcpOptions} не збігаються з еталонами Windows/Linux/macOS або заявлену ОС не визначено.`,
          tcpDetails,
        ),
      );
    } else if (optionsFamily !== claimedFamily) {
      checks.push(
        makeCheck(
          "tcp_options_os_mismatch",
          "tcp_ip",
          "problem",
          "Порядок TCP-опцій SYN не відповідає заявленій ОС",
          `Опції ${tcpIp.tcpOptions} — підпис ${optionsFamily}, а заявлено ${uaSummary.os}. TCP-з'єднання відкрила інша ОС: проксі/VPN-вузол або підмінений User-Agent.`,
          tcpDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tcp_options_ok",
          "tcp_ip",
          "ok",
          "Порядок TCP-опцій відповідає заявленій ОС",
          `Опції ${tcpIp.tcpOptions} — підпис ${optionsFamily}.`,
          tcpDetails,
        ),
      );
    }

    // RTT: TCP-рукостискання (сервер ↔ той, хто відкрив TCP) проти HTTP RTT з
    // браузера (браузер ↔ сервер). Для HTTP/SOCKS-проксі перше — до вихідного
    // вузла, друге — повний шлях через проксі, тож розрив виходить великим.
    const tcpRtt = tcpIp.rttMs ?? null;
    const httpRtt = clientContext.httpRttMs ?? null;
    const rttDetails: NetworkCheckDetail[] = [
      { label: "TCP RTT (сервер)", value: tcpRtt !== null ? `${tcpRtt} мс` : "невідомо" },
      { label: "HTTP RTT (браузер, мін.)", value: httpRtt !== null ? `${httpRtt} мс` : "невідомо" },
    ];
    if (tcpRtt === null || httpRtt === null) {
      checks.push(
        makeCheck(
          "rtt_unknown",
          "tcp_ip",
          "unknown",
          "RTT не порівняно",
          tcpRtt === null
            ? "Проксі не передав RTT TCP-рукостискання."
            : "Браузер не дав Resource Timing для HTTP RTT.",
          rttDetails,
        ),
      );
    } else {
      const gap = httpRtt - tcpRtt;
      if (gap > Math.max(RTT_GAP_MIN_MS, tcpRtt * 2)) {
        checks.push(
          makeCheck(
            "rtt_proxy_gap",
            "tcp_ip",
            "inaccuracy",
            "Браузер значно далі від сервера, ніж TCP-вузол",
            `HTTP RTT з браузера ${httpRtt} мс, а RTT TCP-рукостискання ${tcpRtt} мс (розрив ${gap.toFixed(1)} мс). TCP-з'єднання відкрив проміжний вузол (HTTP/SOCKS-проксі), ближчий до сервера. Корпоративні проксі дають те саме.`,
            rttDetails,
          ),
        );
      } else {
        checks.push(
          makeCheck(
            "rtt_ok",
            "tcp_ip",
            "ok",
            "RTT браузера узгоджується з TCP",
            `HTTP RTT ${httpRtt} мс проти TCP RTT ${tcpRtt} мс — проміжного вузла з окремим TCP-з'єднанням не видно.`,
            rttDetails,
          ),
        );
      }
    }

    // MTU — характеристика маршруту, а не доказ підміни.
    if (tcpIp.estimatedMtu === null) {
      checks.push(
        makeCheck(
          "tcp_mtu_unknown",
          "tcp_ip",
          "unknown",
          "TCP MSS/MTU не визначено",
          "Відсутнє значення MSS у TCP-сигнатурі.",
          tcpDetails,
        ),
      );
    } else if (tcpIp.estimatedMtu < 1440) {
      checks.push(
        makeCheck(
          tcpIp.estimatedMtu < 1360 ? "tcp_mtu_tunnel" : "tcp_mtu_reduced",
          "tcp_ip",
          "inaccuracy",
          "Знижений MTU маршруту",
          `Оцінений MTU ${tcpIp.estimatedMtu} байт (MSS ${tcpIp.mss}). Характерно для VPN/тунелю, але також для PPPoE, мобільних мереж і деяких провайдерів.`,
          tcpDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "tcp_mtu_ok",
          "tcp_ip",
          "ok",
          "TCP MSS / MTU у межах норми",
          `Оцінений MTU ${tcpIp.estimatedMtu} байт (MSS ${tcpIp.mss}).`,
          tcpDetails,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 4. IP Intelligence & Consistency
  // ---------------------------------------------------------------------------
  const ipDetails: NetworkCheckDetail[] = [
    { label: "HTTP IP", value: httpIp ?? "невідомо" },
    { label: "TLS Probe IP", value: tlsH2Tcp.probeIp ?? "невідомо" },
    { label: "IP для геоданих", value: ipIntel.ip ?? "невідомо" },
    { label: "Тип IP", value: ipIntel.ipType },
    {
      label: "Країна / Місто",
      value: [ipIntel.countryCode, ipIntel.country, ipIntel.city].filter(Boolean).join(", ") || "невідомо",
    },
    {
      label: "ASN / ISP",
      value: [ipIntel.asn, ipIntel.isp].filter(Boolean).join(" — ") || "невідомо",
    },
    ...(typeof ipIntel.fraudScore === "number"
      ? [{ label: "Fraud Score (IPQS)", value: `${ipIntel.fraudScore} / 100` }]
      : []),
    ...(ipIntel.conflicts && ipIntel.conflicts.length > 0
      ? [{ label: "Конфлікти джерел", value: ipIntel.conflicts.join("; ") }]
      : []),
    { label: "Джерело", value: ipIntel.source },
  ];

  const nonResidential =
    ipIntel.ipType === "tor" ||
    ipIntel.ipType === "vpn" ||
    ipIntel.ipType === "proxy" ||
    ipIntel.ipType === "datacenter";
  const typeConflicted = (ipIntel.conflicts ?? []).some((c) =>
    c.startsWith(ipIntel.ipType === "datacenter" ? "datacenter" : ipIntel.ipType),
  );

  if (nonResidential) {
    checks.push(
      makeCheck(
        "ip_non_residential",
        "ip_intel",
        typeConflicted ? "inaccuracy" : "problem",
        `IP розпізнано як ${ipIntel.ipType.toUpperCase()}`,
        `Адреса ${ipIntel.ip} має ознаки ${ipIntel.ipType}${typeConflicted ? ", але джерела розходяться (див. конфлікти)" : ""}.`,
        ipDetails,
      ),
    );
  } else if (ipIntel.ipType === "unknown") {
    checks.push(
      makeCheck(
        "ip_intel_unknown",
        "ip_intel",
        "unknown",
        "Тип IP не підтверджено",
        ipIntel.error ??
          "Джерела не дали позитивного підтвердження типу мережі (ISP / мобільна / хостинг).",
        ipDetails,
      ),
    );
  } else if (typeof ipIntel.fraudScore === "number" && ipIntel.fraudScore >= 85) {
    checks.push(
      makeCheck(
        "ip_high_fraud_score",
        "ip_intel",
        "problem",
        `Високий Fraud Score IP (${ipIntel.fraudScore}/100)`,
        `IPQualityScore оцінив адресу ${ipIntel.ip} як високоризикову.`,
        ipDetails,
      ),
    );
  } else if (
    ipIntel.isAbuser ||
    (typeof ipIntel.fraudScore === "number" && ipIntel.fraudScore >= 75)
  ) {
    checks.push(
      makeCheck(
        "ip_abuser",
        "ip_intel",
        "inaccuracy",
        "IP має позначку ризику або підвищений Fraud Score",
        `Тип мережі ${ipIntel.ipType}, але адреса має негативну репутацію (abuser=${ipIntel.isAbuser}, fraudScore=${ipIntel.fraudScore ?? "—"}).`,
        ipDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "ip_type_ok",
        "ip_intel",
        "ok",
        `${ipIntel.ipType === "mobile" ? "Мобільна" : "Провайдерська (ISP)"} мережа`,
        `Адреса ${ipIntel.ip} належить ${ipIntel.isp ?? ipIntel.asn ?? "провайдеру"}; джерела без ознак хостингу, VPN чи проксі.`,
        ipDetails,
      ),
    );
  }

  // Split IP: лише для двох незалежних спостережень (сайт ↔ зовнішня проба).
  const httpCanon = canonicalizeIp(httpIp);
  const probeCanon = canonicalizeIp(tlsH2Tcp.probeIp);
  if (
    httpCanon &&
    probeCanon &&
    !isPrivateOrLoopbackIp(httpCanon.ip) &&
    !isPrivateOrLoopbackIp(probeCanon.ip)
  ) {
    if (httpCanon.ip === probeCanon.ip) {
      checks.push(
        makeCheck(
          "ip_consistency_ok",
          "ip_intel",
          "ok",
          "Сайт і зовнішня проба бачать одну IP-адресу",
          `Обидва спостереження: ${httpCanon.ip}.`,
          ipDetails,
        ),
      );
    } else if (httpCanon.family !== probeCanon.family) {
      checks.push(
        makeCheck(
          "ip_dual_stack",
          "ip_intel",
          "inaccuracy",
          "Різні сімейства адрес (IPv4 / IPv6)",
          `Сайт бачить IPv${httpCanon.family} ${httpCanon.ip}, проба — IPv${probeCanon.family} ${probeCanon.ip}. Можливий звичайний dual-stack; адреси різних сімейств напряму не порівнюються.`,
          ipDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "ip_split_mismatch",
          "ip_intel",
          "problem",
          "Розбіжність публічної IP-адреси (Split Routing)",
          `Сайт бачить ${httpCanon.ip}, а зовнішня TLS-проба — ${probeCanon.ip}. Можливий селективний проксі або розсинхронізація тунелю.`,
          ipDetails,
        ),
      );
    }
  }

  // Timezone consistency
  const browserTz = clientContext.timezone?.trim() || "";
  const ipTz = ipIntel.timezone?.trim() || "";
  const measuredAt = clientContext.measuredAt ? new Date(clientContext.measuredAt) : new Date();
  const tzMoment = Number.isNaN(measuredAt.getTime()) ? new Date() : measuredAt;

  // (а) Фактичний зсув JS vs назва зони браузера на той самий момент.
  if (browserTz && Number.isFinite(clientContext.timezoneOffsetMinutes)) {
    const expected = getTimeZoneOffsetMinutes(canonicalizeTimeZone(browserTz), tzMoment);
    if (expected !== null && expected !== clientContext.timezoneOffsetMinutes) {
      checks.push(
        makeCheck(
          "timezone_offset_inconsistent",
          "ip_intel",
          "problem",
          "Зсув часу не відповідає назві часового поясу",
          `Intl повідомляє ${browserTz} (UTC${formatOffset(expected)} на момент вимірювання), а Date.getTimezoneOffset дає UTC${formatOffset(clientContext.timezoneOffsetMinutes)}. Ознака часткової підміни часового поясу.`,
          [
            { label: "Intl timeZone", value: browserTz },
            { label: "Очікуваний зсув", value: `UTC${formatOffset(expected)}` },
            {
              label: "Фактичний зсув",
              value: `UTC${formatOffset(clientContext.timezoneOffsetMinutes)}`,
            },
            { label: "Момент", value: tzMoment.toISOString() },
          ],
        ),
      );
    }
  }

  // (б) Зона браузера vs геолокація IP.
  if (!ipTz || !browserTz) {
    checks.push(
      makeCheck(
        "timezone_unavailable",
        "ip_intel",
        "unknown",
        "Неможливо звірити часовий пояс браузера та IP",
        `Часовий пояс браузера: ${browserTz || "невідомо"}, IP: ${ipTz || "невідомо"}.`,
        [
          { label: "Браузер TZ", value: browserTz || "невідомо" },
          { label: "IP TZ", value: ipTz || "невідомо" },
        ],
      ),
    );
  } else {
    const canonBrowserTz = canonicalizeTimeZone(browserTz);
    const canonIpTz = canonicalizeTimeZone(ipTz);
    const browserOffset = Number.isFinite(clientContext.timezoneOffsetMinutes)
      ? clientContext.timezoneOffsetMinutes
      : getTimeZoneOffsetMinutes(canonBrowserTz, tzMoment);
    const ipOffset = getTimeZoneOffsetMinutes(canonIpTz, tzMoment);

    const tzDetails: NetworkCheckDetail[] = [
      { label: "Браузер TZ", value: `${browserTz} (UTC${formatOffset(browserOffset)})` },
      { label: "IP TZ", value: `${ipTz} (UTC${formatOffset(ipOffset)})` },
    ];

    if (browserOffset !== null && ipOffset !== null && browserOffset !== ipOffset) {
      checks.push(
        makeCheck(
          "timezone_offset_mismatch",
          "ip_intel",
          "problem",
          "Часовий пояс браузера не відповідає геолокації IP",
          `Браузер: ${browserTz} (UTC${formatOffset(browserOffset)}), IP: ${ipTz} (UTC${formatOffset(ipOffset)}).`,
          tzDetails,
        ),
      );
    } else if (canonBrowserTz !== canonIpTz) {
      checks.push(
        makeCheck(
          "timezone_zone_diff",
          "ip_intel",
          "inaccuracy",
          "Однаковий UTC-зсув, різні часові зони",
          `Зона браузера (${canonBrowserTz}) відрізняється від зони IP (${canonIpTz}).`,
          tzDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "timezone_ok",
          "ip_intel",
          "ok",
          "Часовий пояс браузера збігається з IP",
          `Обидва вказують на ${canonBrowserTz}; фактичний зсув JS збігається.`,
          tzDetails,
        ),
      );
    }
  }

  // HTTP Headers vs JS Navigator (пропускається, коли активні глибокі 2B-перевірки)
  if (!skipBasicHeadersCheck) {
    const headerUa = httpUserAgent.trim();
    const jsUa = clientContext.userAgent.trim();
    const headerPlatformOs = parsePlatformHint(httpSecChUaPlatform);
    const jsPlatformOs = parsePlatformHint(
      clientContext.uaPlatform || clientContext.platform,
    );

    const uaMismatch = Boolean(headerUa && jsUa && headerUa !== jsUa);
    const platformMismatch =
      headerPlatformOs !== "other" &&
      jsPlatformOs !== "other" &&
      headerPlatformOs !== jsPlatformOs;

    if (uaMismatch || platformMismatch) {
      checks.push(
        makeCheck(
          "headers_vs_js_mismatch",
          "ip_intel",
          "problem",
          "Розбіжність між HTTP-заголовками та JS API",
          uaMismatch
            ? "HTTP-заголовок User-Agent відрізняється від navigator.userAgent."
            : `HTTP Sec-CH-UA-Platform (${httpSecChUaPlatform}) суперечить JS платформі (${clientContext.uaPlatform || clientContext.platform}).`,
          [
            { label: "HTTP UA", value: headerUa || "—" },
            { label: "JS UA", value: jsUa || "—" },
            { label: "Sec-CH-UA-Platform", value: httpSecChUaPlatform ?? "—" },
            {
              label: "JS Platform",
              value: clientContext.uaPlatform || clientContext.platform || "—",
            },
          ],
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "headers_vs_js_ok",
          "ip_intel",
          "ok",
          "HTTP-заголовки узгоджені з JS-оточенням",
          "User-Agent і Client Hints збігаються між серверними заголовками та клієнтським JS.",
          [
            {
              label: "Браузер",
              value: `${uaSummary.browser} ${uaSummary.browserVersion ?? ""}`.trim(),
            },
            { label: "Платформа", value: uaSummary.os },
          ],
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 5. DNS (географія резолверів)
  // ---------------------------------------------------------------------------
  const clientCountry = toIsoCountryCode(ipIntel.countryCode ?? ipIntel.country);
  const resolverGeo = dnsLeak.resolvers.map((r) => ({
    ...r,
    iso: toIsoCountryCode(r.countryCode ?? r.country),
  }));
  const dnsDetails: NetworkCheckDetail[] = [
    { label: "Провайдер тесту", value: dnsLeak.provider },
    { label: "Країна IP (ISO)", value: clientCountry ?? "невідомо" },
    { label: "Кількість резолверів", value: String(dnsLeak.resolvers.length) },
    ...resolverGeo.slice(0, 5).map((r, idx) => ({
      label: `DNS #${idx + 1}`,
      value: [r.ip, r.iso ?? "країна невідома", r.asn].filter(Boolean).join(" • "),
    })),
  ];

  if (dnsLeak.status === "error" || dnsLeak.resolvers.length === 0) {
    checks.push(
      makeCheck(
        "dns_unavailable",
        "dns_leak",
        "unknown",
        "DNS-резолвери не вдалося визначити",
        dnsLeak.error ?? "Мережа не повернула DNS-запитів до тестового піддомену.",
        dnsDetails,
      ),
    );
  } else if (!clientCountry) {
    checks.push(
      makeCheck(
        "dns_no_client_geo",
        "dns_leak",
        "unknown",
        "Країна IP невідома — DNS не з чим порівняти",
        `Виявлено ${dnsLeak.resolvers.length} резолвер(ів), але країну клієнта не визначено.`,
        dnsDetails,
      ),
    );
  } else {
    const known = resolverGeo.filter((r) => r.iso);
    const mismatched = known.filter((r) => r.iso !== clientCountry);
    const mismatchedNonAnycast = mismatched.filter(
      (r) => !isKnownAnycastDns(r.ip, r.asn ?? r.isp),
    );
    const unknownCount = resolverGeo.length - known.length;

    if (known.length === 0) {
      checks.push(
        makeCheck(
          "dns_geo_unknown",
          "dns_leak",
          "unknown",
          "Географія DNS-резолверів невідома",
          `Для жодного з ${resolverGeo.length} резолверів країну не визначено.`,
          dnsDetails,
        ),
      );
    } else if (mismatchedNonAnycast.length > 0) {
      checks.push(
        makeCheck(
          "dns_geo_mismatch",
          "dns_leak",
          "inaccuracy",
          "DNS-резолвер з іншої країни (можливий DNS-витік)",
          `Резолвери ${mismatchedNonAnycast.map((r) => `${r.ip} (${r.iso})`).join(", ")} не збігаються з країною IP (${clientCountry}). Географія DNS сама по собі не доводить витік: потрібна відома конфігурація DNS проксі/VPN.`,
          dnsDetails,
        ),
      );
    } else if (mismatched.length > 0) {
      checks.push(
        makeCheck(
          "dns_anycast_mismatch",
          "dns_leak",
          "inaccuracy",
          "Публічний Anycast DNS з іншої країни",
          `Публічний DNS (${mismatched.map((r) => `${r.ip} — ${r.iso}`).join(", ")}) географічно відрізняється від країни IP (${clientCountry}).`,
          dnsDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "dns_ok",
          "dns_leak",
          "ok",
          "Географія DNS збігається з IP",
          `${known.length} із ${resolverGeo.length} резолверів мають країну ${clientCountry}${unknownCount > 0 ? `; для ${unknownCount} країна невідома` : ""}.`,
          dnsDetails,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 6. WebRTC
  // ---------------------------------------------------------------------------
  const webrtcPublic = Array.from(
    new Map(
      webrtc.publicIps
        .map((ip) => canonicalizeIp(ip))
        .filter((c): c is NonNullable<typeof c> => Boolean(c))
        .map((c) => [c.ip, c] as const),
    ).values(),
  );
  const webrtcDetails: NetworkCheckDetail[] = [
    { label: "Підтримка", value: webrtc.supported ? "так" : "ні" },
    { label: "Стан збору ICE", value: webrtc.gatheringStatus ?? "невідомо" },
    {
      label: "Публічні IP",
      value: webrtcPublic.length > 0 ? webrtcPublic.map((c) => c.ip).join(", ") : "немає",
    },
    {
      label: "Локальні LAN IP",
      value: webrtc.localIps.length > 0 ? webrtc.localIps.join(", ") : "немає",
    },
    {
      label: "mDNS (.local)",
      value: webrtc.mdnsHosts.length > 0 ? webrtc.mdnsHosts.join(", ") : "немає",
    },
    {
      label: "Типи кандидатів",
      value: webrtc.candidateTypes.length > 0 ? webrtc.candidateTypes.join(", ") : "немає",
    },
  ];

  // Еталонні адреси: те, що бачить сайт, і те, що бачить зовнішня проба.
  const referenceIps = [httpCanon, probeCanon].filter(
    (c): c is NonNullable<typeof c> => Boolean(c && !isPrivateOrLoopbackIp(c.ip)),
  );

  if (!webrtc.supported) {
    checks.push(
      makeCheck(
        "webrtc_unsupported",
        "webrtc",
        "inaccuracy",
        "WebRTC вимкнено або не підтримується",
        webrtc.error ?? "RTCPeerConnection недоступний у браузері.",
        webrtcDetails,
      ),
    );
  } else if (webrtc.gatheringStatus === "offer_error") {
    checks.push(
      makeCheck(
        "webrtc_offer_error",
        "webrtc",
        "unknown",
        "WebRTC: помилка createOffer",
        webrtc.error ?? "Не вдалося створити SDP offer — збір кандидатів не відбувся.",
        webrtcDetails,
      ),
    );
  } else if (webrtc.blockedOrEmpty) {
    checks.push(
      makeCheck(
        "webrtc_blocked",
        "webrtc",
        "inaccuracy",
        "WebRTC не повернув жодного ICE-кандидата",
        webrtc.gatheringStatus === "timeout"
          ? "Збір кандидатів не завершився за 3,5 с. Можливе блокування WebRTC розширенням/антидетектом або UDP мережею."
          : "Збір завершено без кандидатів — типово для жорсткого блокування WebRTC.",
        webrtcDetails,
      ),
    );
  } else if (webrtcPublic.length === 0) {
    checks.push(
      makeCheck(
        "webrtc_no_srflx",
        "webrtc",
        "inaccuracy",
        "WebRTC не розкрив публічний IP (лише локальні/mDNS)",
        "Кандидати STUN (srflx) відсутні — UDP через проксі заблоковано або WebRTC обмежено політикою.",
        webrtcDetails,
      ),
    );
  } else if (referenceIps.length === 0) {
    checks.push(
      makeCheck(
        "webrtc_no_reference",
        "webrtc",
        "unknown",
        "Немає публічного HTTP IP для порівняння з WebRTC",
        `WebRTC повернув ${webrtcPublic.map((c) => c.ip).join(", ")}, але сайт і проба не мають порівнянної публічної адреси.`,
        webrtcDetails,
      ),
    );
  } else {
    const refSet = new Set(referenceIps.map((c) => c.ip));
    const refFamilies = new Set(referenceIps.map((c) => c.family));
    const unmatched = webrtcPublic.filter((c) => !refSet.has(c.ip));
    const sameFamilyLeaks = unmatched.filter((c) => refFamilies.has(c.family));
    const otherFamily = unmatched.filter((c) => !refFamilies.has(c.family));

    if (sameFamilyLeaks.length > 0) {
      checks.push(
        makeCheck(
          "webrtc_public_leak",
          "webrtc",
          "problem",
          "WebRTC розкриває іншу публічну IP-адресу",
          `WebRTC: ${sameFamilyLeaks.map((c) => c.ip).join(", ")}; сайт/проба: ${referenceIps.map((c) => c.ip).join(", ")}. Адреси одного сімейства не збігаються — STUN іде повз проксі.`,
          webrtcDetails,
        ),
      );
    } else if (otherFamily.length > 0) {
      checks.push(
        makeCheck(
          "webrtc_other_family",
          "webrtc",
          "inaccuracy",
          "WebRTC повернув адресу іншого сімейства (IPv4/IPv6)",
          `WebRTC: ${otherFamily.map((c) => `IPv${c.family} ${c.ip}`).join(", ")}; сайт бачить ${referenceIps.map((c) => `IPv${c.family} ${c.ip}`).join(", ")}. Можливий dual-stack, але й витік IPv6 повз IPv4-проксі — перевірте вручну.`,
          webrtcDetails,
        ),
      );
    } else if (webrtc.localIps.length > 0) {
      checks.push(
        makeCheck(
          "webrtc_local_ip",
          "webrtc",
          "inaccuracy",
          "WebRTC розкриває локальну LAN IP-адресу",
          `Відкритий локальний IP (${webrtc.localIps.join(", ")}) замість маскування через mDNS (.local).`,
          webrtcDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "webrtc_ok",
          "webrtc",
          "ok",
          "WebRTC-адреса збігається з HTTP IP",
          `Публічний WebRTC IP (${webrtcPublic.map((c) => c.ip).join(", ")}) збігається з адресою сайту/проби; локальні адреси приховано.`,
          webrtcDetails,
        ),
      );
    }
  }

  if (extraChecks && extraChecks.length > 0) {
    checks.push(...extraChecks);
  }

  // ---------------------------------------------------------------------------
  // Групування та оцінка
  // ---------------------------------------------------------------------------
  // Підтримуються лише Chrome і Firefox: для іншого браузера правила,
  // відкалібровані під ці два рушії, не застосовуються взагалі.
  if (!isKnownBrowser) {
    checks.length = 0;
    checks.push(
      makeCheck(
        "browser_unsupported",
        "headers_js_api",
        "unknown",
        "Браузер не підтримується",
        "Інспектор перевіряє лише Google Chrome і Mozilla Firefox (настільні). Для цього браузера перевірки не виконуються.",
        [{ label: "User-Agent", value: clientContext.userAgent || httpUserAgent || "—" }],
      ),
    );
  }

  const problems = checks.filter((c) => c.severity === "problem");
  const inaccuracies = checks.filter((c) => c.severity === "inaccuracy");
  const ok = checks.filter((c) => c.severity === "ok");
  const unknown = checks.filter((c) => c.severity === "unknown");
  const scoring = buildScore(checks);

  return {
    timestamp: new Date().toISOString(),
    rulesVersion: RULES_VERSION,
    score: scoring.score,
    scoring,
    summary: {
      problems: problems.length,
      inaccuracies: inaccuracies.length,
      ok: ok.length,
      unknown: unknown.length,
    },
    meta: {
      httpIp,
      probeIp: tlsH2Tcp.probeIp,
      ipType: ipIntel.ipType,
      country: ipIntel.country ?? null,
      countryCode: clientCountry,
      asn: ipIntel.asn ?? null,
      isp: ipIntel.isp ?? null,
      protocol: tlsH2Tcp.http.siteNextHopProtocol ?? tlsH2Tcp.http.version ?? null,
      claimedBrowser: `${uaSummary.browser}${uaSummary.browserVersion ? ` ${uaSummary.browserVersion}` : ""}`,
      claimedOs: uaSummary.os,
    },
    grouped: {
      problems,
      inaccuracies,
      ok,
      unknown,
    },
    raw: {
      tlsH2Tcp,
      ipIntel,
      dnsLeak,
      webrtc,
      lieDetection: lieDetection ?? null,
      hardware: hardware ?? null,
      automation: automation ?? null,
    },
  };
}

/** Мінімальний розрив HTTP RTT − TCP RTT, з якого він вважається суттєвим. */
const RTT_GAP_MIN_MS = 40;

export const RULES_VERSION = "2026.12.13-2";

function formatOffset(minutes: number | null): string {
  if (minutes === null || !Number.isFinite(minutes)) return "?";
  const sign = minutes >= 0 ? "+" : "-";
  const abs = Math.abs(minutes);
  const h = Math.floor(abs / 60);
  const m = abs % 60;
  return `${sign}${h}${m ? `:${String(m).padStart(2, "0")}` : ""}`;
}
