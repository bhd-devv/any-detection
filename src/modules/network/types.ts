import type { AutomationSubmission } from "@/modules/automation/types";
import type { HardwareSubmission } from "@/modules/hardware/types";
import type { LieDetectionSubmission } from "@/modules/lieDetection/types";

/**
 * problem    — підтверджена суперечність між незалежними джерелами;
 * inaccuracy — нетипова характеристика / слабкий сигнал;
 * ok         — дані зібрано й порівняно, збіг;
 * unknown    — бракує даних, не застосовується або помилка вимірювання
 *              (не впливає на бал, зменшує покриття).
 */
export type CheckSeverity = "problem" | "inaccuracy" | "ok" | "unknown";

export type NetworkCategory =
  | "tls"
  | "http_protocol"
  | "tcp_ip"
  | "ip_intel"
  | "dns_leak"
  | "webrtc"
  | "realm_consistency"
  | "prototype_tamper"
  | "headers_js_api"
  | "canvas_fp"
  | "webgl_webgpu"
  | "audio_fp"
  | "fonts_rects"
  | "os_env_engine"
  | "automation_cdp"
  | "behavior_biometrics";

export interface NetworkCheckDetail {
  label: string;
  value: string;
}

export interface NetworkCheck {
  id: string;
  category: NetworkCategory;
  categoryLabel: string;
  title: string;
  severity: CheckSeverity;
  summary: string;
  details: NetworkCheckDetail[];
}

/**
 * Підтримуються лише Chrome і Firefox. Усе інше (Safari, Edge, Opera, мобільні
 * WebKit-обгортки…) — unsupported: такі браузери не перевіряються.
 */
export type ClaimedBrowser = "chrome" | "firefox" | "unsupported";
export type ClaimedOs =
  | "windows"
  | "macos"
  | "linux"
  | "android"
  | "ios"
  | "other";

export interface UserAgentSummary {
  browser: ClaimedBrowser;
  browserVersion: number | null;
  os: ClaimedOs;
}

export type InferredTcpOs =
  | "windows"
  | "linux_or_macos"
  | "network_device"
  | "unknown";

export interface NormalizedTlsH2Tcp {
  probeSource: "proxy_headers" | "tls_probe" | "unavailable";
  /** IP, який бачить зовнішня TLS-проба (незалежне від сайту спостереження). */
  probeIp: string | null;
  probeError?: string;
  tls: {
    /** Узгоджена версія TLS (результат handshake), нормалізована. */
    version: string | null;
    /** Найвища версія, запропонована клієнтом у ClientHello (з JA4). */
    offeredVersion: string | null;
    /** Узгоджений ALPN (від проксі); alpn — перший запропонований клієнтом. */
    negotiatedAlpn: string | null;
    ja3: string | null;
    ja3Hash: string | null;
    ja4: string | null;
    ja4Raw: string | null;
    peetprint: string | null;
    alpn: string | null;
    ciphersCount: number | null;
    extensionsCount: number | null;
    hasGrease: boolean | null;
    supportedGroups?: string[] | null;
    certCompression?: string[] | null;
    hasEch?: boolean | null;
    hasPqKeyExchange?: boolean | null;
    hasLegacyKyber?: boolean | null;
    firstCipher?: string | null;
    keyShareGroups?: string[] | null;
    keyShareLen?: number | null;
    hasPqKeyShare?: boolean | null;
    hasPadding?: boolean | null;
    extOrder?: string | null;
    extOrderChanged?: boolean | null;
    connCount?: number | null;
    sessionIdLen?: number | null;
    hasSessionTicket?: boolean | null;
    hasPsk?: boolean | null;
    hasEarlyData?: boolean | null;
    pskModes?: string | null;
    didResume?: boolean | null;
    handshakeRttMs?: number | null;
  };
  http: {
    version: string | null;
    akamaiFingerprint: string | null;
    akamaiHash: string | null;
    pseudoHeaderOrder: string | null;
    windowUpdate: number | null;
    settings: string | null;
    siteNextHopProtocol: string | null;
    ja4h: string | null;
    headerOrder: string | null;
    /** request — JA4H саме цього запиту; connection — лише першого запиту з'єднання. */
    fingerprintScope: "request" | "connection" | "unavailable";
    headerPriority?: string | null;
    initialWindowSize?: number | null;
    connWindowUpdateCount?: number | null;
    streamWindowUpdateCount?: number | null;
    streamWindowUpdates?: string | null;
    hasTeTrailers?: boolean | null;
    hpackHuffman?: boolean | null;
    hpackStats?: string | null;
    navAccept?: string | null;
    navHeaderOrder?: string | null;
    navSecFetchUser?: string | null;
    navUpgradeInsecureRequests?: string | null;
    navPriority?: string | null;
    reqPriority?: string | null;
  };
  quic?: {
    version: string | null;
    ja4: string | null;
    ja4Raw: string | null;
    transportParams: string | null;
    hasGreaseBit: boolean | null;
    hasGoogleParam: boolean | null;
    initialMaxData: number | null;
    maxIdleTimeout: number | null;
  } | null;
  tcpIp: {
    ipVersion: number | null;
    ttl: number | null;
    initialTtl: number | null;
    inferredOs: InferredTcpOs;
    /** Походження TCP-даних: syn_exact, tcp_info, p0f, tls_probe_syn ... */
    source: string | null;
    windowSize: number | null;
    mss: number | null;
    estimatedMtu: number | null;
    wscale: number | null;
    p0f: string | null;
    ja4t: string | null;
    tcpOptions: string | null;
    /** Don't Fragment (DF) прапор з SYN-пакета. */
    df?: boolean | null;
    /** ECN-прапори (ECE/CWR) у TCP SYN. */
    ecn?: boolean | null;
    /** TCP Timestamp (TSval) із SYN-опції kind=8. */
    tsVal?: number | null;
    /** RTT TCP-рукостискання з боку сервера, мс (Go-проксі). */
    rttMs?: number | null;
  };
}

export interface WebRtcProbeResult {
  supported: boolean;
  blockedOrEmpty: boolean;
  publicIps: string[];
  localIps: string[];
  mdnsHosts: string[];
  candidateTypes: string[];
  candidates?: Array<{
    address: string;
    family: 4 | 6 | null;
    type: string | null;
    protocol: string | null;
    scope: "public" | "local" | "mdns";
  }>;
  /** Непорожні raddr з ICE-кандидатів (напр. прихований LAN IP за srflx). */
  relatedAddresses?: string[];
  /** Публічні IP, зібрані через WebRTC всередині чистого iframe. */
  iframePublicIps?: string[];
  /** Локальні LAN IP, зібрані через WebRTC всередині чистого iframe. */
  iframeLocalIps?: string[];
  /** Рушій SDP всередині чистого iframe. */
  iframeSdpEngine?: "chrome" | "firefox" | "unknown";
  /** true, якщо WebRTC у iframe розкрив інший IP/локальну адресу/SDP або обійшов блокування у main. */
  iframeMismatch?: boolean;
  /** complete — збір ICE завершено; timeout — вийшов час; offer_error — помилка createOffer. */
  gatheringStatus?: "complete" | "timeout" | "offer_error";
  blackholeSrflxIps?: string[];
  srflxLatencyMs?: number | null;
  sdpEngine?: "chrome" | "firefox" | "unknown";
  sdpOrigin?: string | null;
  sdpHasMsidSemanticWms?: boolean | null;
  sdpIceUfragLen?: number | null;
  sdpIceUfragHexOnly?: boolean | null;
  sdpIcePwdLen?: number | null;
  sdpHasExtmapAllowMixed?: boolean | null;
  sdpMaxMessageSize?: number | null;
  error?: string;
}

export interface DnsResolverEntry {
  ip: string;
  country?: string;
  /** ISO 3166-1 alpha-2, нормалізований на сервері. */
  countryCode?: string;
  asn?: string;
  isp?: string;
}

export interface DnsLeakSession {
  provider: "custom" | "bash.ws" | "unavailable";
  testId: string | null;
  probeUrls: string[];
  error?: string;
}

export interface DnsLeakResult {
  provider: "custom" | "bash.ws" | "unavailable";
  status: "ok" | "error";
  resolvers: DnsResolverEntry[];
  detectedClientIp?: string;
  error?: string;
}

export type IpType =
  | "residential"
  | "mobile"
  | "datacenter"
  | "vpn"
  | "proxy"
  | "tor"
  | "unknown";

export interface IpIntelResult {
  ip: string | null;
  source: string;
  ipType: IpType;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  timezone?: string;
  asn?: string;
  org?: string;
  isp?: string;
  isDatacenter: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isTor: boolean;
  isMobile: boolean;
  isAbuser: boolean;
  fraudScore?: number | null;
  /** Відповіді кожного джерела: true / false / null (невідомо). */
  evidence?: Array<{
    source: string;
    tor: boolean | null;
    vpn: boolean | null;
    proxy: boolean | null;
    datacenter: boolean | null;
    mobile: boolean | null;
    networkType: string | null;
  }>;
  /** Розбіжності між джерелами (одне каже «так», інше «ні»). */
  conflicts?: string[];
  error?: string;
}

export interface PreviousFingerprintSnapshot {
  userAgent: string;
  webglRenderer: string | null;
  dpr: number;
  canvasHash: string | null;
  audioHash: string | null;
  webglReadPixelsHash: string | null;
  clientRectsHash?: string | null;
  svgHash?: string | null;
  canvasRobustQ16?: string | null;
  canvasAlphaMask?: string | null;
  webglRobustQ16?: string | null;
}

export interface ClientContext {
  userAgent: string;
  platform: string;
  uaBrands: string[];
  uaPlatform: string;
  languages: string[];
  timezone: string;
  timezoneOffsetMinutes: number;
  /** Момент вимірювання зсуву (ISO), щоб звіряти його з назвою зони. */
  measuredAt?: string;
  /** Зсув часового поясу JS у січні (15 січня поточного року), хв — для перевірки DST. */
  janOffsetMinutes?: number | null;
  /** Зсув часового поясу JS у липні (15 липня поточного року), хв — для перевірки DST. */
  julOffsetMinutes?: number | null;
  /** Текстова назва зони з Date.prototype.toString() у дужках. */
  dateStringTz?: string | null;
  /** Мінімальний HTTP RTT до цього ж сайту з браузера, мс (Resource Timing). */
  httpRttMs?: number | null;
  /** Хеші попереднього запуску для викриття крос-сесійного детермінованого шуму. */
  previousFingerprints?: PreviousFingerprintSnapshot | null;
}

export interface ClientNetworkSubmission {
  tlsProbeRaw: unknown;
  tlsProbeError?: string;
  siteNextHopProtocol: string | null;
  webrtc: WebRtcProbeResult;
  dnsSession: {
    provider: "custom" | "bash.ws" | "unavailable";
    testId: string | null;
  } | null;
  clientContext: ClientContext;
  lieDetection?: LieDetectionSubmission;
  hardware?: HardwareSubmission;
  automation?: AutomationSubmission;
}

export interface ScoreBreakdown {
  layer: "network" | "lie_detection" | "hardware" | "automation";
  problems: number;
  inaccuracies: number;
  ok: number;
  unknown: number;
}

export interface NetworkAnalysisReport extends NetworkAnalysisReportExtras {
  timestamp: string;
  /** Версія набору правил — для порівняння звітів між запусками. */
  rulesVersion: string;
  /** Попередній (некалібрований) індекс; див. scoring. */
  score: number;
  scoring: {
    score: number;
    calibrated: false;
    coverage: {
      evaluated: number;
      unknown: number;
      total: number;
      percent: number;
      weakLayers?: Array<ScoreBreakdown["layer"]>;
    };
    causes: Array<{ cause: string; checks: string[]; penalty: number }>;
    layers: ScoreBreakdown[];
    lowConfidence: boolean;
  };
  summary: {
    problems: number;
    inaccuracies: number;
    ok: number;
    unknown: number;
  };
  meta: {
    httpIp: string | null;
    probeIp: string | null;
    ipType: IpType;
    country: string | null;
    countryCode: string | null;
    asn: string | null;
    isp: string | null;
    protocol: string | null;
    claimedBrowser: string;
    claimedOs: string;
  };
  grouped: {
    problems: NetworkCheck[];
    inaccuracies: NetworkCheck[];
    ok: NetworkCheck[];
    unknown: NetworkCheck[];
  };
  raw: {
    tlsH2Tcp: NormalizedTlsH2Tcp;
    ipIntel: IpIntelResult;
    dnsLeak: DnsLeakResult;
    webrtc: WebRtcProbeResult;
    lieDetection?: LieDetectionSubmission | null;
    hardware?: HardwareSubmission | null;
    automation?: AutomationSubmission | null;
  };
}

export interface AiReviewResult {
  verdict:
    | "real_browser"
    | "privacy_browser"
    | "antidetect"
    | "suspicious_proxy"
    | "insufficient_data";
  trustScore: number;
  categoryScores?: {
    network: number;
    lieDetection: number;
    hardware: number;
    automation: number;
  };
  schemaMode?: "strict_json_schema" | "json_object" | "prompt_json";
  summary: string;
  /** Кожна теза посилається на ID перевірок звіту правил. */
  topRisks: Array<{ text: string; evidence: string[]; verified: boolean }>;
  recommendations: string[];
  model?: string;
  latencyMs?: number;
}

export interface NetworkAnalysisReportExtras {
  runId?: string;
  buildVersion?: string;
  requestContext?: Record<string, unknown>;
}
