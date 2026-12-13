export type CookieSecureMode = "true" | "false" | "auto";

export interface AuthConfig {
  configured: boolean;
  email: string;
  password: string;
  secret: string;
  sessionTtlSeconds: number;
  cookieSecure: CookieSecureMode;
}

export interface AiConfig {
  configured: boolean;
  baseUrl: string;
  apiKey: string;
  model: string;
  timeoutMs: number;
}

export interface NetworkProbeConfig {
  tlsProbeUrl: string;
  dnsProbeDomain: string;
  dnsProbeResultUrl: string;
  hasCustomDnsProbe: boolean;
  ipapiIsKey: string;
  ipinfoToken: string;
  ipqsApiKey: string;
  proxySharedSecret: string;
  maxmindCityDbPath: string;
  maxmindAsnDbPath: string;
}

function parsePositiveNumber(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number(raw.trim());
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseCookieSecureMode(raw: string | undefined): CookieSecureMode {
  const normalized = raw?.trim().toLowerCase();
  if (normalized === "true" || normalized === "false") {
    return normalized;
  }
  return "auto";
}

export function getAuthConfig(): AuthConfig {
  const email = (process.env.AUTH_EMAIL ?? "").trim().toLowerCase();
  const password = process.env.AUTH_PASSWORD ?? "";
  const secret = process.env.AUTH_SECRET ?? "";
  const ttlHours = parsePositiveNumber(process.env.AUTH_SESSION_TTL_HOURS, 168);

  return {
    configured: Boolean(email && password && secret),
    email,
    password,
    secret,
    sessionTtlSeconds: Math.max(60, Math.floor(ttlHours * 3600)),
    cookieSecure: parseCookieSecureMode(process.env.AUTH_COOKIE_SECURE),
  };
}

export function getAiConfig(): AiConfig {
  const baseUrl = (process.env.SUB2API_BASE_URL ?? "").trim();
  const apiKey = (process.env.SUB2API_API_KEY ?? "").trim();
  const model = (process.env.SUB2API_MODEL ?? "").trim() || "astra 6.3";
  const timeoutMs = Math.floor(
    parsePositiveNumber(process.env.SUB2API_TIMEOUT_MS, 60000),
  );

  return {
    configured: Boolean(baseUrl && apiKey),
    baseUrl,
    apiKey,
    model,
    timeoutMs,
  };
}

export function getNetworkProbeConfig(): NetworkProbeConfig {
  // Типового зовнішнього сервісу немає: tls.peet.ws не віддає
  // Access-Control-Allow-Origin, тому з браузера його прочитати неможливо.
  // Основне джерело TLS/HTTP2/TCP — Go-проксі; сюди задається лише проба з CORS.
  const tlsProbeUrl = (process.env.NETWORK_PROBE_URL ?? "").trim();
  const dnsProbeDomain = (process.env.DNS_PROBE_DOMAIN ?? "").trim();
  const dnsProbeResultUrl = (process.env.DNS_PROBE_RESULT_URL ?? "").trim();

  return {
    tlsProbeUrl,
    dnsProbeDomain,
    dnsProbeResultUrl,
    hasCustomDnsProbe: Boolean(dnsProbeDomain && dnsProbeResultUrl),
    ipapiIsKey: (process.env.IPAPI_IS_KEY ?? "").trim(),
    ipinfoToken: (process.env.IPINFO_TOKEN ?? "").trim(),
    ipqsApiKey: (process.env.IPQS_API_KEY ?? "").trim(),
    proxySharedSecret: (process.env.PROXY_SHARED_SECRET ?? "").trim(),
    maxmindCityDbPath: (process.env.MAXMIND_CITY_DB_PATH ?? "").trim(),
    maxmindAsnDbPath: (process.env.MAXMIND_ASN_DB_PATH ?? "").trim(),
  };
}
