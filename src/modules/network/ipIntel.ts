import fs from "node:fs";
import maxmind, {
  type AsnResponse,
  type CityResponse,
  type Reader,
} from "maxmind";
import { getNetworkProbeConfig } from "@/lib/env";
import { canonicalizeIp, toIsoCountryCode } from "@/modules/network/canonical";
import { isPrivateOrLoopbackIp, stripIpPort } from "@/modules/network/normalize";
import type { IpIntelResult, IpType } from "@/modules/network/types";

/**
 * Адреса клієнта з заголовків довіреного проксі.
 *
 * Без PROXY_SHARED_SECRET (або з невірним секретом) заголовки не
 * перевірені, тож беремо лише X-Real-IP, який наш Go-проксі виставляє
 * заново з TCP-з'єднання; в іншому випадку — останній (найближчий до нас)
 * запис X-Forwarded-For, а не перший публічний, який міг підставити клієнт.
 */
export function extractClientIp(headers: Headers, trustedProxy = false): string | null {
  const canon = (raw: string | null | undefined) => {
    const stripped = stripIpPort(raw);
    return stripped ? (canonicalizeIp(stripped)?.ip ?? null) : null;
  };

  const realIp = canon(headers.get("x-real-ip"));
  if (trustedProxy && realIp) return realIp;

  const xff = (headers.get("x-forwarded-for") ?? "")
    .split(",")
    .map((p) => canon(p))
    .filter((ip): ip is string => Boolean(ip));
  // Найправіший запис додає найближчий проксі; лівіші контролює клієнт.
  const nearest = xff[xff.length - 1] ?? null;

  if (trustedProxy) {
    return nearest ?? canon(headers.get("cf-connecting-ip"));
  }
  return realIp ?? nearest;
}

interface IpApiIsResponse {
  ip?: string;
  is_mobile?: boolean;
  is_datacenter?: boolean;
  is_tor?: boolean;
  is_proxy?: boolean;
  is_vpn?: boolean;
  is_abuser?: boolean;
  asn?: {
    asn?: number;
    org?: string;
    type?: string;
  };
  location?: {
    country?: string;
    country_code?: string;
    state?: string;
    city?: string;
    timezone?: string;
  };
  company?: {
    name?: string;
    type?: string;
  };
}

interface IpApiComResponse {
  status?: string;
  message?: string;
  country?: string;
  countryCode?: string;
  regionName?: string;
  city?: string;
  timezone?: string;
  isp?: string;
  org?: string;
  as?: string;
  mobile?: boolean;
  proxy?: boolean;
  hosting?: boolean;
}

interface IpInfoResponse {
  country?: string;
  region?: string;
  city?: string;
  org?: string;
  timezone?: string;
}

interface IpQualityScoreResponse {
  success?: boolean;
  fraud_score?: number;
  country_code?: string;
  region?: string;
  city?: string;
  ISP?: string;
  ASN?: number;
  organization?: string;
  is_crawler?: boolean;
  timezone?: string;
  mobile?: boolean;
  host?: string;
  proxy?: boolean;
  vpn?: boolean;
  active_vpn?: boolean;
  tor?: boolean;
  active_tor?: boolean;
  recent_abuse?: boolean;
  bot_status?: boolean;
}

interface MaxMindLookupResult {
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  timezone?: string;
  asn?: string;
  org?: string;
}

let cachedCityPath = "";
let cachedCityReader: Promise<Reader<CityResponse> | null> | null = null;
let cachedAsnPath = "";
let cachedAsnReader: Promise<Reader<AsnResponse> | null> | null = null;

function getCityReader(dbPath: string): Promise<Reader<CityResponse> | null> {
  if (!dbPath || !fs.existsSync(dbPath)) {
    return Promise.resolve(null);
  }
  if (cachedCityReader && cachedCityPath === dbPath) {
    return cachedCityReader;
  }
  cachedCityPath = dbPath;
  cachedCityReader = maxmind.open<CityResponse>(dbPath).catch(() => null);
  return cachedCityReader;
}

function getAsnReader(dbPath: string): Promise<Reader<AsnResponse> | null> {
  if (!dbPath || !fs.existsSync(dbPath)) {
    return Promise.resolve(null);
  }
  if (cachedAsnReader && cachedAsnPath === dbPath) {
    return cachedAsnReader;
  }
  cachedAsnPath = dbPath;
  cachedAsnReader = maxmind.open<AsnResponse>(dbPath).catch(() => null);
  return cachedAsnReader;
}

async function lookupMaxMind(
  ip: string,
  cityDbPath: string,
  asnDbPath: string,
): Promise<MaxMindLookupResult | null> {
  if (!cityDbPath && !asnDbPath) {
    return null;
  }

  const [cityReader, asnReader] = await Promise.all([
    getCityReader(cityDbPath),
    getAsnReader(asnDbPath),
  ]);

  if (!cityReader && !asnReader) {
    return null;
  }

  try {
    const cityRes = cityReader ? cityReader.get(ip) : null;
    const asnRes = asnReader ? asnReader.get(ip) : null;
    if (!cityRes && !asnRes) {
      return null;
    }

    return {
      country: cityRes?.country?.names?.en,
      countryCode: cityRes?.country?.iso_code,
      region: cityRes?.subdivisions?.[0]?.names?.en,
      city: cityRes?.city?.names?.en,
      timezone: cityRes?.location?.time_zone,
      asn: asnRes?.autonomous_system_number
        ? `AS${asnRes.autonomous_system_number}`
        : undefined,
      org: asnRes?.autonomous_system_organization,
    };
  } catch {
    return null;
  }
}

async function fetchJsonWithTimeout<T>(url: string, timeoutMs = 5000): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      cache: "no-store",
    });
    if (!res.ok) return null;
    const data = (await res.json()) as unknown;
    // Мінімальна перевірка формату: очікуємо JSON-об'єкт.
    if (typeof data !== "object" || data === null || Array.isArray(data)) return null;
    return data as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** true / false — явна відповідь джерела; null — джерело нічого не сказало. */
type Tri = boolean | null;

function tri(value: unknown): Tri {
  return typeof value === "boolean" ? value : null;
}

function anyTrue(values: Tri[]): boolean {
  return values.some((v) => v === true);
}

function classifyIpType(flags: {
  isTor: boolean;
  isVpn: boolean;
  isProxy: boolean;
  isDatacenter: boolean;
  isMobile: boolean;
  /** Позитивне підтвердження, що мережа є ISP / домашньою. */
  confirmedIsp: boolean;
}): IpType {
  if (flags.isTor) return "tor";
  if (flags.isVpn) return "vpn";
  if (flags.isProxy) return "proxy";
  if (flags.isDatacenter) return "datacenter";
  if (flags.isMobile) return "mobile";
  // Лише країна чи ASN не доводять, що адреса домашня.
  return flags.confirmedIsp ? "residential" : "unknown";
}

export async function lookupIpIntelligence(
  ip: string | null,
): Promise<IpIntelResult> {
  if (!ip) {
    return {
      ip: null,
      source: "none",
      ipType: "unknown",
      isDatacenter: false,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isMobile: false,
      isAbuser: false,
      fraudScore: null,
      error: "Не вдалося визначити публічну IP-адресу клієнта.",
    };
  }

  if (isPrivateOrLoopbackIp(ip)) {
    return {
      ip,
      source: "local",
      ipType: "unknown",
      isDatacenter: false,
      isVpn: false,
      isProxy: false,
      isTor: false,
      isMobile: false,
      isAbuser: false,
      fraudScore: null,
      error: "Локальна або loopback IP-адреса (зовнішня перевірка пропущена).",
    };
  }

  const config = getNetworkProbeConfig();
  const encodedIp = encodeURIComponent(ip);

  const ipApiIsUrl = config.ipapiIsKey
    ? `https://api.ipapi.is/?q=${encodedIp}&key=${encodeURIComponent(config.ipapiIsKey)}`
    : `https://api.ipapi.is/?q=${encodedIp}`;

  // ip-api.com безкоштовно доступний лише по HTTP (IP іде відкритим текстом),
  // тому вмикається явно через IP_API_COM_ENABLED=true.
  const ipApiComUrl =
    process.env.IP_API_COM_ENABLED?.trim().toLowerCase() === "true"
      ? `http://ip-api.com/json/${encodedIp}?fields=status,message,country,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting`
      : null;

  const ipInfoUrl = config.ipinfoToken
    ? `https://ipinfo.io/${encodedIp}/json?token=${encodeURIComponent(config.ipinfoToken)}`
    : null;

  const ipqsUrl = config.ipqsApiKey
    ? `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(config.ipqsApiKey)}/${encodedIp}?strictness=1&allow_public_access_points=true&lighter_penalties=true`
    : null;

  const [maxmindRes, ipApiIs, ipApiCom, ipInfo, ipqs] = await Promise.all([
    lookupMaxMind(ip, config.maxmindCityDbPath, config.maxmindAsnDbPath),
    fetchJsonWithTimeout<IpApiIsResponse>(ipApiIsUrl),
    ipApiComUrl
      ? fetchJsonWithTimeout<IpApiComResponse>(ipApiComUrl)
      : Promise.resolve(null),
    ipInfoUrl ? fetchJsonWithTimeout<IpInfoResponse>(ipInfoUrl) : Promise.resolve(null),
    ipqsUrl
      ? fetchJsonWithTimeout<IpQualityScoreResponse>(ipqsUrl)
      : Promise.resolve(null),
  ]);

  const ipApiComOk = ipApiCom?.status === "success";
  const ipqsOk = ipqs?.success === true;

  // Окремі тристанні відповіді кожного джерела.
  const evidence: NonNullable<IpIntelResult["evidence"]> = [];
  if (ipApiIs) {
    evidence.push({
      source: "ipapi.is",
      tor: tri(ipApiIs.is_tor),
      vpn: tri(ipApiIs.is_vpn),
      proxy: tri(ipApiIs.is_proxy),
      datacenter:
        ipApiIs.asn?.type === "hosting" ? true : tri(ipApiIs.is_datacenter),
      mobile: tri(ipApiIs.is_mobile),
      networkType: ipApiIs.asn?.type ?? ipApiIs.company?.type ?? null,
    });
  }
  if (ipApiComOk && ipApiCom) {
    evidence.push({
      source: "ip-api.com",
      tor: null,
      vpn: null,
      proxy: tri(ipApiCom.proxy),
      datacenter: tri(ipApiCom.hosting),
      mobile: tri(ipApiCom.mobile),
      networkType: null,
    });
  }
  if (ipqsOk && ipqs) {
    evidence.push({
      source: "ipqualityscore",
      tor: ipqs.tor === true || ipqs.active_tor === true ? true : tri(ipqs.tor),
      vpn: ipqs.vpn === true || ipqs.active_vpn === true ? true : tri(ipqs.vpn),
      proxy: tri(ipqs.proxy),
      datacenter: null,
      mobile: tri(ipqs.mobile),
      networkType: null,
    });
  }

  const flagOf = (key: "tor" | "vpn" | "proxy" | "datacenter" | "mobile") =>
    evidence.map((e) => e[key]);
  const isTor = anyTrue(flagOf("tor"));
  const isVpn = anyTrue(flagOf("vpn"));
  const isProxy = anyTrue(flagOf("proxy"));
  const isDatacenter = anyTrue(flagOf("datacenter"));
  const isMobile = anyTrue(flagOf("mobile"));
  const confirmedIsp = evidence.some(
    (e) => e.networkType === "isp" || e.networkType === "residential",
  );

  // Конфлікти між джерелами показуємо явно, а не зливаємо через «або».
  const conflicts: string[] = [];
  for (const key of ["tor", "vpn", "proxy", "datacenter", "mobile"] as const) {
    const yes = evidence.filter((e) => e[key] === true).map((e) => e.source);
    const no = evidence.filter((e) => e[key] === false).map((e) => e.source);
    if (yes.length > 0 && no.length > 0) {
      conflicts.push(`${key}: так — ${yes.join(", ")}; ні — ${no.join(", ")}`);
    }
  }
  const isAbuser = Boolean(
    ipApiIs?.is_abuser || (ipqsOk && (ipqs?.recent_abuse || ipqs?.bot_status)),
  );
  const fraudScore =
    ipqsOk && typeof ipqs?.fraud_score === "number" ? ipqs.fraud_score : null;

  const country =
    maxmindRes?.country ??
    ipApiIs?.location?.country ??
    (ipApiComOk ? ipApiCom?.country : undefined);
  const countryCode =
    toIsoCountryCode(
      maxmindRes?.countryCode ??
        ipApiIs?.location?.country_code ??
        (ipApiComOk ? ipApiCom?.countryCode : undefined) ??
        ipInfo?.country ??
        (ipqsOk ? ipqs?.country_code : undefined) ??
        country,
    ) ?? undefined;
  const region =
    maxmindRes?.region ??
    ipApiIs?.location?.state ??
    (ipApiComOk ? ipApiCom?.regionName : undefined) ??
    ipInfo?.region ??
    (ipqsOk ? ipqs?.region : undefined);
  const city =
    maxmindRes?.city ??
    ipApiIs?.location?.city ??
    (ipApiComOk ? ipApiCom?.city : undefined) ??
    ipInfo?.city ??
    (ipqsOk ? ipqs?.city : undefined);
  const timezone =
    maxmindRes?.timezone ??
    ipApiIs?.location?.timezone ??
    (ipApiComOk ? ipApiCom?.timezone : undefined) ??
    ipInfo?.timezone ??
    (ipqsOk ? ipqs?.timezone : undefined);

  const asnNumber = ipApiIs?.asn?.asn ? `AS${ipApiIs.asn.asn}` : undefined;
  const asnFromCom = ipApiComOk && ipApiCom?.as ? ipApiCom.as.split(" ")[0] : undefined;
  const asnFromIpqs = ipqsOk && ipqs?.ASN ? `AS${ipqs.ASN}` : undefined;
  const asn = maxmindRes?.asn ?? asnNumber ?? asnFromCom ?? asnFromIpqs;

  const org =
    maxmindRes?.org ??
    ipApiIs?.asn?.org ??
    (ipApiComOk ? ipApiCom?.org : undefined) ??
    ipInfo?.org ??
    (ipqsOk ? ipqs?.organization : undefined);
  const isp =
    (ipqsOk ? ipqs?.ISP : undefined) ??
    (ipApiComOk ? ipApiCom?.isp : undefined) ??
    ipApiIs?.company?.name ??
    org;

  const sources: string[] = [];
  if (maxmindRes) sources.push("maxmind-geolite2");
  if (ipApiIs) sources.push("ipapi.is");
  if (ipApiComOk) sources.push("ip-api.com");
  if (ipInfo) sources.push("ipinfo.io");
  if (ipqsOk) sources.push("ipqualityscore");


  return {
    ip,
    source: sources.length > 0 ? sources.join("+") : "unavailable",
    ipType: classifyIpType({
      isTor,
      isVpn,
      isProxy,
      isDatacenter,
      isMobile,
      confirmedIsp,
    }),
    country,
    countryCode,
    region,
    city,
    timezone,
    asn,
    org,
    isp,
    isDatacenter,
    isVpn,
    isProxy,
    isTor,
    isMobile,
    isAbuser,
    fraudScore,
    evidence,
    conflicts,
    error:
      sources.length === 0
        ? "Провайдери IP-аналітики тимчасово недоступні або спрацював ліміт запитів."
        : undefined,
  };
}
