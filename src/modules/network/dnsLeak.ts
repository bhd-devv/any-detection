import { getNetworkProbeConfig } from "@/lib/env";
import { canonicalizeIp, toIsoCountryCode } from "@/modules/network/canonical";
import type {
  DnsLeakResult,
  DnsLeakSession,
  DnsResolverEntry,
} from "@/modules/network/types";

function randomHex(bytes = 8): string {
  const arr = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function initDnsLeakSession(): Promise<DnsLeakSession> {
  const config = getNetworkProbeConfig();

  if (config.hasCustomDnsProbe) {
    const testId = randomHex(8);
    const domain = config.dnsProbeDomain.replace(/^\.+/, "");
    return {
      provider: "custom",
      testId,
      probeUrls: [1, 2, 3, 4].map((i) => `https://${i}.${testId}.${domain}`),
    };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch("https://bash.ws/id", {
      signal: controller.signal,
      cache: "no-store",
    });
    if (!res.ok) {
      return {
        provider: "unavailable",
        testId: null,
        probeUrls: [],
        error: `bash.ws/id повернув HTTP ${res.status}`,
      };
    }

    const testId = (await res.text()).trim();
    if (!/^[a-zA-Z0-9_-]{4,64}$/.test(testId)) {
      return {
        provider: "unavailable",
        testId: null,
        probeUrls: [],
        error: "Неочікуваний формат session ID від bash.ws.",
      };
    }

    return {
      provider: "bash.ws",
      testId,
      probeUrls: [1, 2, 3, 4, 5, 6].map((i) => `https://${i}.${testId}.bash.ws`),
    };
  } catch (error) {
    return {
      provider: "unavailable",
      testId: null,
      probeUrls: [],
      error:
        error instanceof Error
          ? `DNS-проба недоступна: ${error.message}`
          : "DNS-проба недоступна.",
    };
  } finally {
    clearTimeout(timer);
  }
}

interface BashWsEntry {
  ip?: string;
  country?: string;
  country_name?: string;
  asn?: string;
  type?: string;
  text?: string;
}

export async function fetchDnsLeakResults(
  provider: "custom" | "bash.ws" | "unavailable",
  testId: string | null,
): Promise<DnsLeakResult> {
  if (provider === "unavailable" || !testId) {
    return {
      provider: "unavailable",
      status: "error",
      resolvers: [],
      error: "DNS-сесію не було ініціалізовано.",
    };
  }

  const config = getNetworkProbeConfig();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);

  try {
    if (provider === "custom") {
      if (!config.dnsProbeResultUrl) {
        return {
          provider: "custom",
          status: "error",
          resolvers: [],
          error: "Не задано DNS_PROBE_RESULT_URL.",
        };
      }

      const url = config.dnsProbeResultUrl.replace(
        "{sessionId}",
        encodeURIComponent(testId),
      );
      const res = await fetch(url, {
        signal: controller.signal,
        cache: "no-store",
      });
      if (!res.ok) {
        return {
          provider: "custom",
          status: "error",
          resolvers: [],
          error: `Custom DNS endpoint повернув HTTP ${res.status}.`,
        };
      }

      const data = (await res.json()) as {
        resolvers?: DnsResolverEntry[];
        detectedClientIp?: string;
      };

      const resolvers = (Array.isArray(data.resolvers) ? data.resolvers : [])
        .filter(
          (r): r is DnsResolverEntry =>
            typeof r === "object" && r !== null && typeof r.ip === "string",
        )
        .slice(0, 64)
        .map((r) => ({
          ...r,
          ip: canonicalizeIp(r.ip)?.ip ?? r.ip,
          countryCode:
            toIsoCountryCode(r.countryCode) ?? toIsoCountryCode(r.country) ?? undefined,
        }));
      return {
        provider: "custom",
        status: "ok",
        resolvers,
        detectedClientIp:
          typeof data.detectedClientIp === "string" ? data.detectedClientIp : undefined,
      };
    }

    const res = await fetch(
      `https://bash.ws/dnsleak/test/${encodeURIComponent(testId)}?json`,
      {
        signal: controller.signal,
        cache: "no-store",
      },
    );

    if (!res.ok) {
      return {
        provider: "bash.ws",
        status: "error",
        resolvers: [],
        error: `bash.ws повернув HTTP ${res.status}.`,
      };
    }

    const entries = (await res.json()) as BashWsEntry[];
    if (!Array.isArray(entries)) {
      return {
        provider: "bash.ws",
        status: "error",
        resolvers: [],
        error: "Неочікуваний формат відповіді від bash.ws.",
      };
    }

    const resolverMap = new Map<string, DnsResolverEntry>();
    let detectedClientIp: string | undefined;

    for (const entry of entries) {
      if (entry.type === "ip" && entry.ip) {
        detectedClientIp = entry.ip;
      } else if (entry.type === "dns" && entry.ip) {
        const ip = canonicalizeIp(entry.ip)?.ip ?? entry.ip;
        if (!resolverMap.has(ip)) {
          resolverMap.set(ip, {
            ip,
            country: entry.country_name || undefined,
            countryCode:
              toIsoCountryCode(entry.country) ??
              toIsoCountryCode(entry.country_name) ??
              undefined,
            asn: entry.asn || undefined,
          });
        }
      }
    }

    return {
      provider: "bash.ws",
      status: "ok",
      resolvers: Array.from(resolverMap.values()),
      detectedClientIp,
    };
  } catch (error) {
    return {
      provider,
      status: "error",
      resolvers: [],
      error:
        error instanceof Error
          ? `Помилка отримання DNS-резолверів: ${error.message}`
          : "Помилка отримання DNS-резолверів.",
    };
  } finally {
    clearTimeout(timer);
  }
}
