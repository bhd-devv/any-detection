"use client";

import { canonicalizeIp, isPrivateOrLoopbackIp } from "@/modules/network/canonical";
import type {
  ClientContext,
  ClientNetworkSubmission,
  DnsLeakSession,
  WebRtcProbeResult,
} from "@/modules/network/types";

interface NavigatorWithUAData extends Navigator {
  userAgentData?: {
    brands?: Array<{ brand: string; version: string }>;
    platform?: string;
  };
}

async function runTlsHttp2TcpProbe(tlsProbeUrl: string): Promise<{
  raw: unknown;
  error?: string;
}> {
  if (!tlsProbeUrl) {
    return {
      raw: null,
      error:
        "Зовнішню TLS-пробу не налаштовано. JA3/JA4, HTTP/2 і TCP знімає Go-проксі; без нього задайте NETWORK_PROBE_URL — сервіс, що віддає Access-Control-Allow-Origin.",
    };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const res = await fetch(tlsProbeUrl, {
      method: "GET",
      mode: "cors",
      cache: "no-store",
      signal: controller.signal,
    });
    if (!res.ok) {
      return {
        raw: null,
        error: `TLS-проба (${tlsProbeUrl}) повернула HTTP ${res.status}.`,
      };
    }
    const raw = (await res.json()) as unknown;
    return { raw };
  } catch (error) {
    return {
      raw: null,
      error:
        error instanceof Error && error.name === "AbortError"
          ? `TLS-проба (${tlsProbeUrl}) не відповіла за 8 с.`
          : // Браузер не розрізняє для скрипту мережеву помилку й відмову CORS.
            `TLS-проба (${tlsProbeUrl}) недоступна з браузера: мережева помилка або сервіс не дозволяє CORS-запити (немає Access-Control-Allow-Origin).`,
    };
  } finally {
    clearTimeout(timer);
  }
}

function parseCandidateLine(candidateStr: string): {
  ipOrHost: string | null;
  type: string | null;
  protocol: string | null;
} {
  // Format: candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type> ...
  const parts = candidateStr.trim().split(/\s+/);
  const ipOrHost = parts[4] ?? null;
  const protocol = parts[2]?.toLowerCase() ?? null;
  const typIdx = parts.indexOf("typ");
  const type = typIdx >= 0 ? (parts[typIdx + 1] ?? null) : null;
  return { ipOrHost, type, protocol };
}

async function runWebRtcProbe(): Promise<WebRtcProbeResult> {
  if (typeof window === "undefined" || typeof RTCPeerConnection === "undefined") {
    return {
      supported: false,
      blockedOrEmpty: true,
      publicIps: [],
      localIps: [],
      mdnsHosts: [],
      candidateTypes: [],
      error: "RTCPeerConnection недоступний.",
    };
  }

  const publicIps = new Set<string>();
  const localIps = new Set<string>();
  const mdnsHosts = new Set<string>();
  const candidateTypes = new Set<string>();
  // Адреса, сімейство й тип кандидата зберігаються разом.
  const candidates = new Map<string, NonNullable<WebRtcProbeResult["candidates"]>[number]>();
  let gatheringStatus: NonNullable<WebRtcProbeResult["gatheringStatus"]> = "timeout";
  let offerError: string | undefined;

  let pc: RTCPeerConnection | null = null;
  try {
    pc = new RTCPeerConnection({
      iceServers: [
        { urls: "stun:stun.l.google.com:19302" },
        { urls: "stun:stun1.l.google.com:19302" },
        { urls: "stun:stun.cloudflare.com:3478" },
      ],
    });

    pc.createDataChannel("probe");

    await new Promise<void>((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        resolve();
      };

      const timer = setTimeout(() => {
        gatheringStatus = "timeout";
        finish();
      }, 3500);

      if (!pc) {
        clearTimeout(timer);
        finish();
        return;
      }

      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          gatheringStatus = "complete";
          clearTimeout(timer);
          finish();
          return;
        }
        const candStr = event.candidate.candidate;
        if (!candStr) return;

        const { ipOrHost, type, protocol } = parseCandidateLine(candStr);
        if (type) candidateTypes.add(type);
        if (!ipOrHost) return;

        if (ipOrHost.toLowerCase().endsWith(".local")) {
          mdnsHosts.add(ipOrHost);
          candidates.set(`${ipOrHost}|${type}`, {
            address: ipOrHost,
            family: null,
            type,
            protocol,
            scope: "mdns",
          });
          return;
        }
        const canonical = canonicalizeIp(ipOrHost);
        if (!canonical) return;
        const scope = isPrivateOrLoopbackIp(canonical.ip) ? "local" : "public";
        if (scope === "local") localIps.add(canonical.ip);
        else publicIps.add(canonical.ip);
        candidates.set(`${canonical.ip}|${type}`, {
          address: canonical.ip,
          family: canonical.family,
          type,
          protocol,
          scope,
        });
      };

      pc.onicegatheringstatechange = () => {
        if (pc?.iceGatheringState === "complete") {
          gatheringStatus = "complete";
          clearTimeout(timer);
          finish();
        }
      };

      pc.createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch((err: unknown) => {
          gatheringStatus = "offer_error";
          offerError = err instanceof Error ? err.message : "createOffer failed";
          clearTimeout(timer);
          finish();
        });
    });

    const totalCandidates =
      publicIps.size + localIps.size + mdnsHosts.size + candidateTypes.size;

    return {
      supported: true,
      blockedOrEmpty: totalCandidates === 0,
      publicIps: Array.from(publicIps),
      localIps: Array.from(localIps),
      mdnsHosts: Array.from(mdnsHosts),
      candidateTypes: Array.from(candidateTypes),
      candidates: Array.from(candidates.values()).slice(0, 32),
      gatheringStatus,
      error: offerError,
    };
  } catch (error) {
    return {
      supported: true,
      blockedOrEmpty: true,
      publicIps: [],
      localIps: [],
      mdnsHosts: [],
      candidateTypes: [],
      error: error instanceof Error ? error.message : "Помилка WebRTC-проби.",
    };
  } finally {
    try {
      pc?.close();
    } catch {
      // ignore
    }
  }
}

async function triggerDnsQueries(probeUrls: string[]): Promise<void> {
  if (probeUrls.length === 0) return;

  await Promise.allSettled(
    probeUrls.map(async (url) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        await fetch(url, {
          method: "GET",
          mode: "no-cors",
          cache: "no-store",
          signal: controller.signal,
        });
      } catch {
        // Expected on unreachable/CORS-less subdomains — DNS lookup still occurs
      } finally {
        clearTimeout(timer);
      }
    }),
  );

  await new Promise((resolve) => setTimeout(resolve, 900));
}

function collectClientContext(): {
  clientContext: ClientContext;
  siteNextHopProtocol: string | null;
} {
  const nav = navigator as NavigatorWithUAData;
  const uaBrands =
    nav.userAgentData?.brands?.map((b) => `${b.brand}/${b.version}`) ?? [];
  const uaPlatform = nav.userAgentData?.platform ?? "";

  let timezone = "";
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone ?? "";
  } catch {
    timezone = "";
  }

  let siteNextHopProtocol: string | null = null;
  try {
    const entries = performance.getEntriesByType(
      "navigation",
    ) as PerformanceNavigationTiming[];
    if (entries[0]?.nextHopProtocol) {
      siteNextHopProtocol = entries[0].nextHopProtocol;
    }
  } catch {
    siteNextHopProtocol = null;
  }

  return {
    siteNextHopProtocol,
    clientContext: {
      userAgent: navigator.userAgent ?? "",
      platform: navigator.platform ?? "",
      uaBrands,
      uaPlatform,
      languages: Array.from(navigator.languages ?? []),
      timezone,
      timezoneOffsetMinutes: -new Date().getTimezoneOffset(),
      measuredAt: new Date().toISOString(),
    },
  };
}

/**
 * Мінімальний RTT запиту до цього ж сайту: responseStart − requestStart з
 * Resource Timing на теплому з'єднанні. Мінімум із кількох спроб відкидає
 * паузи сервера; лишається час мережі (плюс мізерна обробка /api/health).
 */
async function measureHttpRtt(samples = 6): Promise<number | null> {
  if (typeof performance === "undefined" || typeof performance.getEntriesByName !== "function") {
    return null;
  }
  // Буфер Resource Timing (типово 250 записів) до цього моменту вже заповнений
  // ресурсами сторінки й DNS-пробами — нові записи тоді не з'являються.
  performance.clearResourceTimings?.();
  const values: number[] = [];
  for (let i = 0; i < samples; i += 1) {
    const url = new URL(`/api/health?rtt=${Date.now()}-${i}`, window.location.href).href;
    try {
      const res = await fetch(url, { cache: "no-store" });
      // Запис Resource Timing з'являється лише після завершення тіла відповіді.
      await res.arrayBuffer();
      await new Promise((resolve) => setTimeout(resolve, 0));
    } catch {
      continue;
    }
    const entry = performance.getEntriesByName(url).pop() as PerformanceResourceTiming | undefined;
    if (entry && entry.requestStart > 0 && entry.responseStart >= entry.requestStart) {
      values.push(entry.responseStart - entry.requestStart);
    }
  }
  if (values.length < 3) return null;
  return Number(Math.min(...values).toFixed(1));
}

export async function runClientNetworkProbes(
  options: {
    tlsProbeUrl: string;
    dnsSession: DnsLeakSession | null;
  },
  onStage?: (stage: string) => void,
): Promise<ClientNetworkSubmission> {
  onStage?.("Збір TLS / HTTP2 / TCP, WebRTC та DNS сигналів...");

  const { clientContext, siteNextHopProtocol } = collectClientContext();

  const [tlsResult, webrtcResult] = await Promise.all([
    runTlsHttp2TcpProbe(options.tlsProbeUrl),
    runWebRtcProbe(),
    triggerDnsQueries(options.dnsSession?.probeUrls ?? []),
  ]);
  // RTT міряємо після паралельних проб, щоб вони не забивали канал.
  clientContext.httpRttMs = await measureHttpRtt();

  return {
    tlsProbeRaw: tlsResult.raw,
    tlsProbeError: tlsResult.error,
    siteNextHopProtocol,
    webrtc: webrtcResult,
    dnsSession: options.dnsSession
      ? {
          provider: options.dnsSession.provider,
          testId: options.dnsSession.testId,
        }
      : null,
    clientContext,
  };
}
