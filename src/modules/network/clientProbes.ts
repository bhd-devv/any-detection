"use client";

import { canonicalizeIp, isPrivateOrLoopbackIp } from "@/modules/network/canonical";
import type {
  ClientContext,
  ClientNetworkSubmission,
  DnsLeakSession,
  PreviousFingerprintSnapshot,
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
  relatedAddress: string | null;
} {
  // Format: candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type> [raddr <ip> rport <port>] ...
  const parts = candidateStr.trim().split(/\s+/);
  const ipOrHost = parts[4] ?? null;
  const protocol = parts[2]?.toLowerCase() ?? null;
  const typIdx = parts.indexOf("typ");
  const type = typIdx >= 0 ? (parts[typIdx + 1] ?? null) : null;
  const raddrIdx = parts.indexOf("raddr");
  const relatedAddress = raddrIdx >= 0 ? (parts[raddrIdx + 1] ?? null) : null;
  return { ipOrHost, type, protocol, relatedAddress };
}

function inspectSdpEngine(sdp: string | undefined | null): {
  sdpEngine: "chrome" | "firefox" | "unknown";
  sdpOrigin: string | null;
  sdpHasMsidSemanticWms: boolean | null;
  sdpIceUfragLen: number | null;
  sdpIceUfragHexOnly: boolean | null;
  sdpIcePwdLen: number | null;
  sdpHasExtmapAllowMixed: boolean | null;
  sdpMaxMessageSize: number | null;
} {
  if (!sdp) {
    return {
      sdpEngine: "unknown",
      sdpOrigin: null,
      sdpHasMsidSemanticWms: null,
      sdpIceUfragLen: null,
      sdpIceUfragHexOnly: null,
      sdpIcePwdLen: null,
      sdpHasExtmapAllowMixed: null,
      sdpMaxMessageSize: null,
    };
  }
  const originLine =
    sdp
      .split(/\r?\n/)
      .find((line) => line.startsWith("o="))
      ?.trim()
      .slice(0, 120) ?? null;
  const hasMsid = /^a=msid-semantic:\s*WMS/m.test(sdp);
  const ufragVal = /^a=ice-ufrag:(.+)$/m.exec(sdp)?.[1]?.trim() ?? null;
  const pwdVal = /^a=ice-pwd:(.+)$/m.exec(sdp)?.[1]?.trim() ?? null;
  const sdpIceUfragLen = ufragVal ? ufragVal.length : null;
  const sdpIceUfragHexOnly = ufragVal ? /^[0-9a-f]+$/.test(ufragVal) : null;
  const sdpIcePwdLen = pwdVal ? pwdVal.length : null;
  const sdpHasExtmapAllowMixed = /^a=extmap-allow-mixed/m.test(sdp);
  const maxMsgRaw = /^a=max-message-size:(\d+)$/m.exec(sdp)?.[1];
  const sdpMaxMessageSize =
    maxMsgRaw && Number.isFinite(Number(maxMsgRaw)) ? Number(maxMsgRaw) : null;

  let sdpEngine: "chrome" | "firefox" | "unknown" = "unknown";
  if (
    originLine &&
    (/^o=mozilla/i.test(originLine) || originLine.includes("THIS_IS_SDPARTA"))
  ) {
    sdpEngine = "firefox";
  } else if (
    originLine &&
    /^o=-\s+\d+\s+\d+\s+IN\s+IP4\s+127\.0\.0\.1/.test(originLine) &&
    hasMsid
  ) {
    sdpEngine = "chrome";
  } else if (
    sdpIceUfragHexOnly &&
    sdpIceUfragLen === 8 &&
    sdpIcePwdLen === 32 &&
    !sdpHasExtmapAllowMixed
  ) {
    sdpEngine = "firefox";
  } else if (
    sdpIceUfragLen === 4 &&
    sdpIcePwdLen === 24 &&
    sdpHasExtmapAllowMixed
  ) {
    sdpEngine = "chrome";
  }

  return {
    sdpEngine,
    sdpOrigin: originLine,
    sdpHasMsidSemanticWms: hasMsid,
    sdpIceUfragLen,
    sdpIceUfragHexOnly,
    sdpIcePwdLen,
    sdpHasExtmapAllowMixed,
    sdpMaxMessageSize,
  };
}

async function gatherWebRtcIpsFromCtor(
  RtcCtor: typeof RTCPeerConnection,
  timeoutMs: number,
): Promise<{
  publicIps: Set<string>;
  localIps: Set<string>;
  mdnsHosts: Set<string>;
  candidateTypes: Set<string>;
  relatedAddresses: Set<string>;
  candidates: Map<string, NonNullable<WebRtcProbeResult["candidates"]>[number]>;
  gatheringStatus: NonNullable<WebRtcProbeResult["gatheringStatus"]>;
  srflxLatencyMs: number | null;
  sdpEngine: "chrome" | "firefox" | "unknown";
  sdpOrigin: string | null;
  sdpHasMsidSemanticWms: boolean | null;
  sdpIceUfragLen: number | null;
  sdpIceUfragHexOnly: boolean | null;
  sdpIcePwdLen: number | null;
  sdpHasExtmapAllowMixed: boolean | null;
  sdpMaxMessageSize: number | null;
  offerError?: string;
}> {
  const publicIps = new Set<string>();
  const localIps = new Set<string>();
  const mdnsHosts = new Set<string>();
  const candidateTypes = new Set<string>();
  const relatedAddresses = new Set<string>();
  const candidates = new Map<string, NonNullable<WebRtcProbeResult["candidates"]>[number]>();
  let gatheringStatus: NonNullable<WebRtcProbeResult["gatheringStatus"]> = "timeout";
  let srflxLatencyMs: number | null = null;
  let offerSetAt: number | null = null;
  let sdpEngine: "chrome" | "firefox" | "unknown" = "unknown";
  let sdpOrigin: string | null = null;
  let sdpHasMsidSemanticWms: boolean | null = null;
  let sdpIceUfragLen: number | null = null;
  let sdpIceUfragHexOnly: boolean | null = null;
  let sdpIcePwdLen: number | null = null;
  let sdpHasExtmapAllowMixed: boolean | null = null;
  let sdpMaxMessageSize: number | null = null;
  let offerError: string | undefined;

  let pc: RTCPeerConnection | null = null;
  try {
    pc = new RtcCtor({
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
      }, timeoutMs);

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

        const { ipOrHost, type, protocol, relatedAddress } = parseCandidateLine(candStr);
        if (type) candidateTypes.add(type);
        if (type === "srflx" && srflxLatencyMs === null && offerSetAt !== null) {
          srflxLatencyMs = Number(Math.max(0, performance.now() - offerSetAt).toFixed(2));
        }

        if (relatedAddress && relatedAddress !== "0.0.0.0" && relatedAddress !== "::") {
          const canonRel = canonicalizeIp(relatedAddress);
          if (canonRel) {
            relatedAddresses.add(canonRel.ip);
          } else if (relatedAddress.toLowerCase().endsWith(".local")) {
            mdnsHosts.add(relatedAddress);
          }
        }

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
        .then((offer) => {
          const sdpInfo = inspectSdpEngine(offer?.sdp);
          sdpEngine = sdpInfo.sdpEngine;
          sdpOrigin = sdpInfo.sdpOrigin;
          sdpHasMsidSemanticWms = sdpInfo.sdpHasMsidSemanticWms;
          sdpIceUfragLen = sdpInfo.sdpIceUfragLen;
          sdpIceUfragHexOnly = sdpInfo.sdpIceUfragHexOnly;
          sdpIcePwdLen = sdpInfo.sdpIcePwdLen;
          sdpHasExtmapAllowMixed = sdpInfo.sdpHasExtmapAllowMixed;
          sdpMaxMessageSize = sdpInfo.sdpMaxMessageSize;
          offerSetAt = performance.now();
          return pc?.setLocalDescription(offer);
        })
        .catch((err: unknown) => {
          gatheringStatus = "offer_error";
          offerError = err instanceof Error ? err.message : "createOffer failed";
          clearTimeout(timer);
          finish();
        });
    });
  } finally {
    try {
      pc?.close();
    } catch {
      // ignore
    }
  }

  return {
    publicIps,
    localIps,
    mdnsHosts,
    candidateTypes,
    relatedAddresses,
    candidates,
    gatheringStatus,
    srflxLatencyMs,
    sdpEngine,
    sdpOrigin,
    sdpHasMsidSemanticWms,
    sdpIceUfragLen,
    sdpIceUfragHexOnly,
    sdpIcePwdLen,
    sdpHasExtmapAllowMixed,
    sdpMaxMessageSize,
    offerError,
  };
}

async function probeBlackholeStunSrflx(
  RtcCtor: typeof RTCPeerConnection,
  timeoutMs: number,
): Promise<string[]> {
  let pc: RTCPeerConnection | null = null;
  const syntheticIps = new Set<string>();
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    // RFC 5737 TEST-NET-1 unroutable address: a real network stack never receives
    // a STUN Binding Response, so any `typ srflx` candidate must be locally fabricated.
    pc = new RtcCtor({
      iceServers: [{ urls: "stun:192.0.2.1:3478" }],
    });
    pc.createDataChannel("t");
    await new Promise<void>((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        resolve();
      };
      timer = setTimeout(finish, timeoutMs);
      if (!pc) {
        finish();
        return;
      }
      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          finish();
          return;
        }
        const candStr = event.candidate.candidate;
        if (!candStr) return;
        const { ipOrHost, type } = parseCandidateLine(candStr);
        if (type === "srflx" && ipOrHost) {
          const canon = canonicalizeIp(ipOrHost);
          if (canon && !isPrivateOrLoopbackIp(canon.ip)) {
            syntheticIps.add(canon.ip);
          }
        }
      };
      pc.createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => finish());
    });
  } catch {
    // ignore
  } finally {
    if (timer) clearTimeout(timer);
    try {
      pc?.close();
    } catch {
      // ignore
    }
  }
  return Array.from(syntheticIps);
}

async function runIframeWebRtcProbe(): Promise<{
  iframePublicIps: string[];
  iframeLocalIps: string[];
  iframeSdpEngine: "chrome" | "firefox" | "unknown";
}> {
  if (typeof document === "undefined" || !document.body) {
    return { iframePublicIps: [], iframeLocalIps: [], iframeSdpEngine: "unknown" };
  }
  const iframe = document.createElement("iframe");
  iframe.style.display = "none";
  iframe.setAttribute("aria-hidden", "true");
  iframe.src = "about:blank";

  try {
    document.body.appendChild(iframe);
    const frameWin = iframe.contentWindow as
      | (Window & { RTCPeerConnection?: typeof RTCPeerConnection })
      | null;
    if (!frameWin || typeof frameWin.RTCPeerConnection !== "function") {
      return { iframePublicIps: [], iframeLocalIps: [], iframeSdpEngine: "unknown" };
    }
    const res = await gatherWebRtcIpsFromCtor(frameWin.RTCPeerConnection, 2500);
    return {
      iframePublicIps: Array.from(res.publicIps),
      iframeLocalIps: Array.from(res.localIps),
      iframeSdpEngine: res.sdpEngine,
    };
  } catch {
    return { iframePublicIps: [], iframeLocalIps: [], iframeSdpEngine: "unknown" };
  } finally {
    try {
      iframe.remove();
    } catch {
      // ignore
    }
  }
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

  try {
    const [mainRes, iframeRes, blackholeSrflxIps] = await Promise.all([
      gatherWebRtcIpsFromCtor(RTCPeerConnection, 3500),
      runIframeWebRtcProbe(),
      probeBlackholeStunSrflx(RTCPeerConnection, 900),
    ]);

    const mainPublicSet = mainRes.publicIps;
    const iframePublicIps = iframeRes.iframePublicIps;
    const iframeLocalIps = iframeRes.iframeLocalIps;
    const iframeSdpEngine = iframeRes.iframeSdpEngine;
    let iframeMismatch = false;
    if (iframePublicIps.length > 0) {
      if (mainPublicSet.size === 0) {
        iframeMismatch = true;
      } else {
        const mainFamilies = new Set(
          Array.from(mainPublicSet)
            .map((ip) => canonicalizeIp(ip)?.family)
            .filter((f): f is 4 | 6 => f === 4 || f === 6),
        );
        for (const ip of iframePublicIps) {
          const c = canonicalizeIp(ip);
          if (c && !mainPublicSet.has(c.ip) && mainFamilies.has(c.family)) {
            iframeMismatch = true;
            break;
          }
        }
      }
    }
    if (
      !iframeMismatch &&
      iframeLocalIps.length > 0 &&
      mainRes.localIps.size === 0 &&
      mainRes.mdnsHosts.size > 0
    ) {
      iframeMismatch = true;
    }
    if (
      !iframeMismatch &&
      iframeSdpEngine !== "unknown" &&
      mainRes.sdpEngine !== "unknown" &&
      iframeSdpEngine !== mainRes.sdpEngine
    ) {
      iframeMismatch = true;
    }

    const totalCandidates =
      mainRes.publicIps.size +
      mainRes.localIps.size +
      mainRes.mdnsHosts.size +
      mainRes.candidateTypes.size;

    return {
      supported: true,
      blockedOrEmpty: totalCandidates === 0,
      publicIps: Array.from(mainRes.publicIps),
      localIps: Array.from(mainRes.localIps),
      mdnsHosts: Array.from(mainRes.mdnsHosts),
      candidateTypes: Array.from(mainRes.candidateTypes),
      relatedAddresses: Array.from(mainRes.relatedAddresses),
      iframePublicIps,
      iframeLocalIps,
      iframeSdpEngine,
      iframeMismatch,
      candidates: Array.from(mainRes.candidates.values()).slice(0, 32),
      gatheringStatus: mainRes.gatheringStatus,
      blackholeSrflxIps,
      srflxLatencyMs: mainRes.srflxLatencyMs,
      sdpEngine: mainRes.sdpEngine,
      sdpOrigin: mainRes.sdpOrigin,
      sdpHasMsidSemanticWms: mainRes.sdpHasMsidSemanticWms,
      sdpIceUfragLen: mainRes.sdpIceUfragLen,
      sdpIceUfragHexOnly: mainRes.sdpIceUfragHexOnly,
      sdpIcePwdLen: mainRes.sdpIcePwdLen,
      sdpHasExtmapAllowMixed: mainRes.sdpHasExtmapAllowMixed,
      sdpMaxMessageSize: mainRes.sdpMaxMessageSize,
      error: mainRes.offerError,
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

  const now = new Date();
  const year = now.getUTCFullYear();
  const janOffsetMinutes = -new Date(Date.UTC(year, 0, 15, 12, 0, 0)).getTimezoneOffset();
  const julOffsetMinutes = -new Date(Date.UTC(year, 6, 15, 12, 0, 0)).getTimezoneOffset();
  const dateStrMatch = /\(([^)]+)\)\s*$/.exec(now.toString());
  const dateStringTz = dateStrMatch?.[1]?.trim() || null;

  return {
    siteNextHopProtocol,
    clientContext: {
      userAgent: navigator.userAgent ?? "",
      platform: navigator.platform ?? "",
      uaBrands,
      uaPlatform,
      languages: Array.from(navigator.languages ?? []),
      timezone,
      timezoneOffsetMinutes: -now.getTimezoneOffset(),
      measuredAt: now.toISOString(),
      janOffsetMinutes,
      julOffsetMinutes,
      dateStringTz,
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
    previousFingerprints?: PreviousFingerprintSnapshot | null;
  },
  onStage?: (stage: string) => void,
): Promise<ClientNetworkSubmission> {
  onStage?.("Збір TLS / HTTP2 / TCP, WebRTC та DNS сигналів...");

  const { clientContext, siteNextHopProtocol } = collectClientContext();
  if (options.previousFingerprints) {
    clientContext.previousFingerprints = options.previousFingerprints;
  }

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
