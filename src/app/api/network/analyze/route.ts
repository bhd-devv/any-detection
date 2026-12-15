import { NextResponse } from "next/server";
import type { z } from "zod";
import { getServerSession } from "@/lib/session";
import { analyzeAutomationSignals } from "@/modules/automation/analyzer";
import { analyzeHardwareSignals } from "@/modules/hardware/analyzer";
import { analyzeLieDetectionSignals } from "@/modules/lieDetection/analyzer";
import { analyzeNetworkSignals, RULES_VERSION } from "@/modules/network/analyzer";
import { fetchDnsLeakResults } from "@/modules/network/dnsLeak";
import { getNetworkProbeConfig } from "@/lib/env";
import { extractClientIp, lookupIpIntelligence } from "@/modules/network/ipIntel";
import {
  isPrivateOrLoopbackIp,
  normalizeTlsProbePayload,
  parseUserAgentSummary,
  secretsEqual,
} from "@/modules/network/normalize";
import {
  automationSchema,
  hardwareSchema,
  lieDetectionSchema,
  MAX_BODY_BYTES,
  submissionSchema,
} from "@/modules/network/schemas";
import type { NetworkCheck } from "@/modules/network/types";

export const dynamic = "force-dynamic";

function issuePath(error: z.ZodError): string {
  const first = error.issues[0];
  if (!first) return "невідоме поле";
  return `${first.path.join(".") || "(корінь)"}: ${first.message}`;
}

function parseBlock<T>(
  name: "lieDetection" | "hardware" | "automation",
  schema: z.ZodType<T>,
  value: unknown,
  failures: NetworkCheck[],
): T | null {
  if (value === undefined || value === null) return null;
  const res = schema.safeParse(value);
  if (res.success) return res.data;
  const category =
    name === "lieDetection"
      ? "realm_consistency"
      : name === "hardware"
        ? "canvas_fp"
        : "automation_cdp";
  failures.push({
    id: `block_invalid_${name}`,
    category,
    categoryLabel: "Валідація даних",
    title: `Блок ${name} відхилено через некоректні дані`,
    severity: "unknown",
    summary: `Перевірки блоку ${name} пропущено, решту звіту сформовано. Поле: ${issuePath(res.error)}.`,
    details: [{ label: "Шлях", value: issuePath(res.error) }],
  });
  return null;
}

export async function POST(request: Request) {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  let rawBody: unknown;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) {
      return NextResponse.json(
        { error: `Тіло запиту завелике (${text.length} > ${MAX_BODY_BYTES} байт).` },
        { status: 413 },
      );
    }
    rawBody = JSON.parse(text);
  } catch {
    return NextResponse.json(
      { error: "Невалідний JSON у тілі запиту." },
      { status: 400 },
    );
  }

  const parsed = submissionSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error: `Некоректний формат мережевої проби — ${issuePath(parsed.error)}.`,
        path: parsed.error.issues[0]?.path ?? [],
      },
      { status: 400 },
    );
  }

  const body = parsed.data;
  const blockFailures: NetworkCheck[] = [];
  const lieDetection = parseBlock("lieDetection", lieDetectionSchema, body.lieDetection, blockFailures);
  const hardware = parseBlock("hardware", hardwareSchema, body.hardware, blockFailures);
  const automation = parseBlock("automation", automationSchema, body.automation, blockFailures);

  // Адреса від проксі вважається довіреною лише з правильним секретом.
  const { proxySharedSecret } = getNetworkProbeConfig();
  const trustedProxy =
    Boolean(proxySharedSecret) &&
    secretsEqual((request.headers.get("x-proxy-secret") ?? "").trim(), proxySharedSecret);
  const observedHttpIp = extractClientIp(request.headers, trustedProxy);
  const httpUserAgent = request.headers.get("user-agent") ?? "";
  const httpSecChUaPlatform = request.headers.get("sec-ch-ua-platform");

  const tlsH2Tcp = normalizeTlsProbePayload(
    body.tlsProbeRaw,
    request.headers,
    body.siteNextHopProtocol ?? null,
    body.tlsProbeError,
  );

  // Первинний HTTP IP — лише те, що бачить сайт. Адреса зовнішньої проби
  // лишається окремим спостереженням і використовується тільки як резерв
  // для геоданих, не підміняючи HTTP IP (інакше її порівнюють саму з собою).
  const httpIp =
    observedHttpIp && !isPrivateOrLoopbackIp(observedHttpIp) ? observedHttpIp : null;
  const ipForIntel = httpIp ?? tlsH2Tcp.probeIp ?? observedHttpIp;

  const uaSummary = parseUserAgentSummary(
    body.clientContext.userAgent || httpUserAgent,
    body.clientContext.uaPlatform || httpSecChUaPlatform,
  );
  // Непідтримуваний браузер (не Chrome і не Firefox) не перевіряється:
  // зовнішні IP/DNS-запити й аналізатори блоків для нього не викликаємо.
  const supported = uaSummary.browser !== "unsupported";

  const [ipIntel, dnsLeak] = await Promise.all([
    lookupIpIntelligence(supported ? ipForIntel : null),
    supported && body.dnsSession
      ? fetchDnsLeakResults(body.dnsSession.provider, body.dnsSession.testId)
      : Promise.resolve({
          provider: "unavailable" as const,
          status: "error" as const,
          resolvers: [],
          error: "DNS-сесію не передано.",
        }),
  ]);

  const lieDetectionChecks = supported && lieDetection
    ? analyzeLieDetectionSignals({
        httpHeaders: request.headers,
        submission: lieDetection,
      })
    : [];

  const stripQuotes = (v: string | null): string | null =>
    v ? v.replace(/^"+|"+$/g, "").trim() || null : null;
  const cleanChPlatformVer = stripQuotes(request.headers.get("sec-ch-ua-platform-version"));
  const cleanChArch = stripQuotes(request.headers.get("sec-ch-ua-arch"));
  const hardwareChecks = supported && hardware
    ? analyzeHardwareSignals({
        claimedBrowser: uaSummary.browser,
        claimedOs: uaSummary.os,
        submission: hardware,
        navigatorLanguages: lieDetection?.navigatorLanguages ?? body.clientContext.languages,
        userAgent: body.clientContext.userAgent || httpUserAgent,
        claimedPlatformVersion:
          lieDetection?.userAgentData?.platformVersion ?? cleanChPlatformVer,
        claimedArch: lieDetection?.userAgentData?.architecture ?? cleanChArch,
        navigatorPlatform:
          lieDetection?.navigatorIdentity?.platform ?? body.clientContext.platform,
        previousFingerprints: body.clientContext.previousFingerprints ?? null,
      })
    : [];

  const automationChecks = supported && automation
    ? analyzeAutomationSignals({
        submission: automation,
        claimedBrowser: uaSummary.browser,
        claimedOs: uaSummary.os,
        workerUserAgent: lieDetection?.realms.worker.userAgent ?? null,
        fnToStringTampered: lieDetection
          ? !lieDetection.prototypes.fnToStringHealthy
          : false,
        webglWorkerMismatch: Boolean(
          lieDetection?.realms.main.webgl?.unmaskedRenderer &&
            lieDetection?.realms.worker.webgl?.unmaskedRenderer &&
            lieDetection.realms.main.webgl.unmaskedRenderer !==
              lieDetection.realms.worker.webgl.unmaskedRenderer,
        ),
        webglRenderer:
          hardware?.webgl.unmaskedRenderer ?? hardware?.webgl.renderer ?? null,
      })
    : [];

  const extraChecks = [
    ...lieDetectionChecks,
    ...hardwareChecks,
    ...automationChecks,
    ...blockFailures,
  ];

  const report = analyzeNetworkSignals({
    httpIp,
    httpUserAgent,
    httpSecChUaPlatform,
    httpHeaders: request.headers,
    clientContext: body.clientContext,
    tlsH2Tcp,
    ipIntel,
    dnsLeak,
    webrtc: body.webrtc,
    extraChecks: extraChecks.length > 0 ? extraChecks : undefined,
    skipBasicHeadersCheck: Boolean(lieDetection),
    lieDetection,
    hardware,
    automation,
  });

  return NextResponse.json(
    {
      ...report,
      runId: globalThis.crypto.randomUUID(),
      rulesVersion: RULES_VERSION,
      buildVersion:
        process.env.BUILD_VERSION || process.env.NEXT_PUBLIC_BUILD_VERSION || process.env.npm_package_version || "dev",
      // Повний контекст для експорту й порівняння запусків (знеособлений на клієнті).
      requestContext: {
        trustedProxy,
        observedHttpIp,
        tlsProbeSource: tlsH2Tcp.probeSource,
        httpFingerprintScope: tlsH2Tcp.http.fingerprintScope,
        sources: {
          tls: tlsH2Tcp.probeSource !== "unavailable",
          ipIntel: ipIntel.source,
          dns: dnsLeak.status,
          webrtc: body.webrtc.gatheringStatus ?? (body.webrtc.supported ? "unknown" : "unsupported"),
          lieDetection: Boolean(lieDetection),
          hardware: Boolean(hardware),
          automation: Boolean(automation),
        },
      },
    },
    { status: 200 },
  );
}
