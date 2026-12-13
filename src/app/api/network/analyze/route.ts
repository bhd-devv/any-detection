import { NextResponse } from "next/server";
import { z } from "zod";
import { getServerSession } from "@/lib/session";
import { analyzeAutomationSignals } from "@/modules/automation/analyzer";
import { analyzeHardwareSignals } from "@/modules/hardware/analyzer";
import { analyzeLieDetectionSignals } from "@/modules/lieDetection/analyzer";
import { analyzeNetworkSignals } from "@/modules/network/analyzer";
import { fetchDnsLeakResults } from "@/modules/network/dnsLeak";
import { getNetworkProbeConfig } from "@/lib/env";
import { extractClientIp, lookupIpIntelligence } from "@/modules/network/ipIntel";
import { RULES_VERSION } from "@/modules/network/analyzer";
import {
  isPrivateOrLoopbackIp,
  normalizeTlsProbePayload,
  parseUserAgentSummary,
  secretsEqual,
} from "@/modules/network/normalize";
import type { NetworkCheck } from "@/modules/network/types";

export const dynamic = "force-dynamic";

/** Обмеження обсягу: тіло запиту та довжина масивів/рядків. */
const MAX_BODY_BYTES = 1_000_000;
const strArr = z.array(z.string().max(4096)).max(512);

const webGlInfoSchema = z
  .object({
    vendor: z.string().nullable(),
    renderer: z.string().nullable(),
    unmaskedVendor: z.string().nullable(),
    unmaskedRenderer: z.string().nullable(),
    via: z.enum(["canvas", "offscreen", "none"]),
  })
  .nullable();

const brandVersionSchema = z.object({
  brand: z.string(),
  version: z.string(),
});

const workerUaDataSchema = z
  .object({
    supported: z.boolean(),
    brands: z.array(brandVersionSchema),
    mobile: z.boolean().nullable(),
    platform: z.string().nullable(),
    platformVersion: z.string().nullable(),
    architecture: z.string().nullable(),
    bitness: z.string().nullable(),
    model: z.string().nullable(),
    uaFullVersion: z.string().nullable(),
    fullVersionList: z.array(brandVersionSchema),
    allHighEntropyEmpty: z.boolean(),
  })
  .nullable();

const realmSnapshotSchema = z.object({
  supported: z.boolean(),
  error: z.string().optional(),
  userAgent: z.string().nullable(),
  platform: z.string().nullable(),
  hardwareConcurrency: z.number().nullable(),
  deviceMemory: z.number().nullable(),
  languages: strArr,
  language: z.string().nullable(),
  timezone: z.string().nullable(),
  timezoneOffsetMinutes: z.number().nullable(),
  locale: z.string().nullable(),
  webgl: webGlInfoSchema,
  webdriver: z.boolean().nullable(),
  hasWebdriverProp: z.boolean(),
  userAgentData: workerUaDataSchema.optional(),
});

const apiIntegrityEntrySchema = z.object({
  target: z.string(),
  kind: z.enum(["getter", "method"]),
  exists: z.boolean(),
  hasValueDescriptor: z.boolean(),
  shadowedOnInstance: z.boolean(),
  toStringNative: z.boolean(),
  iframeToStringNative: z.boolean().nullable(),
  hasOwnToString: z.boolean(),
  hasOwnPrototype: z.boolean(),
  nameValid: z.boolean(),
  actualName: z.string().nullable(),
  lengthValid: z.boolean(),
  actualLength: z.number().nullable(),
  illegalReceiverThrowsTypeError: z.boolean().nullable(),
  descriptorConfigurable: z.boolean().nullable(),
  cyclicProtoCaught: z.boolean().nullable(),
  objectCreateToStringThrows: z.boolean().nullable(),
  objectCreateToStringV8FrameOk: z.boolean().nullable(),
  reflectOwnKeysValid: z.boolean().nullable(),
  automationStackFrame: z.string().nullable(),
  issues: strArr,
});

const lieDetectionSchema = z.object({
  realms: z.object({
    main: realmSnapshotSchema,
    iframe: realmSnapshotSchema,
    behemothIframe: realmSnapshotSchema.optional(),
    worker: realmSnapshotSchema,
    sharedWorker: realmSnapshotSchema,
  }),
  prototypes: z.object({
    fnToStringHealthy: z.boolean(),
    fnToStringCrossRealmMatch: z.boolean().nullable(),
    behemothToStringMatch: z.boolean().nullable(),
    srcdocSharesRealm: z.boolean().nullable(),
    navigatorOwnProps: strArr,
    entries: z.array(apiIntegrityEntrySchema),
  }),
  userAgentData: z.object({
    supported: z.boolean(),
    brands: z.array(brandVersionSchema),
    mobile: z.boolean().nullable(),
    platform: z.string().nullable(),
    platformVersion: z.string().nullable(),
    architecture: z.string().nullable(),
    bitness: z.string().nullable(),
    model: z.string().nullable(),
    uaFullVersion: z.string().nullable(),
    fullVersionList: z.array(brandVersionSchema),
    error: z.string().optional(),
  }),
  intl: z.object({
    locale: z.string().nullable(),
    timeZone: z.string().nullable(),
    calendar: z.string().nullable(),
    numberingSystem: z.string().nullable(),
  }),
  navigatorUserAgent: z.string(),
  navigatorLanguages: strArr,
  versionFeatures: z.record(z.string().max(64), z.boolean()).optional(),
});

const hardwareSchema = z.object({
  canvasCrossApi: z
    .object({
      mainHash: z.string().max(16).nullable(),
      workerHash: z.string().max(16).nullable(),
      roundtripHash: z.string().max(16).nullable(),
      workerError: z.string().max(300).optional(),
    })
    .optional(),
  canvas: z.object({
    supported: z.boolean(),
    complexHash1: z.string().nullable(),
    complexHash2: z.string().nullable(),
    complexDataUrlStable: z.boolean(),
    complexPixelDiffCount: z.number(),
    complexMaxChannelDelta: z.number(),
    solidColorNoisePixels: z.number(),
    solidColorTotalPixels: z.number(),
    solidDataUrlStable: z.boolean(),
    error: z.string().optional(),
  }),
  webgl: z.object({
    webgl1Supported: z.boolean(),
    webgl2Supported: z.boolean(),
    vendor: z.string().nullable(),
    renderer: z.string().nullable(),
    unmaskedVendor: z.string().nullable(),
    unmaskedRenderer: z.string().nullable(),
    extensionsCount: z.number(),
    sampleExtensions: strArr,
    maxTextureSize: z.number().nullable(),
    maxRenderbufferSize: z.number().nullable(),
    maxViewportDims: z.tuple([z.number(), z.number()]).nullable(),
    maxVertexAttribs: z.number().nullable(),
    maxCombinedTextureUnits: z.number().nullable(),
    shaderPrecision: z.object({
      vertexHighFloat: z.string().nullable(),
      fragmentHighFloat: z.string().nullable(),
      fragmentMediumFloat: z.string().nullable(),
    }),
    webgpu: z.object({
      supported: z.boolean(),
      adapterAvailable: z.boolean(),
      vendor: z.string().nullable(),
      architecture: z.string().nullable(),
      device: z.string().nullable(),
      description: z.string().nullable(),
      isFallbackAdapter: z.boolean().nullable(),
      error: z.string().optional(),
    }),
  }),
  audio: z.object({
    supported: z.boolean(),
    sampleRate: z.number().nullable(),
    maxChannelCount: z.number().nullable(),
    hash1: z.string().nullable(),
    hash2: z.string().nullable(),
    sum1: z.number().nullable(),
    sum2: z.number().nullable(),
    diffSamplesCount: z.number(),
    maxSampleDiff: z.number(),
    copyFromChannelDiffCount: z.number(),
    analyserSilentUniqueCount: z.number().nullable(),
    error: z.string().optional(),
  }),
  fontsAndRects: z.object({
    detectedFonts: strArr,
    windowsFonts: strArr,
    macosFonts: strArr,
    linuxFonts: strArr,
    totalTested: z.number(),
    clientRects: z.object({
      measured: z.boolean().optional(),
      hash: z.string().nullable(),
      repeatDiffCount: z.number(),
      repeatMaxDelta: z.number(),
      twinDiffCount: z.number(),
      twinMaxDelta: z.number(),
      sampleRect: z
        .object({
          width: z.number(),
          height: z.number(),
        })
        .nullable(),
    }),
  }),
  osEnv: z.object({
    voices: z.object({
      supported: z.boolean(),
      loaded: z.boolean().optional(),
      total: z.number(),
      localCount: z.number(),
      sampleNames: strArr,
      windowsMatches: strArr,
      appleMatches: strArr,
      linuxMatches: strArr,
    }),
    screen: z.object({
      width: z.number(),
      height: z.number(),
      availWidth: z.number(),
      availHeight: z.number(),
      colorDepth: z.number(),
      pixelDepth: z.number(),
      innerWidth: z.number(),
      innerHeight: z.number(),
      outerWidth: z.number(),
      outerHeight: z.number(),
      devicePixelRatio: z.number(),
      documentHidden: z.boolean().optional(),
    }),
    jsEngine: z.object({
      detectedEngine: z.enum(["v8", "spidermonkey", "other", "unknown"]),
      evalToStringLength: z.number(),
      errorStackStyle: z.enum(["v8", "at_symbol", "other"]),
      mathHash: z.string(),
      mathSamples: z.object({
        acos: z.number(),
        acosh: z.number(),
        sinh: z.number(),
        tan: z.number(),
        expm1: z.number(),
        cbrt: z.number(),
        log1p: z.number(),
      }),
      nullPropertyError: z.string().nullable(),
      hasToSource: z.boolean(),
    }),
    hardware: z.object({
      hardwareConcurrency: z.number().nullable(),
      deviceMemory: z.number().nullable(),
      maxTouchPoints: z.number(),
    }),
    mediaDevices: z.object({
      supported: z.boolean(),
      audioInput: z.number(),
      videoInput: z.number(),
      audioOutput: z.number(),
      total: z.number(),
      error: z.string().optional(),
    }),
    cssMedia: z.object({
      pointer: z.enum(["fine", "coarse", "none"]),
      anyPointer: z.enum(["fine", "coarse", "none"]),
      hover: z.enum(["hover", "none"]),
      anyHover: z.enum(["hover", "none"]),
      colorGamut: z.enum(["rec2020", "p3", "srgb", "none"]),
      prefersColorScheme: z.enum(["dark", "light", "no-preference"]),
      forcedColors: z.enum(["active", "none"]),
    }),
  }),
  platformEstimate: z.object({
    isBlink: z.boolean(),
    isSecureContext: z.boolean(),
    scores: z.record(z.string(), z.number()),
    estimatedOs: z.string().nullable(),
    highestScore: z.number().nullable(),
    featuresBitmask: z.string(),
    flags: z.object({
      barcodeDetector: z.boolean(),
      contentIndex: z.boolean(),
      contactsManager: z.boolean(),
      downlinkMax: z.boolean(),
      eyeDropper: z.boolean(),
      fileSystemWritable: z.boolean(),
      hid: z.boolean(),
      serial: z.boolean(),
      sharedWorker: z.boolean(),
      touch: z.boolean(),
      appBadge: z.boolean(),
      windowBuffer: z.boolean(),
      mozPrefixed: z.boolean(),
    }),
  }),
  mediaCodecs: z.object({
    hasMediaSource: z.boolean(),
    audioCanPlayTypeHash: z.string().nullable(),
    videoCanPlayTypeHash: z.string().nullable(),
    audioMediaSourceHash: z.string().nullable(),
    videoMediaSourceHash: z.string().nullable(),
    rtcAudioCapabilitiesHash: z.string().nullable(),
    rtcVideoCapabilitiesHash: z.string().nullable(),
    supportsH264: z.boolean(),
    supportsAac: z.boolean(),
    supportsVp8: z.boolean(),
    rtcVideoCodecCount: z.number().nullable(),
    rtcAudioCodecCount: z.number().nullable(),
  }),
  svgMetrics: z.object({
    supported: z.boolean(),
    bBoxSum: z.number().nullable(),
    extentOfCharSum: z.number().nullable(),
    subStringLength: z.number().nullable(),
    computedTextLength: z.number().nullable(),
    uniqueLengthCount: z.number(),
    svgHash: z.string().nullable(),
    shiftSvgPassed: z.boolean().nullable(),
    repeatDiff: z.number(),
    error: z.string().optional(),
  }),
  cssSystemStyles: z.object({
    supported: z.boolean(),
    colorsCount: z.number(),
    colorsHash: z.string().nullable(),
    fontsHash: z.string().nullable(),
    systemFonts: z.record(z.string(), z.string()),
    inferredOsFromFonts: z.enum(["windows", "macos", "linux", "unknown"]),
  }),
  keyboardLayout: z.object({
    supported: z.boolean(),
    layoutSize: z.number().nullable(),
    layoutHash: z.string().nullable(),
    layoutType: z
      .enum(["QWERTY", "QWERTZ", "AZERTY", "Cyrillic", "Other"])
      .nullable(),
    sampleKeys: z.record(z.string(), z.string()),
    error: z.string().optional(),
  }),
  resistance: z.object({
    timerPrecisionReduced: z.boolean(),
    timerElapsedMs: z.number(),
    timerLastDigits: strArr,
    timerResolutionMs: z.number().nullable().optional(),
    privacyBrowser: z.enum(["Firefox RFP"]).nullable(),
    extensionsBitmask: z.string(),
    detectedExtensions: strArr,
  }),
});

const automationSchema = z.object({
  webdriver: z.object({
    webdriver: z.boolean().nullable(),
    webdriverTypeof: z.enum(["boolean", "undefined", "other"]),
    hasWebdriverProp: z.boolean(),
    navigatorOwnProps: strArr,
    hasOwnWebdriverOnInstance: z.boolean(),
    webdriverWritable: z.boolean().nullable(),
    pwInitScriptsDetected: z.boolean(),
    exposeFunctionLeaks: strArr,
    cdpBindingGlobals: strArr,
    artifacts: strArr,
    documentAttributes: strArr,
  }),
  cdp: z.object({
    runtimeEnableDetected: z.boolean(),
    errorStackGetterTriggered: z.boolean(),
    prepareStackTraceTriggered: z.boolean(),
    prepareStackTraceSkipped: z.boolean(),
    errorNameGetterCount: z.number(),
    extraNameLookupsDetected: z.boolean(),
    sourceUrlLeaks: strArr,
    bareSourceUrlFiles: strArr,
    documentInterception: z.object({
      supported: z.boolean(),
      intercepted: z.boolean(),
      nextHopProtocol: z.string().nullable(),
      transferSize: z.number().nullable(),
      deliveryType: z.string().nullable(),
      workerStart: z.number().nullable(),
    }),
    ipcFlooding: z.object({
      supported: z.boolean(),
      applied: z.number().nullable(),
      disabled: z.boolean(),
      error: z.string().optional(),
    }),
  }),
  headlessEnv: z.object({
    isChromium: z.boolean(),
    chromiumMajor: z.number().nullable(),
    hasHeadlessUa: z.boolean(),
    hasWindowChrome: z.boolean(),
    connectionRtt: z.number().nullable(),
    pluginsCount: z.number(),
    isValidPluginArray: z.boolean(),
    pluginOverflowValid: z.boolean().nullable(),
    pluginSelfRefValid: z.boolean().nullable(),
    pdfViewerEnabled: z.boolean().nullable(),
    anyPointerValues: strArr,
    viewportWidth: z.number(),
    viewportHeight: z.number(),
    screenWidth: z.number(),
    screenHeight: z.number(),
    activeTextLight: z.string().nullable(),
    forcedColorsActive: z.boolean(),
    maxTouchPoints: z.number(),
    navigatorPlatform: z.string(),
    navigatorVendor: z.string(),
    hasUserAgentData: z.boolean(),
    userAgentDataMobile: z.boolean().nullable(),
    userAgentDataBrands: strArr,
    userAgentDataFullBrands: strArr,
  }),
  permissions: z.object({
    notificationPermission: z.enum([
      "default",
      "granted",
      "denied",
      "unsupported",
    ]),
    permissionsQueryState: z.enum([
      "prompt",
      "granted",
      "denied",
      "unsupported",
      "error",
    ]),
    error: z.string().optional(),
  }),
  behavior: z.object({
    elapsedMs: z.number(),
    clickIsTrusted: z.boolean().nullable(),
    clickPointerType: z.string().nullable(),
    clickDetail: z.number().nullable(),
    clickCoords: z.object({ x: z.number(), y: z.number() }).nullable(),
    untrustedEventCount: z.number(),
    totalEventsObserved: z.number(),
    coordLeakCount: z.number(),
    clickCoordLeak: z.boolean(),
    clickWithoutMouseMove: z.boolean(),
    clickStackLeaks: strArr,
    clickBareStackFiles: strArr,
    mouse: z.object({
      pointsCount: z.number(),
      totalDistancePx: z.number(),
      straightnessRatio: z.number().nullable(),
      collinearRatio: z.number().nullable(),
      microMoveCount: z.number(),
      avgSpeedPxPerMs: z.number().nullable(),
      speedCv: z.number().nullable(),
      accelSignChanges: z.number(),
      dtStdMs: z.number().nullable(),
    }),
    touchEventsCount: z.number(),
    scrollEventsCount: z.number(),
    keyboard: z.object({
      intervalsCount: z.number(),
      meanIntervalMs: z.number().nullable(),
      stdIntervalMs: z.number().nullable(),
      minIntervalMs: z.number().nullable(),
    }),
  }),
});

const submissionSchema = z.object({
  tlsProbeRaw: z.unknown().nullable().optional(),
  tlsProbeError: z.string().optional(),
  siteNextHopProtocol: z.string().nullable().optional(),
  webrtc: z.object({
    supported: z.boolean(),
    blockedOrEmpty: z.boolean(),
    publicIps: strArr,
    localIps: strArr,
    mdnsHosts: strArr,
    candidateTypes: strArr,
    candidates: z
      .array(
        z.object({
          address: z.string().max(256),
          family: z.union([z.literal(4), z.literal(6)]).nullable(),
          type: z.string().max(32).nullable(),
          protocol: z.string().max(16).nullable(),
          scope: z.enum(["public", "local", "mdns"]),
        }),
      )
      .max(64)
      .optional(),
    gatheringStatus: z.enum(["complete", "timeout", "offer_error"]).optional(),
    error: z.string().optional(),
  }),
  dnsSession: z
    .object({
      provider: z.enum(["custom", "bash.ws", "unavailable"]),
      testId: z.string().nullable(),
    })
    .nullable()
    .optional(),
  clientContext: z.object({
    userAgent: z.string(),
    platform: z.string(),
    uaBrands: strArr,
    uaPlatform: z.string(),
    languages: strArr,
    timezone: z.string(),
    timezoneOffsetMinutes: z.number(),
    measuredAt: z.string().max(64).optional(),
    httpRttMs: z.number().min(0).max(60_000).nullable().optional(),
  }),
  // Блоки валідуються окремо: помилка в одному не скасовує решту звіту.
  lieDetection: z.unknown().optional(),
  hardware: z.unknown().optional(),
  automation: z.unknown().optional(),
});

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

  const hardwareChecks = supported && hardware
    ? analyzeHardwareSignals({
        claimedBrowser: uaSummary.browser,
        claimedOs: uaSummary.os,
        submission: hardware,
      })
    : [];

  const automationChecks = supported && automation
    ? analyzeAutomationSignals({
        submission: automation,
        claimedBrowser: uaSummary.browser,
        claimedOs: uaSummary.os,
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
