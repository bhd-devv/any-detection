import { register } from "node:module";
register("./register-alias.mjs", import.meta.url);

import test from "node:test";
import assert from "node:assert/strict";

const {
  submissionSchema,
  lieDetectionSchema,
  hardwareSchema,
  automationSchema,
} = await import("@/modules/network/schemas");
const { classifyH2Settings } = await import("@/modules/network/references");
const { analyzeNetworkSignals } = await import("@/modules/network/analyzer");
const { analyzeLieDetectionSignals } = await import("@/modules/lieDetection/analyzer");
const { analyzeHardwareSignals } = await import("@/modules/hardware/analyzer");
const { analyzeAutomationSignals } = await import("@/modules/automation/analyzer");
const { BehaviorTracker } = await import("@/modules/automation/behaviorTracker");
const { buildScore } = await import("@/modules/network/scoring");

function makeRealm(overrides = {}) {
  return {
    supported: true,
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    platform: "MacIntel",
    oscpu: null,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    languages: ["en-US", "en"],
    language: "en-US",
    timezone: "Europe/Kyiv",
    timezoneOffsetMinutes: -120,
    temporalTimeZone: "Europe/Kyiv",
    temporalOffsetMinutes: -120,
    screen: {
      width: 1728,
      height: 1117,
      availWidth: 1728,
      availHeight: 1080,
      colorDepth: 30,
      devicePixelRatio: 2,
    },
    locale: "en-US",
    webgl: {
      vendor: "Google Inc. (Apple)",
      renderer: "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)",
      unmaskedVendor: "Google Inc. (Apple)",
      unmaskedRenderer: "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)",
      via: "canvas",
    },
    webdriver: false,
    hasWebdriverProp: false,
    userAgentData: {
      supported: true,
      brands: [{ brand: "Google Chrome", version: "131" }],
      mobile: false,
      platform: "macOS",
      platformVersion: "15.0.0",
      architecture: "arm",
      bitness: "64",
      model: "",
      uaFullVersion: "131.0.0.0",
      fullVersionList: [{ brand: "Google Chrome", version: "131.0.0.0" }],
      wow64: false,
      formFactors: ["Desktop"],
      allHighEntropyEmpty: false,
    },
    httpEcho: null,
    workerIntegrity: null,
    ...overrides,
  };
}

function makeBaseLieDetection(overrides = {}) {
  const main = makeRealm();
  return {
    realms: {
      main,
      iframe: makeRealm(),
      worker: makeRealm({
        screen: null,
        httpEcho: {
          ok: true,
          ua: main.userAgent,
          secChUa: '"Google Chrome";v="131"',
          secChPlatform: '"macOS"',
          secChMobile: "?0",
          secChPlatformVersion: '"15.0.0"',
          secChModel: '""',
          secChArch: '"arm"',
          secChBitness: '"64"',
          secChFullVersionList: '"Google Chrome";v="131.0.0.0"',
          acceptLanguage: "en-US,en;q=0.9",
          secFetchDest: "empty",
        },
      }),
      moduleWorker: makeRealm({ screen: null }),
      sharedWorker: makeRealm({ screen: null }),
    },
    prototypes: {
      fnToStringHealthy: true,
      fnToStringCrossRealmMatch: true,
      behemothToStringMatch: true,
      srcdocSharesRealm: true,
      navigatorOwnProps: [],
      navigatorOwnSymbolsCount: 0,
      entries: [],
    },
    userAgentData: {
      supported: true,
      brands: [{ brand: "Google Chrome", version: "131" }],
      mobile: false,
      platform: "macOS",
      platformVersion: "15.0.0",
      architecture: "arm",
      bitness: "64",
      model: "",
      uaFullVersion: "131.0.0.0",
      fullVersionList: [{ brand: "Google Chrome", version: "131.0.0.0" }],
      wow64: false,
      formFactors: ["Desktop"],
    },
    intl: {
      locale: "en-US",
      timeZone: "Europe/Kyiv",
      temporalTimeZone: "Europe/Kyiv",
      temporalOffsetMinutes: -120,
      calendar: "gregory",
      numberingSystem: "latn",
    },
    intlBuild: {
      supportedTimeZonesCount: 418,
      hasEuropeKyiv: true,
      displayNameUs: "United States",
      datePartsCount: 5,
      timeZoneNameLong: "Eastern European Standard Time",
      dateToLocaleMatch: true,
    },
    navigatorUserAgent: main.userAgent,
    navigatorLanguages: ["en-US", "en"],
    navigatorIdentity: {
      platform: "MacIntel",
      vendor: "Google Inc.",
      productSub: "20030107",
      oscpu: null,
      buildID: null,
      appVersion:
        "5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      hasNavigatorConnection: true,
      hasWebkitAppRegion: true,
      hasMozFocusRing: false,
    },
    ...overrides,
  };
}

function makeBaseHardware(overrides = {}) {
  return {
    canvasCrossApi: {
      mainHash: "aaaa1111",
      workerHash: "aaaa1111",
      iframeHash: "aaaa1111",
      roundtripHash: "aaaa1111",
      blobRoundtripHash: "aaaa1111",
      workerBlobRoundtripHash: "aaaa1111",
      textMetrics: {
        hash: "11223344",
        repeatDiff: 0,
        width: 240.5,
        actualBoundingBoxAscent: 12.2,
        actualBoundingBoxDescent: 3.1,
      },
    },
    canvas: {
      supported: true,
      complexHash1: "c1",
      complexHash2: "c1",
      complexDataUrlStable: true,
      complexPixelDiffCount: 0,
      complexMaxChannelDelta: 0,
      solidColorNoisePixels: 0,
      solidColorTotalPixels: 256,
      solidDataUrlStable: true,
      clearRectNoisePixels: 0,
      putImageDataDiffPixels: 0,
      isPointInPathValid: true,
      colorSpace: "srgb",
    },
    webgl: {
      webgl1Supported: true,
      webgl2Supported: true,
      vendor: "Google Inc. (Apple)",
      renderer: "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)",
      unmaskedVendor: "Google Inc. (Apple)",
      unmaskedRenderer: "ANGLE (Apple, Apple M3 Pro, OpenGL 4.1)",
      extensionsCount: 30,
      sampleExtensions: ["OES_texture_float"],
      compressedTextureFormats: ["WEBGL_compressed_texture_s3tc"],
      maxTextureSize: 16384,
      maxRenderbufferSize: 16384,
      maxViewportDims: [16384, 16384],
      maxVertexAttribs: 16,
      maxCombinedTextureUnits: 32,
      shaderPrecision: {
        vertexHighFloat: "127/127/23",
        fragmentHighFloat: "127/127/23",
        fragmentMediumFloat: "15/15/10",
      },
      webgpu: {
        supported: true,
        adapterAvailable: true,
        vendor: "apple",
        architecture: "metal-3",
        device: "Apple M3 Pro",
        description: "Apple M3 Pro",
        isFallbackAdapter: false,
      },
    },
    audio: {
      supported: true,
      sampleRate: 48000,
      maxChannelCount: 2,
      hardwareSampleRate: 48000,
      hardwareMaxChannelCount: 2,
      baseLatency: 0.005,
      outputLatency: 0.01,
      hash1: "aud1",
      hash2: "aud1",
      sum1: 12.5,
      sum2: 12.5,
      diffSamplesCount: 0,
      maxSampleDiff: 0,
      copyFromChannelDiffCount: 0,
      analyserSilentUniqueCount: 1,
      iframeHash: "aud1",
      iframeMismatch: false,
      compressorReduction1: -10.5,
      compressorReduction2: -10.5,
      iframeCompressorReduction: -10.5,
    },
    fontsAndRects: {
      detectedFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Helvetica Neue"],
      windowsFonts: [],
      win11Fonts: [],
      macosFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Helvetica Neue"],
      linuxFonts: [],
      androidFonts: [],
      totalTested: 30,
      clientRects: {
        measured: true,
        hash: "rects1",
        repeatDiffCount: 0,
        repeatMaxDelta: 0,
        twinDiffCount: 0,
        twinMaxDelta: 0,
        sampleRect: { width: 100, height: 20 },
      },
    },
    osEnv: {
      voices: {
        supported: true,
        loaded: true,
        total: 5,
        localCount: 5,
        defaultVoiceName: "Samantha",
        defaultVoiceLang: "en-US",
        sampleNames: ["Samantha"],
        windowsMatches: [],
        appleMatches: ["Samantha"],
        linuxMatches: [],
      },
      screen: {
        width: 1728,
        height: 1117,
        availWidth: 1728,
        availHeight: 1080,
        colorDepth: 30,
        pixelDepth: 30,
        innerWidth: 1400,
        innerHeight: 900,
        outerWidth: 1400,
        outerHeight: 980,
        devicePixelRatio: 2,
      },
      scrollbarWidth: 0,
      jsEngine: {
        detectedEngine: "v8",
        evalToStringLength: 33,
        errorStackStyle: "v8",
        mathHash: "mh1",
        mathSamples: {
          acos: 1,
          acosh: 1,
          sinh: 1,
          tan: 1,
          expm1: 1,
          cbrt: 1,
          log1p: 1,
        },
        nullPropertyError: "Cannot read properties of null (reading 'x')",
        hasToSource: false,
      },
      hardware: {
        hardwareConcurrency: 8,
        deviceMemory: 8,
        maxTouchPoints: 0,
      },
      mediaDevices: {
        supported: true,
        audioInput: 1,
        videoInput: 1,
        audioOutput: 1,
        total: 3,
      },
      cssMedia: {
        pointer: "fine",
        anyPointer: "fine",
        hover: "hover",
        anyHover: "hover",
        colorGamut: "p3",
        prefersColorScheme: "dark",
        forcedColors: "none",
      },
      wasmArch: {
        supported: true,
        sqrtNegOneHex: "7fc00000",
        relaxedTruncNanHex: "00000000",
        relaxedMinHex: "7fc00000",
        inferredArch: "arm",
      },
    },
    platformEstimate: {
      isBlink: true,
      isSecureContext: true,
      scores: { macos: 90 },
      estimatedOs: "macos",
      highestScore: 90,
      featuresBitmask: "ffff",
      flags: {
        barcodeDetector: false,
        contentIndex: false,
        contactsManager: false,
        downlinkMax: false,
        eyeDropper: true,
        fileSystemWritable: true,
        hid: true,
        serial: true,
        sharedWorker: true,
        touch: false,
        appBadge: true,
        windowBuffer: false,
        mozPrefixed: false,
      },
    },
    mediaCodecs: {
      hasMediaSource: true,
      audioCanPlayTypeHash: "ac",
      videoCanPlayTypeHash: "vc",
      audioMediaSourceHash: "am",
      videoMediaSourceHash: "vm",
      rtcAudioCapabilitiesHash: "ra",
      rtcVideoCapabilitiesHash: "rv",
      supportsH264: true,
      supportsAac: true,
      supportsVp8: true,
      rtcVideoCodecCount: 6,
      rtcAudioCodecCount: 3,
      eme: {
        supported: true,
        widevine: true,
        playready: false,
      },
    },
    svgMetrics: {
      supported: true,
      bBoxSum: 100,
      extentOfCharSum: 80,
      subStringLength: 40,
      computedTextLength: 90,
      uniqueLengthCount: 1,
      svgHash: "svg1",
      shiftSvgPassed: true,
      repeatDiff: 0,
    },
    cssSystemStyles: {
      supported: true,
      colorsCount: 25,
      colorsHash: "cc1",
      fontsHash: "fh1",
      systemFonts: { menu: "-apple-system" },
      inferredOsFromFonts: "macos",
    },
    keyboardLayout: {
      supported: true,
      layoutSize: 48,
      layoutHash: "kl1",
      layoutType: "QWERTY",
      sampleKeys: { KeyQ: "q" },
    },
    resistance: {
      timerPrecisionReduced: false,
      timerElapsedMs: 1.5,
      timerLastDigits: ["1", "2"],
      privacyBrowser: null,
      extensionsBitmask: "0",
      detectedExtensions: [],
    },
    ...overrides,
  };
}

function makeBaseAutomation(overrides = {}) {
  return {
    webdriver: {
      webdriver: false,
      webdriverTypeof: "boolean",
      hasWebdriverProp: false,
      navigatorOwnProps: [],
      hasOwnWebdriverOnInstance: false,
      webdriverWritable: false,
      pwInitScriptsDetected: false,
      exposeFunctionLeaks: [],
      cdpBindingGlobals: [],
      artifacts: [],
      firefoxAutomationArtifacts: [],
      documentAttributes: [],
      protoWebdriverDescValid: true,
      protoWebdriverIssues: [],
    },
    cdp: {
      runtimeEnableDetected: false,
      workerRuntimeEnableDetected: false,
      errorStackGetterTriggered: false,
      prepareStackTraceTriggered: false,
      prepareStackTraceSkipped: false,
      errorNameGetterCount: 1,
      extraNameLookupsDetected: false,
      domElementIdGetterTriggered: false,
      sourceUrlLeaks: [],
      bareSourceUrlFiles: [],
      documentInterception: {
        supported: true,
        intercepted: false,
        nextHopProtocol: "h2",
        transferSize: 1024,
        deliveryType: "",
        workerStart: 0,
      },
      ipcFlooding: {
        supported: true,
        applied: 250,
        disabled: false,
      },
    },
    headlessEnv: {
      isChromium: true,
      chromiumMajor: 131,
      hasHeadlessUa: false,
      hasWindowChrome: true,
      connectionRtt: 50,
      pluginsCount: 5,
      isValidPluginArray: true,
      pluginOverflowValid: true,
      pluginSelfRefValid: true,
      pdfViewerEnabled: true,
      anyPointerValues: ["fine"],
      viewportWidth: 1400,
      viewportHeight: 900,
      screenWidth: 1728,
      screenHeight: 1117,
      activeTextLight: "rgb(0, 0, 0)",
      forcedColorsActive: false,
      maxTouchPoints: 0,
      navigatorPlatform: "MacIntel",
      navigatorVendor: "Google Inc.",
      hasUserAgentData: true,
      userAgentDataMobile: false,
      userAgentDataBrands: ["Google Chrome 131"],
      userAgentDataFullBrands: ["Google Chrome 131.0.0.0"],
      windowChromeShape: {
        present: true,
        ownKeysCount: 3,
        hasApp: true,
        hasCsi: true,
        hasLoadTimes: true,
        hasRuntime: false,
        csiNative: true,
        keys: ["loadTimes", "csi", "app"],
        loadTimesNative: true,
        loadTimesKeysCount: 13,
        loadTimesConnectionInfo: "h2",
        loadTimesRequestTimeDeltaMs: -120,
        csiStartDeltaMs: 12,
        csiPageT: 150,
        appIsInstalled: false,
      },
    },
    permissions: {
      notificationPermission: "default",
      permissionsQueryState: "prompt",
    },
    behavior: {
      elapsedMs: 4200,
      clickIsTrusted: true,
      clickPointerType: "mouse",
      clickDetail: 1,
      clickCoords: { x: 250, y: 310 },
      untrustedEventCount: 0,
      totalEventsObserved: 45,
      coordLeakCount: 0,
      clickCoordLeak: false,
      clickWithoutMouseMove: false,
      clickWithoutPointerDown: false,
      clickDocumentHasFocus: true,
      clickStackLeaks: [],
      clickBareStackFiles: [],
      mouse: {
        pointsCount: 32,
        totalDistancePx: 290,
        straightnessRatio: 1.15,
        collinearRatio: 0.25,
        microMoveCount: 5,
        avgSpeedPxPerMs: 0.65,
        speedCv: 0.42,
        accelSignChanges: 6,
        dtStdMs: 9.2,
        movementZeroCount: 2,
        movementTotalCount: 30,
        coalescedMovesTotal: 30,
        coalescedMultiCount: 12,
        coalescedZeroCount: 0,
        maxCoalescedLen: 3,
        pointerDownCount: 1,
        pointerDownZeroPressureCount: 0,
        pointerDownTrustedCount: 1,
        pointerDownZeroButtonsCount: 0,
        pointerDownEmptyTypeCount: 0,
        mozInputSourceZeroCount: 0,
        maxEventTimeDriftMs: 8,
      },
      touchEventsCount: 0,
      scrollEventsCount: 1,
      keyboard: {
        intervalsCount: 0,
        meanIntervalMs: null,
        stdIntervalMs: null,
        minIntervalMs: null,
      },
    },
    ...overrides,
  };
}

test("Zod schemas preserve all Pass 7 & Phase 1 fields and accept legacy previousFingerprints", () => {
  const lie = makeBaseLieDetection();
  const hw = makeBaseHardware();
  const auto = makeBaseAutomation();

  const parsedLie = lieDetectionSchema.parse(lie);
  assert.equal(parsedLie.realms.worker.httpEcho?.secChArch, '"arm"');
  assert.equal(parsedLie.realms.worker.httpEcho?.secChFullVersionList, '"Google Chrome";v="131.0.0.0"');
  assert.equal(parsedLie.realms.moduleWorker?.supported, true);
  assert.equal(parsedLie.realms.main.userAgentData?.wow64, false);
  assert.deepEqual(parsedLie.realms.main.userAgentData?.formFactors, ["Desktop"]);
  assert.equal(parsedLie.prototypes.navigatorOwnSymbolsCount, 0);
  assert.equal(parsedLie.intlBuild?.dateToLocaleMatch, true);
  assert.equal(parsedLie.navigatorIdentity?.hasWebkitAppRegion, true);
  assert.equal(parsedLie.navigatorIdentity?.hasMozFocusRing, false);

  const parsedHw = hardwareSchema.parse(hw);
  assert.equal(parsedHw.canvasCrossApi?.iframeHash, "aaaa1111");
  assert.equal(parsedHw.canvasCrossApi?.workerBlobRoundtripHash, "aaaa1111");
  assert.equal(parsedHw.audio.compressorReduction1, -10.5);
  assert.equal(parsedHw.audio.iframeCompressorReduction, -10.5);
  assert.equal(parsedHw.osEnv.wasmArch?.inferredArch, "arm");
  assert.equal(parsedHw.mediaCodecs.eme?.widevine, true);

  const parsedAuto = automationSchema.parse(auto);
  assert.equal(parsedAuto.cdp.workerRuntimeEnableDetected, false);
  assert.equal(parsedAuto.headlessEnv.windowChromeShape?.loadTimesConnectionInfo, "h2");
  assert.equal(parsedAuto.headlessEnv.windowChromeShape?.loadTimesRequestTimeDeltaMs, -120);
  assert.equal(parsedAuto.behavior.clickWithoutPointerDown, false);
  assert.equal(parsedAuto.behavior.mouse.mozInputSourceZeroCount, 0);

  const parsedSub = submissionSchema.parse({
    webrtc: {
      supported: true,
      blockedOrEmpty: false,
      publicIps: [],
      localIps: [],
      mdnsHosts: ["abcd.local"],
      candidateTypes: ["host"],
      iframeLocalIps: ["192.168.1.50"],
      iframeSdpEngine: "firefox",
      sdpEngine: "chrome",
      sdpMaxMessageSize: 262144,
    },
    clientContext: {
      userAgent: lie.navigatorUserAgent,
      platform: "MacIntel",
      uaBrands: ["Google Chrome 131"],
      uaPlatform: "macOS",
      languages: ["en-US"],
      timezone: "Europe/Kyiv",
      timezoneOffsetMinutes: -120,
      previousFingerprints: {
        userAgent: lie.navigatorUserAgent,
        webglRenderer: "ANGLE",
        dpr: 2,
        canvasHash: "c1",
        audioHash: "aud1",
        webglReadPixelsHash: "rp1",
      },
    },
  });
  assert.equal(parsedSub.webrtc.sdpMaxMessageSize, 262144);
  assert.deepEqual(parsedSub.webrtc.iframeLocalIps, ["192.168.1.50"]);
  assert.equal(parsedSub.webrtc.iframeSdpEngine, "firefox");
  assert.equal(parsedSub.clientContext.previousFingerprints?.clientRectsHash, undefined);
});

test("H2 structural classification, remote probe RTT gap, legacy Kyber, Priority mismatch, and iframe WebRTC leak", () => {
  assert.equal(
    classifyH2Settings("1:65536;2:0;4:6291456;6:262144;9:1", "15663105"),
    "chrome",
  );
  assert.equal(
    classifyH2Settings("1:65536;2:0;4:131072;5:16384;9:1", "12517377"),
    "firefox",
  );

  const chromeUa =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36";
  const report = analyzeNetworkSignals({
    httpIp: "198.51.100.10",
    httpUserAgent: chromeUa,
    httpSecChUaPlatform: '"macOS"',
    httpHeaders: new Headers({
      "user-agent": chromeUa,
      "accept-language": "en-US,en;q=0.9",
    }),
    clientContext: {
      userAgent: chromeUa,
      platform: "MacIntel",
      uaBrands: ["Google Chrome 137"],
      uaPlatform: "macOS",
      languages: ["en-US", "en"],
      timezone: "Europe/Kyiv",
      timezoneOffsetMinutes: -120,
      httpRttMs: 420,
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: null,
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: "a",
        ja3Hash: "b",
        ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
        ja4Raw: "t13d1516h2_001b",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 16,
        extensionsCount: 15,
        hasGrease: true,
        hasPqKeyExchange: false,
        hasLegacyKyber: true,
        firstCipher: "1301",
        handshakeRttMs: 140,
      },
      http: {
        version: "h2",
        akamaiFingerprint: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        akamaiHash: "h2hash",
        pseudoHeaderOrder: "m,a,s,p",
        windowUpdate: 15663105,
        settings: "1:65536;2:0;4:6291456;6:262144",
        siteNextHopProtocol: "h2",
        ja4h: "ge20cn050000_abc_def",
        headerOrder: "host,user-agent,accept",
        fingerprintScope: "request",
        reqPriority: "u=4",
      },
      tcpIp: {
        ipVersion: 4,
        ttl: 64,
        initialTtl: 64,
        inferredOs: "linux_or_macos",
        source: "syn_exact",
        windowSize: 65535,
        mss: 1460,
        estimatedMtu: 1500,
        wscale: 6,
        p0f: null,
        ja4t: null,
        tcpOptions: "M,W,T,S,E",
        df: true,
        tsVal: 12345,
        rttMs: 15,
      },
    },
    ipIntel: {
      source: "unavailable",
      ip: "198.51.100.10",
      countryCode: null,
      countryName: null,
      region: null,
      city: null,
      timezone: null,
      isp: null,
      org: null,
      asn: null,
      isHosting: null,
      isProxy: null,
      isVpn: null,
      isTor: null,
    },
    dnsLeak: {
      provider: "unavailable",
      status: "error",
      resolvers: [],
    },
    webrtc: {
      supported: true,
      blockedOrEmpty: false,
      publicIps: [],
      localIps: [],
      mdnsHosts: ["uuid.local"],
      candidateTypes: ["host"],
      iframePublicIps: [],
      iframeLocalIps: ["192.168.1.44"],
      iframeSdpEngine: "firefox",
      iframeMismatch: true,
      sdpEngine: "chrome",
    },
  });

  const allChecks = [
    ...report.grouped.problems,
    ...report.grouped.inaccuracies,
    ...report.grouped.ok,
    ...report.grouped.unknown,
  ];
  const ids = new Set(allChecks.map((c) => c.id));
  assert.equal(ids.has("rtt_tls_proxy_gap"), true, "isRemoteProbe must work with httpIp when probeIp is null");
  assert.equal(ids.has("tls_pq_legacy_kyber"), true);
  assert.equal(ids.has("http2_priority_browser_mismatch"), true);
  assert.equal(ids.has("webrtc_iframe_leak"), true);
});

test("Lie Detection catches engine CSS/API mismatch, appVersion mismatch, Symbols, and Worker wow64", () => {
  const base = makeBaseLieDetection();
  const baseMain = makeRealm();
  const modified = makeBaseLieDetection({
    navigatorIdentity: {
      ...base.navigatorIdentity,
      appVersion: "5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
      hasNavigatorConnection: false,
      hasWebkitAppRegion: false,
      hasMozFocusRing: true,
    },
    prototypes: {
      ...base.prototypes,
      navigatorOwnSymbolsCount: 2,
    },
    realms: {
      ...base.realms,
      worker: makeRealm({
        screen: null,
        userAgentData: {
          ...baseMain.userAgentData,
          wow64: true,
          formFactors: ["Automotive"],
        },
      }),
    },
  });

  const checks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({
      "user-agent": base.navigatorUserAgent,
      "sec-ch-ua": '"Google Chrome";v="131"',
      "sec-ch-ua-platform": '"macOS"',
      "accept-language": "en-US,en;q=0.9",
    }),
    submission: modified,
  });

  const ids = new Set(checks.map((c) => c.id));
  assert.equal(ids.has("engine_css_api_mismatch"), true);
  assert.equal(ids.has("navigator_platform_mismatch"), true);
  assert.equal(ids.has("proto_navigator_own_props"), true);
  assert.equal(ids.has("realm_cross_leak"), true);
});

test("Hardware rules catch WASM arch mismatch, PlayReady leak, missing Widevine, compressor reduction & iframe canvas", () => {
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    claimedArch: "x86",
    navigatorPlatform: "MacIntel",
    submission: makeBaseHardware({
      audio: {
        ...makeBaseHardware().audio,
        compressorReduction1: -10.5,
        compressorReduction2: -14.2,
        iframeCompressorReduction: -7.1,
      },
      canvasCrossApi: {
        ...makeBaseHardware().canvasCrossApi,
        iframeHash: "deadbeef",
        workerBlobRoundtripHash: "cafebabe",
      },
      mediaCodecs: {
        ...makeBaseHardware().mediaCodecs,
        eme: {
          supported: true,
          widevine: false,
          playready: true,
        },
      },
    }),
  });

  const ids = new Set(checks.map((c) => c.id));
  assert.equal(ids.has("wasm_arch_mismatch"), true);
  assert.equal(ids.has("eme_playready_chrome_leak"), true);
  assert.equal(ids.has("eme_widevine_missing"), true);
  assert.equal(ids.has("audio_dynamic_noise"), true);
  assert.equal(ids.has("audio_iframe_mismatch"), true);
  assert.equal(ids.has("canvas_cross_api_mismatch"), true);

  // Real Firefox on macOS Apple Silicon (navigatorPlatform = "MacIntel", claimedArch = null, and widevine may be missing in fresh profile) must NOT false-positive on WASM arch or EME
  const firefoxBase = makeBaseHardware();
  const firefoxMacChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    claimedArch: null,
    navigatorPlatform: "MacIntel",
    userAgent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
    submission: makeBaseHardware({
      mediaCodecs: {
        ...firefoxBase.mediaCodecs,
        eme: {
          supported: true,
          widevine: false,
          playready: false,
        },
      },
    }),
  });
  assert.equal(firefoxMacChecks.some((c) => c.id === "wasm_arch_mismatch"), false);
  assert.equal(firefoxMacChecks.some((c) => c.id === "wasm_arch_ok"), true);
  assert.equal(firefoxMacChecks.some((c) => c.id === "eme_widevine_missing"), false);
});

test("BehaviorTracker resets pointer counters cleanly and detects clickWithoutPointerDown & mozInputSource", () => {
  const listeners = new Map();
  const fakeWindow = {
    addEventListener(type, fn) {
      const list = listeners.get(type) ?? [];
      list.push(fn);
      listeners.set(type, list);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type) ?? [];
      listeners.set(
        type,
        list.filter((item) => item !== fn),
      );
    },
    emit(type, event) {
      for (const fn of listeners.get(type) ?? []) {
        fn(event);
      }
    },
  };
  const prevWindow = globalThis.window;
  globalThis.window = fakeWindow;

  try {
    const tracker = new BehaviorTracker();
    tracker.attach();

    fakeWindow.emit("pointerdown", {
      type: "pointerdown",
      isTrusted: true,
      pointerType: "",
      buttons: 0,
      pressure: 0,
      mozInputSource: 0,
    });
    let snap = tracker.snapshot();
    assert.equal(snap.mouse.pointerDownTrustedCount, 1);
    assert.equal(snap.mouse.pointerDownZeroButtonsCount, 1);
    assert.equal(snap.mouse.pointerDownEmptyTypeCount, 1);
    assert.equal(snap.mouse.mozInputSourceZeroCount, 1);

    tracker.reset();
    snap = tracker.snapshot();
    assert.equal(snap.mouse.pointerDownTrustedCount, 0);
    assert.equal(snap.mouse.pointerDownZeroButtonsCount, 0);
    assert.equal(snap.mouse.pointerDownEmptyTypeCount, 0);
    assert.equal(snap.mouse.mozInputSourceZeroCount, 0);
    assert.equal(snap.clickWithoutPointerDown, false);

    // Mouse click without prior pointerdown => flagged
    tracker.recordTriggerClick({
      isTrusted: true,
      clientX: 120,
      clientY: 80,
      detail: 1,
      pointerType: "mouse",
      mozInputSource: 0,
    });
    snap = tracker.snapshot();
    assert.equal(snap.clickWithoutPointerDown, true);
    assert.equal(snap.mouse.mozInputSourceZeroCount, 1);

    // Keyboard activation (detail: 0, 0,0 coords) => not flagged
    tracker.reset();
    tracker.recordTriggerClick({
      isTrusted: true,
      clientX: 0,
      clientY: 0,
      detail: 0,
      pointerType: "",
      mozInputSource: 0,
    });
    snap = tracker.snapshot();
    assert.equal(snap.clickWithoutPointerDown, false);
    assert.equal(snap.mouse.mozInputSourceZeroCount, 0);

    tracker.detach();
  } finally {
    globalThis.window = prevWindow;
  }
});

test("Automation rules detect Worker CDP trap, loadTimes tampering, clickWithoutPointerDown, and mozInputSource === 0", () => {
  const auto = makeBaseAutomation({
    cdp: {
      ...makeBaseAutomation().cdp,
      workerRuntimeEnableDetected: true,
    },
    headlessEnv: {
      ...makeBaseAutomation().headlessEnv,
      windowChromeShape: {
        ...makeBaseAutomation().headlessEnv.windowChromeShape,
        loadTimesConnectionInfo: "http/1.1",
        loadTimesRequestTimeDeltaMs: 120_000,
      },
    },
    behavior: {
      ...makeBaseAutomation().behavior,
      clickWithoutPointerDown: true,
      mouse: {
        ...makeBaseAutomation().behavior.mouse,
        mozInputSourceZeroCount: 2,
      },
    },
  });

  const checks = analyzeAutomationSignals({
    submission: auto,
    claimedBrowser: "chrome",
    claimedOs: "macos",
  });
  const ids = new Set(checks.map((c) => c.id));
  assert.equal(ids.has("cdp_inspection_observed"), true);
  assert.equal(ids.has("window_chrome_tampered"), true);
  assert.equal(ids.has("behavior_pointer_synthetic"), true);
});

test("CAUSE_GROUPS groups new Pass 7 check IDs to prevent double penalties", () => {
  const makeCheck = (id, category, severity = "problem") => ({
    id,
    category,
    categoryLabel: category,
    title: id,
    severity,
    summary: id,
    details: [],
  });

  const scored = buildScore([
    makeCheck("wasm_arch_mismatch", "os_env_engine", "problem"),
    makeCheck("eme_widevine_missing", "os_env_engine", "inaccuracy"),
    makeCheck("engine_css_api_mismatch", "headers_js_api", "problem"),
    makeCheck("eme_playready_chrome_leak", "os_env_engine", "problem"),
    makeCheck("tls_pq_legacy_kyber", "tls", "inaccuracy"),
    makeCheck("http2_priority_browser_mismatch", "http_protocol", "inaccuracy"),
  ]);

  const causeNames = new Set(scored.causes.map((c) => c.cause));
  assert.equal(causeNames.has("os_environment_mismatch"), true);
  assert.equal(causeNames.has("engine_identity"), true);
  assert.equal(causeNames.has("client_tls_stack"), true);
});
