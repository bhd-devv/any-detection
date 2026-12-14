import { register } from "node:module";
import { test } from "node:test";
import assert from "node:assert/strict";

register("./register-alias.mjs", import.meta.url);

const { analyzeLieDetectionSignals } = await import("../src/modules/lieDetection/analyzer.ts");
const { analyzeHardwareSignals } = await import("../src/modules/hardware/analyzer.ts");
const { analyzeAutomationSignals } = await import("../src/modules/automation/analyzer.ts");
const { analyzeNetworkSignals } = await import("../src/modules/network/analyzer.ts");
const { isCoordinateLeak } = await import("../src/modules/automation/behaviorTracker.ts");

function makeBaseRealm(overrides = {}) {
  return {
    supported: true,
    userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    platform: "Win32",
    oscpu: null,
    hardwareConcurrency: 8,
    deviceMemory: 8,
    languages: ["en-US", "en"],
    language: "en-US",
    timezone: "America/New_York",
    timezoneOffsetMinutes: -300,
    locale: "en-US",
    webgl: {
      vendor: "Google Inc. (NVIDIA)",
      renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      unmaskedVendor: "Google Inc. (NVIDIA)",
      unmaskedRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      via: "canvas",
    },
    webdriver: false,
    hasWebdriverProp: true,
    userAgentData: null,
    ...overrides,
  };
}

function makeBaseLieSubmission(overrides = {}) {
  const main = makeBaseRealm();
  return {
    realms: {
      main,
      iframe: makeBaseRealm(),
      behemothIframe: makeBaseRealm(),
      worker: makeBaseRealm({ webgl: { ...main.webgl, via: "offscreen" } }),
      sharedWorker: makeBaseRealm({ webgl: { ...main.webgl, via: "offscreen" } }),
      serviceWorker: makeBaseRealm({ webgl: { ...main.webgl, via: "offscreen" } }),
    },
    prototypes: {
      fnToStringHealthy: true,
      fnToStringCrossRealmMatch: true,
      behemothToStringMatch: true,
      srcdocSharesRealm: false,
      navigatorOwnProps: [],
      entries: [],
    },
    userAgentData: {
      supported: true,
      brands: [{ brand: "Google Chrome", version: "158" }],
      mobile: false,
      platform: "Windows",
      platformVersion: "15.0.0",
      architecture: "x86",
      bitness: "64",
      model: "",
      uaFullVersion: null,
      fullVersionList: [{ brand: "Google Chrome", version: "158.0.0.0" }],
    },
    intl: { locale: "en-US", timeZone: "America/New_York", calendar: "gregory", numberingSystem: "latn" },
    navigatorUserAgent: main.userAgent,
    navigatorLanguages: ["en-US", "en"],
    ...overrides,
  };
}

function makeBaseHardwareSubmission(overrides = {}) {
  return {
    canvas: {
      supported: true,
      complexHash1: "aaaa1111",
      complexHash2: "aaaa1111",
      complexDataUrlStable: true,
      complexPixelDiffCount: 0,
      complexMaxChannelDelta: 0,
      solidColorNoisePixels: 0,
      solidColorTotalPixels: 1024,
      solidDataUrlStable: true,
    },
    webgl: {
      webgl1Supported: true,
      webgl2Supported: true,
      vendor: "Google Inc.",
      renderer: "WebKit WebGL",
      unmaskedVendor: "Google Inc. (NVIDIA)",
      unmaskedRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      extensionsCount: 30,
      sampleExtensions: [],
      maxTextureSize: 16384,
      maxRenderbufferSize: 16384,
      maxViewportDims: [16384, 16384],
      maxVertexAttribs: 16,
      maxCombinedTextureUnits: 32,
      shaderPrecision: { vertexHighFloat: "-127/127/23", fragmentHighFloat: "-127/127/23", fragmentMediumFloat: "-15/15/10" },
      gl1UnmaskedVendor: "Google Inc. (NVIDIA)",
      gl1UnmaskedRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      gl2UnmaskedVendor: "Google Inc. (NVIDIA)",
      gl2UnmaskedRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      gl1Gl2Mismatch: false,
      readPixelsProbe: { supported: true, hash1: "1234abcd", hash2: "1234abcd", dataUrlHash: "abcd1234", stable: true, nonEmpty: true },
      webgpu: { supported: true, adapterAvailable: true, vendor: "nvidia", architecture: "ampere", device: "", description: "NVIDIA RTX 3060", isFallbackAdapter: false },
    },
    audio: {
      supported: true,
      sampleRate: 44100,
      maxChannelCount: 2,
      hardwareSampleRate: 48000,
      hardwareMaxChannelCount: 2,
      baseLatency: 0.01,
      outputLatency: 0.02,
      hash1: "11223344",
      hash2: "11223344",
      sum1: 123.45,
      sum2: 123.45,
      diffSamplesCount: 0,
      maxSampleDiff: 0,
      copyFromChannelDiffCount: 0,
      analyserSilentUniqueCount: 1,
    },
    fontsAndRects: {
      detectedFonts: ["Segoe UI", "Consolas"],
      windowsFonts: ["Segoe UI", "Consolas"],
      macosFonts: [],
      linuxFonts: [],
      totalTested: 25,
      clientRects: { measured: true, hash: "11112222", repeatDiffCount: 0, repeatMaxDelta: 0, twinDiffCount: 0, twinMaxDelta: 0, sampleRect: { width: 100, height: 20 } },
    },
    osEnv: {
      voices: { supported: true, loaded: true, total: 2, localCount: 2, sampleNames: ["Microsoft David"], windowsMatches: ["Microsoft David"], appleMatches: [], linuxMatches: [] },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24, innerWidth: 1280, innerHeight: 800, outerWidth: 1296, outerHeight: 880, devicePixelRatio: 1 },
      jsEngine: { detectedEngine: "v8", evalToStringLength: 33, errorStackStyle: "v8", mathHash: "abc", mathSamples: { acos: 1, acosh: 1, sinh: 1, tan: 1, expm1: 1, cbrt: 1, log1p: 1 }, nullPropertyError: "TypeError: Cannot read properties of null", hasToSource: false },
      hardware: { hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0 },
      mediaDevices: { supported: true, audioInput: 1, videoInput: 1, audioOutput: 1, total: 3 },
      cssMedia: { pointer: "fine", anyPointer: "fine", hover: "hover", anyHover: "hover", colorGamut: "srgb", prefersColorScheme: "dark", forcedColors: "none" },
    },
    platformEstimate: {
      isBlink: true,
      isSecureContext: true,
      scores: { windows: 1 },
      estimatedOs: "windows",
      highestScore: 1,
      featuresBitmask: "10111000110000100111000",
      flags: { barcodeDetector: false, contentIndex: false, contactsManager: false, downlinkMax: false, eyeDropper: true, fileSystemWritable: true, hid: true, serial: true, sharedWorker: true, touch: false, appBadge: true, windowBuffer: false, mozPrefixed: false },
    },
    mediaCodecs: { hasMediaSource: true, audioCanPlayTypeHash: "a", videoCanPlayTypeHash: "b", audioMediaSourceHash: "c", videoMediaSourceHash: "d", rtcAudioCapabilitiesHash: "e", rtcVideoCapabilitiesHash: "f", supportsH264: true, supportsAac: true, supportsVp8: true, rtcVideoCodecCount: 5, rtcAudioCodecCount: 5 },
    svgMetrics: { supported: true, bBoxSum: 100, extentOfCharSum: 50, subStringLength: 10, computedTextLength: 200, uniqueLengthCount: 10, svgHash: "xyz", shiftSvgPassed: true, repeatDiff: 0 },
    cssSystemStyles: { supported: true, colorsCount: 39, colorsHash: "c", fontsHash: "f", systemFonts: { menu: "12px Segoe UI" }, inferredOsFromFonts: "windows" },
    keyboardLayout: { supported: true, layoutSize: 48, layoutHash: "kb", layoutType: "QWERTY", sampleKeys: {} },
    resistance: { timerPrecisionReduced: false, timerElapsedMs: 10, timerLastDigits: [], timerResolutionMs: 0.1, privacyBrowser: null, extensionsBitmask: "00000000", detectedExtensions: [] },
    ...overrides,
  };
}

test("Firefox із Sec-CH-UA / userAgentData викликає headers_firefox_ch_leak (problem)", () => {
  const ffUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
  const headers = new Headers({
    "user-agent": ffUa,
    "sec-ch-ua": '"Google Chrome";v="158"',
    "sec-ch-ua-platform": '"Windows"',
    "accept-language": "en-US,en;q=0.9",
  });
  const checks = analyzeLieDetectionSignals({
    httpHeaders: headers,
    submission: makeBaseLieSubmission({ navigatorUserAgent: ffUa }),
  });
  assert.equal(checks.find((c) => c.id === "headers_firefox_ch_leak")?.severity, "problem");
});

test("navigatorIdentity mismatch та Cross-Intl mismatch виявляються", () => {
  const chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const headers = new Headers({
    "user-agent": chromeUa,
    "sec-ch-ua-platform": '"Windows"',
    "accept-language": "en-US",
  });
  const checks = analyzeLieDetectionSignals({
    httpHeaders: headers,
    submission: makeBaseLieSubmission({
      navigatorUserAgent: chromeUa,
      navigatorIdentity: {
        platform: "MacIntel",
        vendor: "Google Inc.",
        productSub: "20030107",
        oscpu: "Intel Mac OS X 10.15",
        buildID: null,
      },
      crossIntl: {
        dateTimeFormat: "en-US",
        numberFormat: "ru-RU",
        collator: "en-US",
        pluralRules: "en-US",
        relativeTimeFormat: "en-US",
        listFormat: "en-US",
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "navigator_platform_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "intl_cross_api_mismatch")?.severity, "problem");
});

test("Статична підміна часового поясу без DST викликає timezone_dst_mismatch (problem)", () => {
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const report = analyzeNetworkSignals({
    httpIp: "203.0.113.10",
    httpUserAgent: ua,
    httpSecChUaPlatform: '"Windows"',
    clientContext: {
      userAgent: ua,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: "Windows",
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
      janOffsetMinutes: -300,
      julOffsetMinutes: -300, // Влітку у New York має бути -240 (EDT)
    },
    tlsH2Tcp: {
      probeSource: "unavailable",
      probeIp: null,
      tls: { version: null, offeredVersion: null, negotiatedAlpn: null, ja3: null, ja3Hash: null, ja4: null, ja4Raw: null, peetprint: null, alpn: null, ciphersCount: null, extensionsCount: null, hasGrease: null },
      http: { version: null, akamaiFingerprint: null, akamaiHash: null, pseudoHeaderOrder: null, windowUpdate: null, settings: null, siteNextHopProtocol: null, ja4h: null, headerOrder: null, fingerprintScope: "unavailable" },
      tcpIp: { ipVersion: null, ttl: null, initialTtl: null, inferredOs: "unknown", source: null, windowSize: null, mss: null, estimatedMtu: null, wscale: null, p0f: null, ja4t: null, tcpOptions: null },
    },
    ipIntel: { ip: "203.0.113.10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: { supported: true, blockedOrEmpty: false, publicIps: ["203.0.113.10"], localIps: [], mdnsHosts: [], candidateTypes: ["srflx"] },
  });
  const dst = report.grouped.problems.find((c) => c.id === "timezone_dst_mismatch");
  assert.ok(dst, "Expected timezone_dst_mismatch in problems");
});

test("fonts_os_mismatch ловить macOS шрифти на Windows навіть при наявності winExclCount > 0", () => {
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: makeBaseHardwareSubmission({
      fontsAndRects: {
        detectedFonts: ["Segoe UI", "Menlo", "Apple Color Emoji"],
        windowsFonts: ["Segoe UI"],
        macosFonts: ["Menlo", "Apple Color Emoji"],
        linuxFonts: [],
        totalTested: 25,
        clientRects: { measured: true, hash: "11112222", repeatDiffCount: 0, repeatMaxDelta: 0, twinDiffCount: 0, twinMaxDelta: 0, sampleRect: { width: 100, height: 20 } },
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "fonts_os_mismatch")?.severity, "problem");
});

test("WebGL readPixels шум, GL1 vs GL2 розбіжність та Metal на Windows виявляються", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: makeBaseHardwareSubmission({
      webgl: {
        ...base.webgl,
        unmaskedRenderer: "ANGLE (Apple, Apple M2 Pro, Metal)",
        gl1UnmaskedRenderer: "ANGLE (NVIDIA RTX 3060)",
        gl2UnmaskedRenderer: "ANGLE (Apple M2 Pro)",
        gl1Gl2Mismatch: true,
        readPixelsProbe: { supported: true, hash1: "11111111", hash2: "22222222", dataUrlHash: "aaaa", stable: false, nonEmpty: true },
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "webgl_os_gpu_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "webgl_gl1_gl2_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "webgl_readpixels_noise")?.severity, "problem");
});

test("isCoordinateLeak не спрацьовує при скролі (pageY === screenY), але спрацьовує при clientY === screenY", () => {
  const prevWindow = globalThis.window;
  globalThis.window = { outerHeight: 900, innerHeight: 800 };
  try {
    // Реальний клік на прокрученій сторінці: pageY === screenY, але clientY !== screenY
    assert.equal(
      isCoordinateLeak({ pageX: 250, pageY: 300, clientX: 250, clientY: 120, screenX: 250, screenY: 300 }, false),
      false,
    );
    // CDP dispatchMouseEvent: clientX/Y === screenX/Y
    assert.equal(
      isCoordinateLeak({ pageX: 250, pageY: 420, clientX: 250, clientY: 300, screenX: 250, screenY: 300 }, false),
      true,
    );
  } finally {
    if (prevWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = prevWindow;
    }
  }
});

test("Temporal.Now.timeZoneId(), Firefox buildID, Client Hints wow64/formFactors та cross-realm screen виявляються", () => {
  const ffUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
  const ffChecks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({ "user-agent": ffUa, "accept-language": "en-US" }),
    submission: makeBaseLieSubmission({
      navigatorUserAgent: ffUa,
      userAgentData: { supported: false, brands: [], mobile: null, platform: null, platformVersion: null, architecture: null, bitness: null, model: null, uaFullVersion: null, fullVersionList: [] },
      intl: {
        locale: "en-US",
        timeZone: "America/New_York",
        temporalTimeZone: "Europe/Kyiv",
        temporalOffsetMinutes: 120,
        calendar: "gregory",
        numberingSystem: "latn",
      },
      realms: {
        main: makeBaseRealm({
          userAgent: ffUa,
          temporalTimeZone: "America/New_York",
          screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, devicePixelRatio: 1 },
        }),
        iframe: makeBaseRealm({
          userAgent: ffUa,
          screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 875, colorDepth: 24, devicePixelRatio: 2 },
        }),
        worker: makeBaseRealm({ userAgent: ffUa }),
        sharedWorker: makeBaseRealm({ userAgent: ffUa }),
      },
      navigatorIdentity: {
        platform: "Win32",
        vendor: "",
        productSub: "20100101",
        oscpu: "Windows NT 10.0; Win64; x64",
        buildID: "20260101000000",
      },
    }),
  });
  assert.equal(ffChecks.find((c) => c.id === "temporal_timezone_mismatch")?.severity, "problem");
  assert.equal(ffChecks.find((c) => c.id === "realm_cross_leak")?.severity, "problem");
  assert.equal(ffChecks.find((c) => c.id === "navigator_platform_mismatch")?.severity, "problem");

  const chUa = "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36";
  const chChecks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({
      "user-agent": chUa,
      "sec-ch-ua-platform": '"Android"',
      "sec-ch-ua-mobile": "?1",
      "sec-ch-ua-wow64": "?1",
      "sec-ch-ua-form-factors": '"Mobile"',
      "accept-language": "en-US",
    }),
    submission: makeBaseLieSubmission({
      navigatorUserAgent: chUa,
      userAgentData: {
        supported: true,
        brands: [{ brand: "Google Chrome", version: "158" }],
        mobile: true,
        platform: "Android",
        platformVersion: "15.0.0",
        architecture: "arm",
        bitness: "64",
        model: "Pixel 8",
        uaFullVersion: null,
        fullVersionList: [{ brand: "Google Chrome", version: "158.0.0.0" }],
        wow64: false,
        formFactors: ["Desktop"],
      },
    }),
  });
  assert.equal(chChecks.find((c) => c.id === "headers_ua_ch_mismatch")?.severity, "problem");
});

test("Pass 2 hardware traps: Canvas putImageData/clearRect, WebGPU Apple Silicon BC+ASTC+ETC2, readPixels vs toDataURL, matchMedia, deviceMemory, keyboard vs lang, cross-session drift", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    navigatorLanguages: ["en-US"],
    userAgent: "UA1",
    previousFingerprints: {
      userAgent: "UA1",
      webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
      dpr: 1,
      canvasHash: "old_canvas_hash",
      audioHash: "old_audio_hash",
      webglReadPixelsHash: "old_webgl_hash",
      clientRectsHash: "11112222",
      svgHash: "xyz",
    },
    submission: makeBaseHardwareSubmission({
      canvas: { ...base.canvas, clearRectNoisePixels: 4, putImageDataDiffPixels: 12, isPointInPathValid: true },
      webgl: {
        ...base.webgl,
        readPixelsProbe: {
          ...base.webgl.readPixelsProbe,
          readPixelsVsDataUrlDiffCount: 120,
          readPixelsVsDataUrlMaxDelta: 25,
        },
        webgpu: {
          ...base.webgl.webgpu,
          features: ["texture-compression-bc", "texture-compression-astc", "texture-compression-etc2"],
          maxTextureDimension2D: 4096,
        },
      },
      osEnv: {
        ...base.osEnv,
        screen: {
          ...base.osEnv.screen,
          availTop: 25,
          deviceWidthMatches: false,
          dprMatches: true,
          colorDepthMatches: true,
        },
        hardware: {
          ...base.osEnv.hardware,
          hardwareConcurrency: 32,
          deviceMemory: 12,
          storageQuotaBytes: 64 * 1024 * 1024,
        },
        cpuBenchmark: {
          supported: true,
          claimedCores: 32,
          workersSpawned: 16,
          singleMs: 20,
          parallelMs: 160,
          effectiveCores: 2,
        },
      },
      keyboardLayout: { ...base.keyboardLayout, layoutType: "Cyrillic" },
    }),
  });

  for (const id of [
    "canvas_pixel_trap_tamper",
    "webgpu_compression_os_mismatch",
    "webgpu_limits_mismatch",
    "webgl_readpixels_dataurl_mismatch",
    "screen_matchmedia_mismatch",
    "screen_availtop_os_mismatch",
    "hardware_device_memory_invalid",
    "storage_quota_low",
    "hardware_cores_bench_mismatch",
    "keyboard_layout_lang_mismatch",
    "canvas_cross_session_drift",
    "audio_cross_session_drift",
    "webgl_cross_session_drift",
  ]) {
    assert.ok(checks.find((c) => c.id === id), `Expected check ${id}`);
  }
});

test("NVIDIA RTX на macOS виявляється навіть без WebGPU architecture; getBattery під Firefox виявляється", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: makeBaseHardwareSubmission({
      webgl: {
        ...base.webgl,
        unmaskedRenderer: "NVIDIA GeForce RTX 4090",
        webgpu: { ...base.webgl.webgpu, vendor: null, architecture: null, features: [] },
      },
      osEnv: {
        ...base.osEnv,
        hardware: { ...base.osEnv.hardware, deviceMemory: 16, hasGetBattery: true, jsHeapSizeLimit: 2_000_000_000 },
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "webgl_os_gpu_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "hardware_device_memory_invalid")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "runtime_env_browser_mismatch")?.severity, "problem");
});

test("WebRTC SDP engine mismatch, Date.toString() TZ mismatch, QUIC stack mismatch, TCP DF=false та static TLS ext order", () => {
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const headers = new Headers({
    "user-agent": ua,
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-site": "same-origin",
    "accept-encoding": "gzip, deflate, br",
    "x-proxy-secret": "unused",
  });
  const report = analyzeNetworkSignals({
    httpIp: "203.0.113.10",
    httpUserAgent: ua,
    httpSecChUaPlatform: '"Windows"',
    httpHeaders: headers,
    clientContext: {
      userAgent: ua,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: "Windows",
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
      dateStringTz: "Eastern European Standard Time",
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: "203.0.113.10",
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: null,
        ja3Hash: null,
        ja4: "t13d1518h2_8daaf6152771_e5627efa2ab1",
        ja4Raw: "t13d1518h2_1301_000a,44cd_0403",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 15,
        extensionsCount: 18,
        hasGrease: true,
        hasPqKeyExchange: true,
        extOrderChanged: false,
        connCount: 3,
      },
      http: {
        version: "HTTP/2.0",
        akamaiFingerprint: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        akamaiHash: null,
        pseudoHeaderOrder: "m,a,s,p",
        windowUpdate: 15663105,
        settings: "1:65536;2:0;4:6291456;6:262144",
        siteNextHopProtocol: "h2",
        ja4h: "po20cr08en00_a_b_c",
        headerOrder: "user-agent,accept,sec-ch-ua",
        fingerprintScope: "request",
        navAccept: "text/html,application/xhtml+xml",
      },
      quic: {
        version: "QUIC v1",
        ja4: "q13d1517h3_8daaf6152771_0000",
        ja4Raw: "q13d1517h3_1301_001c,0022_0403",
        transportParams: "1,4",
        hasGreaseBit: true,
        hasGoogleParam: false,
        initialMaxData: 15728640,
        maxIdleTimeout: 30000,
      },
      tcpIp: {
        ipVersion: 4,
        ttl: 128,
        initialTtl: 128,
        inferredOs: "windows",
        source: "syn_exact",
        windowSize: 64240,
        mss: 1460,
        estimatedMtu: 1500,
        wscale: 8,
        p0f: null,
        ja4t: "64240_2-1-3-1-1-4_1460_8",
        tcpOptions: "2-1-3-1-1-4",
        df: false,
      },
    },
    ipIntel: { ip: "203.0.113.10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: {
      supported: true,
      blockedOrEmpty: false,
      publicIps: ["203.0.113.10"],
      localIps: [],
      mdnsHosts: [],
      candidateTypes: ["srflx"],
      sdpEngine: "firefox",
      sdpOrigin: "o=mozilla...THIS_IS_SDPARTA-99.0 123 0 IN IP4 0.0.0.0",
    },
  });

  const all = [...report.grouped.problems, ...report.grouped.inaccuracies];
  for (const id of [
    "webrtc_sdp_engine_mismatch",
    "timezone_datestring_mismatch",
    "quic_stack_mismatch",
    "tcp_df_unset",
    "tls_ext_order_static",
    "http_nav_accept_mismatch",
    "http_accept_encoding_anomaly",
  ]) {
    assert.ok(all.find((c) => c.id === id), `Expected network check ${id}`);
  }
});

test("Automation Pass 2: Navigator.prototype.webdriver descriptor та fake window.chrome.runtime.onMessage", () => {
  const checks = analyzeAutomationSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: {
      webdriver: {
        webdriver: false,
        webdriverTypeof: "boolean",
        hasWebdriverProp: true,
        navigatorOwnProps: [],
        hasOwnWebdriverOnInstance: false,
        webdriverWritable: false,
        pwInitScriptsDetected: false,
        exposeFunctionLeaks: [],
        cdpBindingGlobals: [],
        artifacts: [],
        documentAttributes: [],
        protoWebdriverDescValid: false,
        protoWebdriverIssues: ["getter Navigator.prototype.webdriver не нативний"],
      },
      cdp: {
        runtimeEnableDetected: true,
        errorStackGetterTriggered: false,
        prepareStackTraceTriggered: false,
        prepareStackTraceSkipped: false,
        errorNameGetterCount: 1,
        extraNameLookupsDetected: false,
        domElementIdGetterTriggered: true,
        sourceUrlLeaks: [],
        bareSourceUrlFiles: [],
        documentInterception: { supported: true, intercepted: false, nextHopProtocol: "h2", transferSize: 1000, deliveryType: "", workerStart: 0 },
        ipcFlooding: { supported: true, applied: 200, disabled: false },
      },
      headlessEnv: {
        isChromium: true,
        chromiumMajor: 158,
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
        screenWidth: 1920,
        screenHeight: 1080,
        activeTextLight: null,
        forcedColorsActive: false,
        maxTouchPoints: 0,
        navigatorPlatform: "Win32",
        navigatorVendor: "Google Inc.",
        hasUserAgentData: true,
        userAgentDataMobile: false,
        userAgentDataBrands: ["Google Chrome"],
        userAgentDataFullBrands: ["Google Chrome"],
        windowChromeShape: {
          present: true,
          ownKeysCount: 4,
          hasApp: true,
          hasCsi: true,
          hasLoadTimes: true,
          hasRuntime: true,
          csiNative: true,
          hasRuntimeOnMessage: true,
          hasRuntimeConnect: true,
        },
      },
      permissions: { notificationPermission: "default", permissionsQueryState: "prompt" },
      behavior: {
        elapsedMs: 3000,
        clickIsTrusted: true,
        clickPointerType: "mouse",
        clickDetail: 1,
        clickCoords: { x: 100, y: 100 },
        untrustedEventCount: 0,
        totalEventsObserved: 20,
        coordLeakCount: 0,
        clickCoordLeak: false,
        clickWithoutMouseMove: false,
        clickStackLeaks: [],
        clickBareStackFiles: [],
        mouse: { pointsCount: 20, totalDistancePx: 400, straightnessRatio: 0.7, collinearRatio: 0.2, microMoveCount: 5, avgSpeedPxPerMs: 0.5, speedCv: 0.4, accelSignChanges: 4, dtStdMs: 6 },
        touchEventsCount: 0,
        scrollEventsCount: 0,
        keyboard: { intervalsCount: 0, meanIntervalMs: null, stdIntervalMs: null, minIntervalMs: null },
      },
    },
  });
  assert.equal(checks.find((c) => c.id === "webdriver_detected")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "cdp_inspection_observed")?.severity, "inaccuracy");
  assert.equal(checks.find((c) => c.id === "window_chrome_tampered")?.severity, "problem");
});

test("Pass 3 Lie Detection: Worker/SW HTTP Echo leak, Worker Prototype tamper та ICU anomaly", () => {
  const chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const base = makeBaseLieSubmission();
  const checks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({
      "user-agent": chromeUa,
      "sec-ch-ua": '"Google Chrome";v="158"',
      "sec-ch-ua-platform": '"Windows"',
      "accept-language": "en-US,en;q=0.9",
    }),
    submission: makeBaseLieSubmission({
      navigatorUserAgent: chromeUa,
      realms: {
        ...base.realms,
        main: makeBaseRealm({
          httpEcho: {
            ok: true,
            ua: chromeUa,
            secChUa: '"Google Chrome";v="158"',
            secChPlatform: '"Windows"',
            secChMobile: "?0",
            acceptLanguage: "en-US,en;q=0.9",
          },
        }),
        worker: makeBaseRealm({
          httpEcho: {
            ok: true,
            ua: chromeUa.replace("Chrome/158", "Chrome/140"),
            secChUa: null,
            secChPlatform: '"macOS"',
            secChMobile: "?0",
            acceptLanguage: "uk-UA,uk;q=0.9",
          },
          workerIntegrity: {
            evalToStringLength: 37,
            errorStackStyle: "at_symbol",
            fnToStringNative: false,
            navigatorUaGetterNative: true,
            navigatorOwnProps: ["userAgent"],
          },
        }),
      },
      intlBuild: {
        supportedTimeZonesCount: 120,
        hasEuropeKyiv: true,
        displayNameUs: "США",
        datePartsCount: 5,
        timeZoneNameLong: "Coordinated Universal Time",
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "worker_http_header_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "worker_prototype_tamper")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "intl_icu_anomaly")?.severity, "inaccuracy");
});

test("Pass 3 Hardware: WebGL Worker readPixels mismatch, MSAA=0, TextMetrics, FormControls, Emoji, CSS Media", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: makeBaseHardwareSubmission({
      canvasCrossApi: {
        mainHash: "aaaa1111",
        workerHash: "aaaa1111",
        roundtripHash: "aaaa1111",
        blobRoundtripHash: "aaaa1111",
        textMetrics: { hash: "tm1", repeatDiff: 0.25, width: 140, actualBoundingBoxAscent: 12, actualBoundingBoxDescent: 3 },
      },
      webgl: {
        ...base.webgl,
        maxSamples: 0,
        readPixelsProbe: {
          supported: true,
          hash1: "1234abcd",
          hash2: "1234abcd",
          dataUrlHash: "abcd1234",
          workerHash: "deadbeef",
          workerNonEmpty: true,
          stable: true,
          nonEmpty: true,
        },
        webgpu: {
          ...base.webgl.webgpu,
          limits: {
            maxTextureDimension2D: 16384,
            maxBufferSize: 100000,
            maxStorageBufferBindingSize: 100000,
            maxBindGroups: 2,
            maxComputeWorkgroupSizeX: 256,
            maxColorAttachments: 4,
            minUniformBufferOffsetAlignment: 256,
          },
        },
      },
      formControls: {
        supported: true,
        hash: "fc1",
        controls: { select: { w: 40, h: 20, font: "-apple-system" }, button: { w: 30, h: 20, font: "-apple-system" } },
        zeroSizedControls: [],
      },
      emojiProbe: {
        supported: true,
        hash: "em1",
        widths: { "😀": 32, "🏳️‍🌈": 64 },
        zwjFlagRatio: 2.0,
        hasColorPixels: false,
      },
      osEnv: {
        ...base.osEnv,
        cssMedia: {
          ...base.osEnv.cssMedia,
          update: "none",
          scripting: "none",
        },
      },
    }),
  });
  for (const id of [
    "canvas_textmetrics_noise",
    "webgl_worker_readpixels_mismatch",
    "webgl_msaa_zero",
    "webgpu_limits_mismatch",
    "form_controls_os_mismatch",
    "emoji_render_anomaly",
    "css_media_env_anomaly",
  ]) {
    assert.ok(checks.find((c) => c.id === id), `Expected hardware check ${id}`);
  }
});

test("Pass 3 Network: TLS resumption anomaly, H2 initialWindowSize, Nav Header Order & Nav UIR", () => {
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const report = analyzeNetworkSignals({
    httpIp: "203.0.113.10",
    httpUserAgent: ua,
    httpSecChUaPlatform: '"Windows"',
    clientContext: {
      userAgent: ua,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: "Windows",
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: "203.0.113.10",
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: null,
        ja3Hash: null,
        ja4: "t13d1518h2_8daaf6152771_e5627efa2ab1",
        ja4Raw: "t13d1518h2_1301_000a,44cd_0403",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 15,
        extensionsCount: 18,
        hasGrease: true,
        hasPqKeyExchange: true,
        sessionIdLen: 0,
        pskModes: null,
      },
      http: {
        version: "HTTP/2.0",
        akamaiFingerprint: "1:65536;2:0;4:131072;6:262144|15663105|0|m,a,s,p",
        akamaiHash: null,
        pseudoHeaderOrder: "m,a,s,p",
        windowUpdate: 15663105,
        settings: "1:65536;2:0;4:131072;6:262144",
        siteNextHopProtocol: "h2",
        ja4h: "po20cr08en00_a_b_c",
        headerOrder: "user-agent,accept,sec-ch-ua",
        fingerprintScope: "request",
        initialWindowSize: 131072,
        navAccept: "text/html,application/xhtml+xml,image/avif,image/webp,image/apng",
        navHeaderOrder: "user-agent,sec-fetch-site,accept",
        navUpgradeInsecureRequests: "0",
      },
      tcpIp: {
        ipVersion: 4,
        ttl: 128,
        initialTtl: 128,
        inferredOs: "windows",
        source: "syn_exact",
        windowSize: 64240,
        mss: 1460,
        estimatedMtu: 1500,
        wscale: 8,
        p0f: null,
        ja4t: null,
        tcpOptions: "2-1-3-1-1-4",
      },
    },
    ipIntel: { ip: "203.0.113.10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: { supported: true, blockedOrEmpty: false, publicIps: ["203.0.113.10"], localIps: [], mdnsHosts: [], candidateTypes: ["srflx"] },
  });
  const all = [...report.grouped.problems, ...report.grouped.inaccuracies];
  for (const id of [
    "tls_resumption_anomaly",
    "http2_flow_control_mismatch",
    "http_nav_header_order_mismatch",
    "http_nav_headers_anomaly",
  ]) {
    assert.ok(all.find((c) => c.id === id), `Expected network check ${id}`);
  }
});

test("Pass 3 Automation: Firefox mozInnerScreen anomaly, Permissions mock, Nonstandard plugins, rAF VSync", () => {
  const checks = analyzeAutomationSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: {
      webdriver: {
        webdriver: false,
        webdriverTypeof: "boolean",
        hasWebdriverProp: true,
        navigatorOwnProps: [],
        hasOwnWebdriverOnInstance: false,
        webdriverWritable: null,
        pwInitScriptsDetected: false,
        exposeFunctionLeaks: [],
        cdpBindingGlobals: [],
        artifacts: [],
        documentAttributes: [],
      },
      cdp: {
        runtimeEnableDetected: false,
        errorStackGetterTriggered: false,
        prepareStackTraceTriggered: false,
        prepareStackTraceSkipped: true,
        errorNameGetterCount: 0,
        extraNameLookupsDetected: false,
        sourceUrlLeaks: [],
        bareSourceUrlFiles: [],
        documentInterception: { supported: false, intercepted: false, nextHopProtocol: null, transferSize: null, deliveryType: null, workerStart: null },
        ipcFlooding: { supported: false, applied: null, disabled: false },
      },
      headlessEnv: {
        isChromium: false,
        chromiumMajor: null,
        hasHeadlessUa: false,
        hasWindowChrome: false,
        connectionRtt: null,
        pluginsCount: 1,
        isValidPluginArray: true,
        pluginOverflowValid: true,
        pluginSelfRefValid: true,
        pdfViewerEnabled: true,
        pluginNames: ["Shockwave Flash"],
        mimeTypesCount: 0,
        mimeTypeNames: [],
        mozInnerScreen: {
          innerScreenX: 500,
          innerScreenY: 600,
          screenX: 0,
          screenY: 0,
          outerWidth: 1200,
          outerHeight: 900,
          innerWidth: 1200,
          innerHeight: 815,
          documentHidden: false,
        },
        rafCadence: {
          supported: true,
          skippedHidden: false,
          framesCount: 12,
          meanDtMs: 0.4,
          stdDtMs: 0.1,
          minDtMs: 0.2,
          maxDtMs: 0.6,
          subMsCount: 11,
        },
        anyPointerValues: ["fine"],
        viewportWidth: 1200,
        viewportHeight: 815,
        screenWidth: 1440,
        screenHeight: 900,
        activeTextLight: null,
        forcedColorsActive: false,
        maxTouchPoints: 0,
        navigatorPlatform: "MacIntel",
        navigatorVendor: "",
        hasUserAgentData: false,
        userAgentDataMobile: null,
        userAgentDataBrands: [],
        userAgentDataFullBrands: [],
      },
      permissions: {
        notificationPermission: "default",
        permissionsQueryState: "prompt",
        matrix: {
          notifications: "prompt",
          "clipboard-read": "prompt",
          "clipboard-write": "granted",
          "invalid-probe-perm-xyz": "prompt",
        },
        invalidPermAccepted: true,
      },
      behavior: {
        elapsedMs: 2500,
        clickIsTrusted: true,
        clickPointerType: "mouse",
        clickDetail: 1,
        clickCoords: { x: 100, y: 100 },
        untrustedEventCount: 0,
        totalEventsObserved: 15,
        coordLeakCount: 0,
        clickCoordLeak: false,
        clickWithoutMouseMove: false,
        clickStackLeaks: [],
        clickBareStackFiles: [],
        mouse: { pointsCount: 15, totalDistancePx: 300, straightnessRatio: 0.7, collinearRatio: 0.1, microMoveCount: 4, avgSpeedPxPerMs: 0.4, speedCv: 0.4, accelSignChanges: 3, dtStdMs: 5 },
        touchEventsCount: 0,
        scrollEventsCount: 0,
        keyboard: { intervalsCount: 0, meanIntervalMs: null, stdIntervalMs: null, minIntervalMs: null },
      },
    },
  });
  for (const id of [
    "firefox_moz_screen_anomaly",
    "plugins_nonstandard_list",
    "raf_vsync_anomaly",
    "permissions_mock_detected",
  ]) {
    assert.ok(checks.find((c) => c.id === id), `Expected automation check ${id}`);
  }
});

test("Pass 4 Network: TLS PQ key_share, legacy ALPS 0x4469 та Firefox HTTP/2 te: trailers", () => {
  const chUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const chReport = analyzeNetworkSignals({
    httpIp: "203.0.113.10",
    httpUserAgent: chUa,
    httpSecChUaPlatform: '"Windows"',
    clientContext: {
      userAgent: chUa,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: "Windows",
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: "203.0.113.10",
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: null,
        ja3Hash: null,
        ja4: "t13d1517h2_8daaf6152771_e5627efa2ab1",
        ja4Raw: "t13d1517h2_1301_000a,4469,ff01_0403",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 15,
        extensionsCount: 17,
        hasGrease: true,
        hasPqKeyExchange: true,
        supportedGroups: ["11ec", "001d"],
        keyShareGroups: ["001d"],
        keyShareLen: 36,
        hasPqKeyShare: false,
        hasPadding: false,
      },
      http: {
        version: "HTTP/2.0",
        akamaiFingerprint: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        akamaiHash: null,
        pseudoHeaderOrder: "m,a,s,p",
        windowUpdate: 15663105,
        settings: "1:65536;2:0;4:6291456;6:262144",
        siteNextHopProtocol: "h2",
        ja4h: "po20cr08en00_a_b_c",
        headerOrder: "sec-ch-ua-platform,user-agent,accept",
        fingerprintScope: "request",
        hasTeTrailers: false,
      },
      tcpIp: { ipVersion: 4, ttl: 128, initialTtl: 128, inferredOs: "windows", source: "syn_exact", windowSize: 64240, mss: 1460, estimatedMtu: 1500, wscale: 8, p0f: null, ja4t: null, tcpOptions: "2-1-3-1-1-4" },
    },
    ipIntel: { ip: "203.0.113.10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: { supported: true, blockedOrEmpty: false, publicIps: ["203.0.113.10"], localIps: [], mdnsHosts: [], candidateTypes: ["srflx"] },
  });
  const chAll = [...chReport.grouped.problems, ...chReport.grouped.inaccuracies];
  assert.equal(chAll.find((c) => c.id === "tls_pq_keyshare_missing")?.severity, "problem");
  assert.equal(chAll.find((c) => c.id === "tls_alps_version_mismatch")?.severity, "inaccuracy");

  const ffUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
  const ffReport = analyzeNetworkSignals({
    httpIp: "203.0.113.10",
    httpUserAgent: ffUa,
    httpSecChUaPlatform: null,
    clientContext: {
      userAgent: ffUa,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: null,
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: "203.0.113.10",
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: null,
        ja3Hash: null,
        ja4: "t13d1715h2_5b57614c22b0_e5627efa2ab1",
        ja4Raw: "t13d1715h2_1301_000a_0403,0203",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 17,
        extensionsCount: 15,
        hasGrease: false,
        supportedGroups: ["11ec", "001d"],
        keyShareGroups: ["11ec", "001d"],
        keyShareLen: 1250,
        hasPqKeyShare: true,
      },
      http: {
        version: "HTTP/2.0",
        akamaiFingerprint: "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s",
        akamaiHash: null,
        pseudoHeaderOrder: "m,p,a,s",
        windowUpdate: 12517377,
        settings: "1:65536;2:0;4:131072;5:16384",
        siteNextHopProtocol: "h2",
        ja4h: "po20nn08en00_a_b_c",
        headerOrder: "user-agent,accept,accept-language",
        fingerprintScope: "request",
        hasTeTrailers: false,
      },
      tcpIp: { ipVersion: 4, ttl: 128, initialTtl: 128, inferredOs: "windows", source: "syn_exact", windowSize: 64240, mss: 1460, estimatedMtu: 1500, wscale: 8, p0f: null, ja4t: null, tcpOptions: "2-1-3-1-1-4" },
    },
    ipIntel: { ip: "203.0.113.10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: { supported: true, blockedOrEmpty: false, publicIps: ["203.0.113.10"], localIps: [], mdnsHosts: [], candidateTypes: ["srflx"] },
  });
  const ffAll = [...ffReport.grouped.problems, ...ffReport.grouped.inaccuracies];
  assert.equal(ffAll.find((c) => c.id === "http2_te_trailers_mismatch")?.severity, "inaccuracy");
});

test("Pass 4 Lie Detection: Nested Worker, full srcdocIframe realm & intlBuild datePartsCount", () => {
  const chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const base = makeBaseLieSubmission();
  const checks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({
      "user-agent": chromeUa,
      "sec-ch-ua": '"Google Chrome";v="158"',
      "sec-ch-ua-platform": '"Windows"',
      "accept-language": "en-US,en;q=0.9",
    }),
    submission: makeBaseLieSubmission({
      navigatorUserAgent: chromeUa,
      realms: {
        ...base.realms,
        main: makeBaseRealm({
          httpEcho: {
            ok: true,
            ua: chromeUa,
            secChUa: '"Google Chrome";v="158"',
            secChPlatform: '"Windows"',
            secChMobile: "?0",
            acceptLanguage: "en-US,en;q=0.9",
            secFetchDest: "empty",
          },
        }),
        nestedWorker: makeBaseRealm({
          userAgent: chromeUa.replace("Chrome/158", "Chrome/139"),
          platform: "MacIntel",
          httpEcho: {
            ok: true,
            ua: chromeUa.replace("Chrome/158", "Chrome/139"),
            secChUa: null,
            secChPlatform: '"macOS"',
            secChMobile: "?0",
            acceptLanguage: "uk-UA",
            secFetchDest: "empty",
          },
        }),
        srcdocIframe: makeBaseRealm({
          platform: "Linux x86_64",
        }),
      },
      intlBuild: {
        supportedTimeZonesCount: 400,
        hasEuropeKyiv: true,
        displayNameUs: "United States",
        datePartsCount: 2,
        timeZoneNameLong: "",
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "realm_cross_leak")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "worker_http_header_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "intl_icu_anomaly")?.severity, "inaccuracy");
});

test("Pass 4 Hardware: WebGPU compute shader, Audio iframe, Win11 fonts, multiscript, stackTraceLimit & WebRTC codecs", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    claimedPlatformVersion: "15.0.0",
    submission: makeBaseHardwareSubmission({
      webgl: {
        ...base.webgl,
        webgpu: {
          ...base.webgl.webgpu,
          supported: true,
          adapterAvailable: true,
          vendor: "nvidia",
          architecture: "ada",
          computeProbe: {
            supported: true,
            passed: false,
            firstElement: 0,
            lastElement: 0,
            durationMs: 12,
            error: "device mock failed",
          },
        },
      },
      audio: {
        ...base.audio,
        iframeHash: "deadbeef0000",
        iframeMismatch: true,
      },
      fontsAndRects: {
        ...base.fontsAndRects,
        detectedFonts: ["Segoe UI", "Consolas"],
        windowsFonts: ["Segoe UI", "Consolas"],
        win11Fonts: [],
        multiScriptFallback: {
          ar: { width: 0, height: 0 },
          ja: { width: 0, height: 0 },
          hi: { width: 0, height: 0 },
          math: { width: 45, height: 18 },
        },
      },
      osEnv: {
        ...base.osEnv,
        jsEngine: {
          ...base.osEnv.jsEngine,
          errorStackTraceLimit: 128,
          hasNavigatorTaintEnabled: true,
        },
      },
      mediaCodecs: {
        ...base.mediaCodecs,
        rtcVideoMimeTypes: ["RTX", "CUSTOM"],
      },
    }),
  });
  for (const id of [
    "webgpu_compute_failed",
    "audio_iframe_mismatch",
    "fonts_win11_version_mismatch",
    "fonts_multiscript_empty",
    "js_engine_mismatch",
    "codecs_webrtc_profile_anomaly",
  ]) {
    assert.ok(checks.find((c) => c.id === id), `Expected hardware check ${id}`);
  }
});

test("Pass 4 Automation: PointerEvent synthetic pressure/coalesced/drift та PerformanceNavigationTiming anomaly", () => {
  const checks = analyzeAutomationSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: {
      webdriver: {
        webdriver: false,
        webdriverTypeof: "boolean",
        hasWebdriverProp: true,
        navigatorOwnProps: [],
        hasOwnWebdriverOnInstance: false,
        webdriverWritable: false,
        pwInitScriptsDetected: false,
        exposeFunctionLeaks: [],
        cdpBindingGlobals: [],
        artifacts: [],
        documentAttributes: [],
        protoWebdriverDescValid: true,
      },
      cdp: {
        runtimeEnableDetected: false,
        errorStackGetterTriggered: false,
        prepareStackTraceTriggered: false,
        prepareStackTraceSkipped: false,
        errorNameGetterCount: 1,
        extraNameLookupsDetected: false,
        sourceUrlLeaks: [],
        bareSourceUrlFiles: [],
        documentInterception: { supported: true, intercepted: false, nextHopProtocol: "h2", transferSize: 1200, deliveryType: "", workerStart: 0 },
        ipcFlooding: { supported: true, applied: 200, disabled: false },
        navTiming: {
          supported: true,
          fetchStart: 100,
          responseEnd: 90,
          transferSize: 1200,
          duration: -10,
          anomalous: true,
        },
      },
      headlessEnv: {
        isChromium: true,
        chromiumMajor: 158,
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
        screenWidth: 1920,
        screenHeight: 1080,
        activeTextLight: null,
        forcedColorsActive: false,
        maxTouchPoints: 0,
        navigatorPlatform: "Win32",
        navigatorVendor: "Google Inc.",
        hasUserAgentData: true,
        userAgentDataMobile: false,
        userAgentDataBrands: ["Google Chrome"],
        userAgentDataFullBrands: ["Google Chrome"],
      },
      permissions: { notificationPermission: "default", permissionsQueryState: "prompt" },
      behavior: {
        elapsedMs: 3000,
        clickIsTrusted: true,
        clickPointerType: "mouse",
        clickDetail: 1,
        clickCoords: { x: 100, y: 100 },
        untrustedEventCount: 0,
        totalEventsObserved: 20,
        coordLeakCount: 0,
        clickCoordLeak: false,
        clickWithoutMouseMove: false,
        clickStackLeaks: [],
        clickBareStackFiles: [],
        mouse: {
          pointsCount: 20,
          totalDistancePx: 400,
          straightnessRatio: 0.7,
          collinearRatio: 0.2,
          microMoveCount: 5,
          avgSpeedPxPerMs: 0.5,
          speedCv: 0.4,
          accelSignChanges: 4,
          dtStdMs: 6,
          pointerDownCount: 1,
          pointerDownZeroPressureCount: 1,
          coalescedZeroCount: 2,
          maxEventTimeDriftMs: 9000,
        },
        touchEventsCount: 0,
        scrollEventsCount: 0,
        keyboard: { intervalsCount: 0, meanIntervalMs: null, stdIntervalMs: null, minIntervalMs: null },
      },
    },
  });
  assert.equal(checks.find((c) => c.id === "behavior_pointer_synthetic")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "nav_timing_anomaly")?.severity, "inaccuracy");
});

test("Pass 5 Network: IPv6 не дає tcp_df_unset; виявлення JA4L TLS RTT gap та HPACK без Huffman", () => {
  const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const report = analyzeNetworkSignals({
    httpIp: "2001:db8::10",
    httpUserAgent: ua,
    httpSecChUaPlatform: '"Windows"',
    clientContext: {
      userAgent: ua,
      platform: "Win32",
      uaBrands: [],
      uaPlatform: "Windows",
      languages: ["en-US"],
      timezone: "America/New_York",
      timezoneOffsetMinutes: -300,
      measuredAt: new Date().toISOString(),
    },
    tlsH2Tcp: {
      probeSource: "proxy_headers",
      probeIp: "2001:db8::10",
      tls: {
        version: "TLS 1.3",
        offeredVersion: "TLS 1.3",
        negotiatedAlpn: "h2",
        ja3: null,
        ja3Hash: null,
        ja4: "t13d1518h2_8daaf6152771_e5627efa2ab1",
        ja4Raw: "t13d1518h2_1301_000a,44cd_0904,0403",
        peetprint: null,
        alpn: "h2",
        ciphersCount: 15,
        extensionsCount: 18,
        hasGrease: true,
        handshakeRttMs: 145,
      },
      http: {
        version: "HTTP/2.0",
        akamaiFingerprint: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        akamaiHash: null,
        pseudoHeaderOrder: "m,a,s,p",
        windowUpdate: 15663105,
        settings: "1:65536;2:0;4:6291456;6:262144",
        siteNextHopProtocol: "h2",
        ja4h: "po20cr08en00_a_b_c",
        headerOrder: "sec-ch-ua-platform,user-agent,accept",
        fingerprintScope: "request",
        hpackHuffman: false,
        hpackStats: "0/8",
      },
      tcpIp: {
        ipVersion: 6,
        ttl: 128,
        initialTtl: 128,
        inferredOs: "windows",
        source: "syn_exact",
        windowSize: 64240,
        mss: 1440,
        estimatedMtu: 1500,
        wscale: 8,
        p0f: null,
        ja4t: null,
        tcpOptions: "2-1-3-1-1-4",
        df: false,
        rttMs: 4,
      },
    },
    ipIntel: { ip: "2001:db8::10", source: "ipapi.is", ipType: "residential", countryCode: "US", timezone: "America/New_York", isDatacenter: false, isVpn: false, isProxy: false, isTor: false, isMobile: false, isAbuser: false },
    dnsLeak: { provider: "custom", status: "ok", resolvers: [] },
    webrtc: { supported: true, blockedOrEmpty: false, publicIps: ["2001:db8::10"], localIps: [], mdnsHosts: [], candidateTypes: ["srflx"] },
  });
  const all = [...report.grouped.problems, ...report.grouped.inaccuracies];
  assert.equal(all.find((c) => c.id === "tcp_df_unset"), undefined);
  assert.equal(all.find((c) => c.id === "rtt_tls_proxy_gap")?.severity, "inaccuracy");
  assert.equal(all.find((c) => c.id === "http2_hpack_no_huffman")?.severity, "inaccuracy");
});

test("Pass 5 Lie Detection: clockOriginDriftMs, Intl Segmenter/DurationFormat та secChMobile/secFetchDest echo", () => {
  const chromeUa = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
  const base = makeBaseLieSubmission();
  const checks = analyzeLieDetectionSignals({
    httpHeaders: new Headers({
      "user-agent": chromeUa,
      "sec-ch-ua": '"Google Chrome";v="158"',
      "sec-ch-ua-platform": '"Windows"',
      "accept-language": "en-US,en;q=0.9",
    }),
    submission: makeBaseLieSubmission({
      navigatorUserAgent: chromeUa,
      clockOriginDriftMs: 3_600_000,
      crossIntl: {
        dateTimeFormat: "en-US",
        numberFormat: "en-US",
        collator: "en-US",
        pluralRules: "en-US",
        relativeTimeFormat: "en-US",
        listFormat: "en-US",
        segmenter: "ru-RU",
        durationFormat: "en-US",
      },
      realms: {
        ...base.realms,
        main: makeBaseRealm({
          httpEcho: {
            ok: true,
            ua: chromeUa,
            secChUa: '"Google Chrome";v="158"',
            secChPlatform: '"Windows"',
            secChMobile: "?0",
            acceptLanguage: "en-US,en;q=0.9",
            secFetchDest: "empty",
          },
        }),
        worker: makeBaseRealm({
          httpEcho: {
            ok: true,
            ua: chromeUa,
            secChUa: '"Google Chrome";v="158"',
            secChPlatform: '"Windows"',
            secChMobile: "?1",
            acceptLanguage: "en-US,en;q=0.9",
            secFetchDest: "document",
          },
        }),
      },
    }),
  });
  assert.equal(checks.find((c) => c.id === "clock_origin_drift")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "intl_cross_api_mismatch")?.severity, "problem");
  assert.equal(checks.find((c) => c.id === "worker_http_header_mismatch")?.severity, "problem");
});

test("Pass 5 Hardware: WebCodecs no-hw, WebGPU format OS mismatch, Range rect mismatch, voices partial injection & independent hardware checks", () => {
  const base = makeBaseHardwareSubmission();
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: makeBaseHardwareSubmission({
      webgl: {
        ...base.webgl,
        webgpu: {
          ...base.webgl.webgpu,
          supported: true,
          adapterAvailable: true,
          vendor: "nvidia",
          preferredCanvasFormat: "rgba8unorm",
        },
      },
      fontsAndRects: {
        ...base.fontsAndRects,
        clientRects: {
          ...base.fontsAndRects.clientRects,
          measured: true,
          rangeDiffCount: 2,
          rangeMaxDelta: 1.5,
        },
      },
      osEnv: {
        ...base.osEnv,
        voices: {
          supported: true,
          loaded: true,
          total: 3,
          localCount: 3,
          sampleNames: ["Microsoft David", "Samantha", "Alex"],
          windowsMatches: ["Microsoft David"],
          appleMatches: ["Samantha", "Alex"],
          linuxMatches: [],
        },
        mediaDevices: {
          supported: true,
          audioInput: 0,
          videoInput: 0,
          audioOutput: 0,
          total: 0,
          duplicateGroupIdAcrossKinds: true,
        },
        hardware: {
          ...base.osEnv.hardware,
          hardwareConcurrency: 1,
        },
      },
      mediaCodecs: {
        ...base.mediaCodecs,
        webcodecs: {
          supported: true,
          decodeHw: { h264: false, vp9: false, av1: false, hevc: false },
          decodeSw: { h264: true, vp9: true, av1: false, hevc: false },
          encodeHw: { h264: false, vp9: false, av1: false },
        },
      },
    }),
  });
  for (const id of [
    "webgpu_format_os_mismatch",
    "clientrects_range_mismatch",
    "voices_os_mismatch",
    "media_devices_empty",
    "media_devices_mock_groupid",
    "hardware_cores_unusual",
    "codecs_webcodecs_no_hw",
  ]) {
    assert.ok(checks.find((c) => c.id === id), `Expected hardware check ${id}`);
  }
});
