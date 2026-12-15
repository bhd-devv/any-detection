import { register } from "node:module";
register("./register-alias.mjs", import.meta.url);

import test from "node:test";
import assert from "node:assert/strict";

const {
  lieDetectionSchema,
  hardwareSchema,
} = await import("@/modules/network/schemas");
const { analyzeLieDetectionSignals } = await import("@/modules/lieDetection/analyzer");
const { analyzeHardwareSignals } = await import("@/modules/hardware/analyzer");
const { buildScore } = await import("@/modules/network/scoring");
const { RULES_VERSION } = await import("@/modules/network/analyzer");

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
      worker: makeRealm({ screen: null }),
      sharedWorker: makeRealm({ screen: null }),
    },
    prototypes: {
      fnToStringHealthy: true,
      fnToStringCrossRealmMatch: true,
      behemothToStringMatch: true,
      srcdocSharesRealm: false,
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
    navigatorUserAgent: main.userAgent,
    navigatorLanguages: ["en-US", "en"],
    navigatorIdentity: {
      platform: "MacIntel",
      vendor: "Google Inc.",
      productSub: "20030107",
      oscpu: null,
      buildID: null,
      appVersion: main.userAgent.slice("Mozilla/".length),
      hasNavigatorConnection: true,
      hasWebkitAppRegion: true,
      hasMozFocusRing: false,
      globalPrivacyControl: false,
    },
    ...overrides,
  };
}

function makeBaseHardware(overrides = {}) {
  return {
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
      colorSpace: "display-p3",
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
      hash1: "aud1",
      hash2: "aud1",
      sum1: 12.5,
      sum2: 12.5,
      diffSamplesCount: 0,
      maxSampleDiff: 0,
      copyFromChannelDiffCount: 0,
      analyserSilentUniqueCount: 1,
      silenceMaxAbs: 0,
      constantSignalMaxDev: 0,
    },
    fontsAndRects: {
      detectedFonts: [
        "Menlo",
        "Monaco",
        "Geneva",
        "Optima",
        "Helvetica Neue",
        "Luminari",
        "Hiragino Sans GB",
        "Hiragino Sans",
        "Hiragino Kaku Gothic ProN",
      ],
      windowsFonts: [],
      win11Fonts: [],
      macosFonts: [
        "Menlo",
        "Monaco",
        "Geneva",
        "Optima",
        "Helvetica Neue",
        "Luminari",
        "Hiragino Sans GB",
        "Hiragino Sans",
        "Hiragino Kaku Gothic ProN",
      ],
      linuxFonts: [],
      androidFonts: [],
      fontFaceLoadFonts: [
        "Geneva",
        "Helvetica Neue",
        "Luminari",
        "Menlo",
        "Monaco",
        "Hiragino Sans GB",
        "Hiragino Sans",
        "Hiragino Kaku Gothic ProN",
      ],
      fontFaceCheckAlwaysTrue: false,
      inferredFontOsVersion: "macOS 13+",
      desktopAppFonts: [],
      totalTested: 64,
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
        uriBackends: { sapi: 0, osx: 0, speechd: 0, appleCom: 5 },
        sampleUris: ["com.apple.voice.compact.en-US.Samantha"],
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
          expm1: Math.E - 1,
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
    },
    platformEstimate: {
      isBlink: true,
      isSecureContext: true,
      scores: { macos: 1 },
      estimatedOs: "macos",
      highestScore: 1,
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
      systemColors: {
        Highlight: "rgb(179, 215, 255)",
        SelectedItem: "rgb(179, 215, 255)",
        AccentColor: "rgb(0, 122, 255)",
      },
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

test("Pass 9 RULES_VERSION format is valid", () => {
  assert.match(RULES_VERSION, /^2026\.12\.15-(?:9|\d{2,})$/);
});

test("audio_constant_signal_noise catches additive audio noise on constant 0.5 / silence", () => {
  const base = makeBaseHardware();
  const cleanChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: base,
  });
  assert.equal(cleanChecks.find((c) => c.id === "audio_constant_signal_noise"), undefined);

  const noisy = makeBaseHardware({
    audio: {
      ...base.audio,
      silenceMaxAbs: 0.00012,
      constantSignalMaxDev: 0.00045,
    },
  });
  const noisyChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: noisy,
  });
  const check = noisyChecks.find((c) => c.id === "audio_constant_signal_noise");
  assert.ok(check);
  assert.equal(check.severity, "problem");

  // Downgrades to inaccuracy when Firefox RFP/FPP is active
  const rfpChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: makeBaseHardware({
      audio: { ...base.audio, constantSignalMaxDev: 0.0002 },
      resistance: { ...base.resistance, privacyBrowser: "Firefox RFP" },
    }),
  });
  const rfpCheck = rfpChecks.find((c) => c.id === "audio_constant_signal_noise");
  assert.ok(rfpCheck);
  assert.equal(rfpCheck.severity, "inaccuracy");
});

test("headers_gpc_mismatch detects Global Privacy Control header vs JS desync", () => {
  const sub = makeBaseLieDetection();
  const uaHeaders = new Headers({
    "user-agent": sub.navigatorUserAgent,
    "sec-ch-ua": '"Google Chrome";v="131"',
    "sec-ch-ua-platform": '"macOS"',
    "accept-language": "en-US,en;q=0.9",
  });

  // Clean: both false/absent
  const cleanChecks = analyzeLieDetectionSignals({
    httpHeaders: uaHeaders,
    submission: sub,
    edgeGeo: null,
  });
  assert.equal(cleanChecks.find((c) => c.id === "headers_gpc_mismatch"), undefined);

  // Clean: both true and Sec-GPC: 1
  const cleanEnabledHeaders = new Headers(uaHeaders);
  cleanEnabledHeaders.set("sec-gpc", "1");
  const cleanEnabledChecks = analyzeLieDetectionSignals({
    httpHeaders: cleanEnabledHeaders,
    submission: {
      ...sub,
      navigatorIdentity: { ...sub.navigatorIdentity, globalPrivacyControl: true },
    },
    edgeGeo: null,
  });
  assert.equal(cleanEnabledChecks.find((c) => c.id === "headers_gpc_mismatch"), undefined);

  // Problem: navigator.globalPrivacyControl === true without Sec-GPC header
  const leakJsOnly = analyzeLieDetectionSignals({
    httpHeaders: uaHeaders,
    submission: {
      ...sub,
      navigatorIdentity: { ...sub.navigatorIdentity, globalPrivacyControl: true },
    },
    edgeGeo: null,
  });
  const c1 = leakJsOnly.find((c) => c.id === "headers_gpc_mismatch");
  assert.ok(c1);
  assert.equal(c1.severity, "problem");

  // Problem: Sec-GPC: 1 header while JS globalPrivacyControl === false
  const leakHeaderOnly = analyzeLieDetectionSignals({
    httpHeaders: cleanEnabledHeaders,
    submission: sub,
    edgeGeo: null,
  });
  const c2 = leakHeaderOnly.find((c) => c.id === "headers_gpc_mismatch");
  assert.ok(c2);
  assert.equal(c2.severity, "problem");
});

test("webgpu_adapter_blacklisted detects Firefox dom.webgpu.enabled + gfx.blacklist.webgpu combo", () => {
  const base = makeBaseHardware();
  const fxBlacklisted = makeBaseHardware({
    canvas: { ...base.canvas, colorSpace: "srgb" },
    webgl: {
      ...base.webgl,
      unmaskedVendor: "NVIDIA",
      unmaskedRenderer: "GeForce GTX 980",
      webgpu: {
        ...base.webgl.webgpu,
        supported: true,
        adapterAvailable: false,
        vendor: null,
        architecture: null,
        device: null,
        description: null,
      },
    },
  });

  const fxChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "windows",
    submission: fxBlacklisted,
  });
  const c = fxChecks.find((x) => x.id === "webgpu_adapter_blacklisted");
  assert.ok(c);
  assert.equal(c.severity, "inaccuracy");

  // Should NOT fire on Chrome or Linux or software GPU
  const chromeChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: fxBlacklisted,
  });
  assert.equal(chromeChecks.find((x) => x.id === "webgpu_adapter_blacklisted"), undefined);

  const linuxChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "linux",
    submission: fxBlacklisted,
  });
  assert.equal(linuxChecks.find((x) => x.id === "webgpu_adapter_blacklisted"), undefined);
});

test("css_system_color_os_mismatch catches leaked Windows/Linux CSS system colors on cross-OS macOS persona", () => {
  const base = makeBaseHardware();

  // Clean macOS
  const cleanChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: { ...base, canvas: { ...base.canvas, colorSpace: "srgb" } },
  });
  assert.equal(cleanChecks.find((c) => c.id === "css_system_color_os_mismatch"), undefined);

  // macOS persona leaking Windows #0078d7 Highlight color
  const winLeak = makeBaseHardware({
    cssSystemStyles: {
      ...base.cssSystemStyles,
      systemColors: {
        Highlight: "rgb(0, 120, 215)",
        SelectedItem: "rgb(0, 120, 215)",
        AccentColor: "rgb(0, 120, 215)",
      },
    },
  });
  const winLeakChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: winLeak,
  });
  const c1 = winLeakChecks.find((c) => c.id === "css_system_color_os_mismatch");
  assert.ok(c1);
  assert.equal(c1.severity, "problem");

  // macOS persona leaking Linux GTK Adwaita #3584e4 Highlight color
  const linuxLeak = makeBaseHardware({
    cssSystemStyles: {
      ...base.cssSystemStyles,
      systemColors: {
        Highlight: "rgb(53, 132, 228)",
        SelectedItem: "rgb(53, 132, 228)",
        AccentColor: "rgb(53, 132, 228)",
      },
    },
  });
  const linuxLeakChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: linuxLeak,
  });
  const c2 = linuxLeakChecks.find((c) => c.id === "css_system_color_os_mismatch");
  assert.ok(c2);
  assert.equal(c2.severity, "problem");
});

test("fonts_cross_os_pack_gap detects missing Hiragino (macOS) and Sitka (Windows) companion faces", () => {
  const base = makeBaseHardware();

  // macOS with Hiragino Sans GB only (missing Hiragino Sans & Hiragino Kaku Gothic ProN)
  const macGap = makeBaseHardware({
    fontsAndRects: {
      ...base.fontsAndRects,
      detectedFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Hiragino Sans GB"],
      macosFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Hiragino Sans GB"],
      fontFaceLoadFonts: ["Menlo", "Monaco", "Hiragino Sans GB"],
    },
  });
  const macGapChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: macGap,
  });
  const cMac = macGapChecks.find((c) => c.id === "fonts_cross_os_pack_gap");
  assert.ok(cMac);
  assert.equal(cMac.severity, "inaccuracy");

  // Windows with Sitka Text only (missing Sitka Small & Sitka Display)
  const winGap = makeBaseHardware({
    fontsAndRects: {
      ...base.fontsAndRects,
      detectedFonts: ["Segoe UI", "Consolas", "Sitka Text"],
      windowsFonts: ["Segoe UI", "Consolas", "Sitka Text"],
      macosFonts: [],
      fontFaceLoadFonts: ["Segoe UI", "Consolas", "Sitka Text"],
    },
  });
  const winGapChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "windows",
    submission: winGap,
  });
  const cWin = winGapChecks.find((c) => c.id === "fonts_cross_os_pack_gap");
  assert.ok(cWin);
  assert.equal(cWin.severity, "inaccuracy");

  // Windows with Sitka Display present should NOT fire
  const winComplete = makeBaseHardware({
    fontsAndRects: {
      ...base.fontsAndRects,
      detectedFonts: ["Segoe UI", "Consolas", "Sitka Text", "Sitka Display"],
      windowsFonts: ["Segoe UI", "Consolas", "Sitka Text", "Sitka Display"],
      macosFonts: [],
      fontFaceLoadFonts: ["Segoe UI", "Consolas", "Sitka Text", "Sitka Display"],
    },
  });
  const winOkChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "windows",
    submission: winComplete,
  });
  assert.equal(winOkChecks.find((c) => c.id === "fonts_cross_os_pack_gap"), undefined);
});

test("voices_uri_os_mismatch and voices_firefox_default_anomaly detect TTS backend & default-flag leaks", () => {
  const base = makeBaseHardware();

  // macOS profile leaking Windows SAPI URI
  const sapiLeak = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      voices: {
        ...base.osEnv.voices,
        uriBackends: { sapi: 2, osx: 0, speechd: 0, appleCom: 0 },
      },
    },
  });
  const checks1 = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: sapiLeak,
  });
  const cUri = checks1.find((c) => c.id === "voices_uri_os_mismatch");
  assert.ok(cUri);
  assert.equal(cUri.severity, "problem");

  // Windows Firefox with defaultVoiceName set (stock Firefox Windows has no default)
  const fxWinDefault = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      voices: {
        supported: true,
        loaded: true,
        total: 3,
        localCount: 3,
        defaultVoiceName: "Microsoft David - English (United States)",
        defaultVoiceLang: "en-US",
        uriBackends: { sapi: 3, osx: 0, speechd: 0, appleCom: 0 },
        sampleNames: ["Microsoft David - English (United States)"],
        windowsMatches: ["Microsoft David - English (United States)"],
        appleMatches: [],
        linuxMatches: [],
      },
    },
  });
  const checks2 = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "windows",
    submission: fxWinDefault,
  });
  const cDef = checks2.find((c) => c.id === "voices_firefox_default_anomaly");
  assert.ok(cDef);
  assert.equal(cDef.severity, "inaccuracy");

  // Chrome Windows with a default voice should NOT trigger voices_firefox_default_anomaly
  const chromeWin = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: fxWinDefault,
  });
  assert.equal(chromeWin.find((c) => c.id === "voices_firefox_default_anomaly"), undefined);
});

test("screen_window_exceeds_screen catches oversized host window on spoofed screen while ignoring DWM & zoom-out", () => {
  const base = makeBaseHardware();

  // Window exceeds spoofed 1280x720 screen
  const oversized = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      screen: {
        ...base.osEnv.screen,
        width: 1280,
        height: 720,
        availWidth: 1280,
        availHeight: 672,
        innerWidth: 1440,
        innerHeight: 820,
        outerWidth: 1460,
        outerHeight: 900,
      },
    },
  });
  const checks1 = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: oversized,
  });
  const c1 = checks1.find((c) => c.id === "screen_window_exceeds_screen");
  assert.ok(c1);
  assert.equal(c1.severity, "problem");

  // Windows DWM maximized border (+16px) must NOT fire
  const dwmMax = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      screen: {
        ...base.osEnv.screen,
        width: 1920,
        height: 1080,
        availWidth: 1920,
        availHeight: 1032,
        innerWidth: 1920,
        innerHeight: 950,
        outerWidth: 1936,
        outerHeight: 1048,
      },
    },
  });
  const checks2 = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: dwmMax,
  });
  assert.equal(checks2.find((c) => c.id === "screen_window_exceeds_screen"), undefined);

  // Browser zoom-out (innerWidth > outerWidth) must NOT fire
  const zoomOut = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      screen: {
        ...base.osEnv.screen,
        width: 1920,
        height: 1080,
        availWidth: 1920,
        availHeight: 1032,
        innerWidth: 2560,
        innerHeight: 1440,
        outerWidth: 1280,
        outerHeight: 720,
      },
    },
  });
  const checks3 = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: zoomOut,
  });
  assert.equal(checks3.find((c) => c.id === "screen_window_exceeds_screen"), undefined);
});

test("Pass 9 Zod schemas remain backwards-compatible and group causes cleanly in buildScore", () => {
  const hw = makeBaseHardware();
  assert.equal(hardwareSchema.safeParse(hw).success, true);

  // Strip optional Pass 9 fields to ensure legacy payloads still validate
  const legacyHw = structuredClone(hw);
  delete legacyHw.audio.silenceMaxAbs;
  delete legacyHw.audio.constantSignalMaxDev;
  delete legacyHw.osEnv.voices.uriBackends;
  delete legacyHw.osEnv.voices.sampleUris;
  delete legacyHw.cssSystemStyles.systemColors;
  assert.equal(hardwareSchema.safeParse(legacyHw).success, true);

  const ld = makeBaseLieDetection();
  assert.equal(lieDetectionSchema.safeParse(ld).success, true);
  const legacyLd = structuredClone(ld);
  delete legacyLd.navigatorIdentity.globalPrivacyControl;
  assert.equal(lieDetectionSchema.safeParse(legacyLd).success, true);

  // Scoring deduplicates grouped OS environment & audio checks
  const score = buildScore([
    {
      id: "voices_uri_os_mismatch",
      category: "os_env_engine",
      categoryLabel: "OS",
      title: "t",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "css_system_color_os_mismatch",
      category: "fonts_rects",
      categoryLabel: "Fonts",
      title: "t",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "fonts_cross_os_pack_gap",
      category: "fonts_rects",
      categoryLabel: "Fonts",
      title: "t",
      severity: "inaccuracy",
      summary: "s",
      details: [],
    },
  ]);
  const envCause = score.causes.find((c) => c.cause === "os_environment_mismatch");
  assert.ok(envCause);
  assert.equal(envCause.checks.length, 3);
  assert.equal(envCause.penalty, 22);
});
