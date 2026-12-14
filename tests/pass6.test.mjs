import { register } from "node:module";
import { test } from "node:test";
import assert from "node:assert/strict";

register("./register-alias.mjs", import.meta.url);

const { analyzeHardwareSignals } = await import("../src/modules/hardware/analyzer.ts");
const { analyzeAutomationSignals } = await import("../src/modules/automation/analyzer.ts");
const { isCoordinateLeak } = await import("../src/modules/automation/behaviorTracker.ts");

const RTX = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)";

function hw(overrides = {}) {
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
      unmaskedRenderer: RTX,
      extensionsCount: 30,
      sampleExtensions: [],
      maxTextureSize: 16384,
      maxRenderbufferSize: 16384,
      maxViewportDims: [16384, 16384],
      maxVertexAttribs: 16,
      maxCombinedTextureUnits: 32,
      shaderPrecision: { vertexHighFloat: "-127/127/23", fragmentHighFloat: "-127/127/23", fragmentMediumFloat: "-15/15/10" },
      gl1Gl2Mismatch: false,
      readPixelsProbe: { supported: true, hash1: "1234abcd", hash2: "1234abcd", dataUrlHash: "abcd1234", stable: true, nonEmpty: true },
      webgpu: { supported: true, adapterAvailable: true, vendor: "nvidia", architecture: "ampere", device: "", description: "NVIDIA RTX 3060", isFallbackAdapter: false },
    },
    audio: {
      supported: true, sampleRate: 44100, maxChannelCount: 2, hardwareSampleRate: 48000, hardwareMaxChannelCount: 2,
      baseLatency: 0.01, outputLatency: 0.02, hash1: "11223344", hash2: "11223344", sum1: 1, sum2: 1,
      diffSamplesCount: 0, maxSampleDiff: 0, copyFromChannelDiffCount: 0, analyserSilentUniqueCount: 1,
    },
    fontsAndRects: {
      detectedFonts: ["Segoe UI"], windowsFonts: ["Segoe UI"], macosFonts: [], linuxFonts: [], totalTested: 25,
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
      isBlink: true, isSecureContext: true, scores: { windows: 1 }, estimatedOs: "windows", highestScore: 1,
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

function automation({ claimedBrowser = "chrome", headless = {}, mouse = {} } = {}) {
  return analyzeAutomationSignals({
    claimedBrowser,
    claimedOs: "windows",
    submission: {
      webdriver: {
        webdriver: false, webdriverTypeof: "boolean", hasWebdriverProp: true, navigatorOwnProps: [],
        hasOwnWebdriverOnInstance: false, webdriverWritable: false, pwInitScriptsDetected: false,
        exposeFunctionLeaks: [], cdpBindingGlobals: [], artifacts: [], documentAttributes: [], protoWebdriverDescValid: true,
      },
      cdp: {
        runtimeEnableDetected: false, errorStackGetterTriggered: false, prepareStackTraceTriggered: false,
        prepareStackTraceSkipped: false, errorNameGetterCount: 1, extraNameLookupsDetected: false,
        sourceUrlLeaks: [], bareSourceUrlFiles: [],
        documentInterception: { supported: true, intercepted: false, nextHopProtocol: "h2", transferSize: 1000, deliveryType: "", workerStart: 0 },
        ipcFlooding: { supported: true, applied: 200, disabled: false },
      },
      headlessEnv: {
        isChromium: claimedBrowser === "chrome", chromiumMajor: claimedBrowser === "chrome" ? 158 : null,
        hasHeadlessUa: false, hasWindowChrome: claimedBrowser === "chrome", connectionRtt: 50,
        pluginsCount: 5, isValidPluginArray: true, pluginOverflowValid: true, pluginSelfRefValid: true,
        pdfViewerEnabled: true, anyPointerValues: ["fine"], viewportWidth: 1400, viewportHeight: 900,
        screenWidth: 1920, screenHeight: 1080, activeTextLight: null, forcedColorsActive: false, maxTouchPoints: 0,
        navigatorPlatform: "Win32", navigatorVendor: "Google Inc.", hasUserAgentData: claimedBrowser === "chrome",
        userAgentDataMobile: false, userAgentDataBrands: ["Google Chrome"], userAgentDataFullBrands: ["Google Chrome"],
        ...headless,
      },
      permissions: { notificationPermission: "default", permissionsQueryState: "prompt" },
      behavior: {
        elapsedMs: 3000, clickIsTrusted: true, clickPointerType: "mouse", clickDetail: 1, clickCoords: { x: 100, y: 100 },
        untrustedEventCount: 0, totalEventsObserved: 20, coordLeakCount: 0, clickCoordLeak: false,
        clickWithoutMouseMove: false, clickStackLeaks: [], clickBareStackFiles: [],
        mouse: { pointsCount: 20, totalDistancePx: 400, straightnessRatio: 0.7, collinearRatio: 0.2, microMoveCount: 5, avgSpeedPxPerMs: 0.5, speedCv: 0.4, accelSignChanges: 4, dtStdMs: 6, ...mouse },
        touchEventsCount: 0, scrollEventsCount: 0,
        keyboard: { intervalsCount: 0, meanIntervalMs: null, stdIntervalMs: null, minIntervalMs: null },
      },
    },
  });
}

const has = (checks, id) => checks.some((c) => c.id === id);
const realWc = {
  present: true, ownKeysCount: 3, hasApp: true, hasCsi: true, hasLoadTimes: true, hasRuntime: false,
  csiNative: true, hasRuntimeOnMessage: false, hasRuntimeConnect: false,
  keys: ["loadTimes", "csi", "app"], loadTimesNative: true, loadTimesKeysCount: 13,
  csiStartDeltaMs: -1, csiPageT: 812.4, appIsInstalled: false,
};

test("Pass 6: дрейф DOMRect і SVG між сесіями", () => {
  const prev = { userAgent: "UA", webglRenderer: RTX, dpr: 1, canvasHash: "aaaa1111", audioHash: "11223344", webglReadPixelsHash: "1234abcd", clientRectsHash: "old_rects", svgHash: "old_svg" };
  const drift = analyzeHardwareSignals({ claimedBrowser: "chrome", claimedOs: "windows", userAgent: "UA", previousFingerprints: prev, submission: hw() });
  assert.equal(drift.find((c) => c.id === "clientrects_cross_session_drift")?.severity, "problem");
  assert.equal(drift.find((c) => c.id === "svg_cross_session_drift")?.severity, "problem");

  const same = analyzeHardwareSignals({ claimedBrowser: "chrome", claimedOs: "windows", userAgent: "UA", previousFingerprints: { ...prev, clientRectsHash: "11112222", svgHash: "xyz" }, submission: hw() });
  assert.ok(!has(same, "clientrects_cross_session_drift"));
  assert.ok(!has(same, "svg_cross_session_drift"));
});

test("Pass 6: WEBGL_debug_shaders, SHADING_LANGUAGE_VERSION, colorSpace, isExtended, Error gecko props", () => {
  const base = hw();
  const leaky = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: hw({
      canvas: { ...base.canvas, colorSpace: "srgb" },
      webgl: {
        ...base.webgl,
        shadingLanguageVersion: "WebGL GLSL ES 3.00",
        debugShaders: { supported: true, translatedLength: 3874, dialect: "metal" },
      },
      osEnv: { ...base.osEnv, jsEngine: { ...base.osEnv.jsEngine, errorGeckoProps: true } },
    }),
  });
  for (const id of ["webgl_debug_shaders_os_mismatch", "webgl_shading_lang_browser_mismatch", "canvas_colorspace_browser_mismatch", "js_engine_mismatch"]) {
    assert.ok(has(leaky, id), `Expected ${id}`);
  }

  const clean = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: hw({
      canvas: { ...base.canvas, colorSpace: "display-p3" },
      webgl: {
        ...base.webgl,
        shadingLanguageVersion: "WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)",
        debugShaders: { supported: true, translatedLength: 2100, dialect: "hlsl" },
      },
      osEnv: { ...base.osEnv, screen: { ...base.osEnv.screen, isExtended: false }, jsEngine: { ...base.osEnv.jsEngine, errorGeckoProps: false } },
    }),
  });
  for (const id of ["webgl_debug_shaders_os_mismatch", "webgl_shading_lang_browser_mismatch", "canvas_colorspace_browser_mismatch", "js_engine_mismatch", "screen_isextended_browser_leak"]) {
    assert.ok(!has(clean, id), `Unexpected ${id}`);
  }

  const fx = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "windows",
    submission: hw({
      canvas: { ...base.canvas, colorSpace: "display-p3" },
      webgl: { ...base.webgl, shadingLanguageVersion: "WebGL GLSL ES 3.00 (OpenGL ES GLSL ES 3.0 Chromium)" },
      osEnv: { ...base.osEnv, screen: { ...base.osEnv.screen, isExtended: false } },
    }),
  });
  for (const id of ["screen_isextended_browser_leak", "webgl_shading_lang_browser_mismatch", "canvas_colorspace_browser_mismatch"]) {
    assert.ok(has(fx, id), `Expected ${id} under Firefox`);
  }
});

test("Pass 6: macOS availHeight === height та дефолтний голос Microsoft на macOS", () => {
  const base = hw();
  const macScreen = { ...base.osEnv.screen, availHeight: 1080, outerHeight: 880, innerHeight: 800 };
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hw({
      osEnv: {
        ...base.osEnv,
        screen: macScreen,
        voices: { supported: true, loaded: true, total: 40, localCount: 40, sampleNames: ["Samantha", "Alex"], windowsMatches: ["Microsoft David"], appleMatches: ["Samantha", "Alex"], linuxMatches: [], defaultVoiceName: "Microsoft David", defaultVoiceLang: "en-US" },
      },
    }),
  });
  assert.ok(has(checks, "screen_headless_like"));
  assert.equal(checks.find((c) => c.id === "voices_os_mismatch")?.severity, "problem");

  const fullscreen = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hw({ osEnv: { ...base.osEnv, screen: { ...macScreen, outerHeight: 1080, innerHeight: 1080 }, voices: { ...base.osEnv.voices, windowsMatches: [], appleMatches: ["Samantha"], sampleNames: ["Samantha"], defaultVoiceName: "Samantha" } } }),
  });
  assert.ok(!has(fullscreen, "screen_headless_like"));
  assert.ok(!has(fullscreen, "voices_os_mismatch"));
});

test("Pass 6 Automation: window.chrome csi/loadTimes, window.chrome під Firefox, pdfViewer без плагінів, buttons=0", () => {
  assert.ok(!has(automation({ headless: { windowChromeShape: realWc } }), "window_chrome_tampered"));

  const fake = automation({
    headless: { windowChromeShape: { ...realWc, loadTimesNative: false, loadTimesKeysCount: 2, csiStartDeltaMs: 1_700_000_000_000, csiPageT: 0 } },
  });
  assert.equal(fake.find((c) => c.id === "window_chrome_tampered")?.severity, "problem");

  const fx = automation({ claimedBrowser: "firefox", headless: { hasWindowChrome: true, windowChromeShape: realWc } });
  assert.equal(fx.find((c) => c.id === "window_chrome_firefox_leak")?.severity, "problem");
  assert.ok(!has(automation({ claimedBrowser: "firefox" }), "window_chrome_firefox_leak"));

  const pdf = automation({ headless: { pluginsCount: 0, pluginNames: [], pdfViewerEnabled: true } });
  assert.ok(has(pdf, "plugins_pdf_contradiction"));
  assert.ok(!has(automation({ headless: { pluginsCount: 0, pluginNames: [], pdfViewerEnabled: false } }), "plugins_pdf_contradiction"));

  const synth = automation({ mouse: { pointerDownTrustedCount: 2, pointerDownZeroButtonsCount: 1, pointerDownEmptyTypeCount: 1 } });
  const card = synth.find((c) => c.id === "behavior_pointer_synthetic");
  assert.ok(card && /buttons === 0/.test(card.summary) && /pointerType/.test(card.summary));
});

test("Pass 6: isCoordinateLeak не судить вікно з від'ємними screenX/screenY", () => {
  const prev = globalThis.window;
  try {
    globalThis.window = { outerHeight: 900, innerHeight: 800, screenX: -1920, screenY: 0 };
    assert.equal(isCoordinateLeak({ clientX: 50, clientY: 60, screenX: 50, screenY: 60 }, false), false);
    globalThis.window = { outerHeight: 900, innerHeight: 800, screenX: 0, screenY: 0 };
    assert.equal(isCoordinateLeak({ clientX: 50, clientY: 60, screenX: 50, screenY: 60 }, false), true);
  } finally {
    globalThis.window = prev;
  }
});
