import { register } from "node:module";
register("./register-alias.mjs", import.meta.url);

import test from "node:test";
import assert from "node:assert/strict";

const {
  lieDetectionSchema,
  hardwareSchema,
  automationSchema,
} = await import("@/modules/network/schemas");
const { analyzeLieDetectionSignals } = await import("@/modules/lieDetection/analyzer");
const { analyzeHardwareSignals } = await import("@/modules/hardware/analyzer");
const { analyzeAutomationSignals } = await import("@/modules/automation/analyzer");
const { evaluateWebGlRendererConfidence } = await import("@/modules/hardware/trash");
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
    },
    fontsAndRects: {
      detectedFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Helvetica Neue", "Luminari"],
      windowsFonts: [],
      win11Fonts: [],
      macosFonts: ["Menlo", "Monaco", "Geneva", "Optima", "Helvetica Neue", "Luminari"],
      linuxFonts: [],
      androidFonts: [],
      fontFaceLoadFonts: ["Geneva", "Helvetica Neue", "Luminari", "Menlo", "Monaco"],
      fontFaceCheckAlwaysTrue: false,
      inferredFontOsVersion: "macOS 13+",
      desktopAppFonts: [],
      totalTested: 58,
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
      documentAttributes: [],
      protoWebdriverDescValid: true,
      protoWebdriverIssues: [],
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
      creepHeuristics: {
        detachedSrcdocContentWindow: false,
        highChromeKeyIndex: false,
        badChromeRuntime: false,
        uaDataPlatformBlank: false,
        noTaskbar: false,
        vvpMatchesScreen: false,
        noWebShare: false,
        prefersLightColor: false,
        hasHeadlessAppVersion: false,
        pluginLies: [],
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

function makeHeaders(userAgent) {
  return new Headers({
    "user-agent": userAgent,
    "accept-language": "en-US,en;q=0.9",
  });
}

test("Pass 8 Zod schemas accept both new Pass 8 fields and legacy payloads without them", () => {
  const hwWith = makeBaseHardware();
  const parsedHw = hardwareSchema.parse(hwWith);
  assert.equal(parsedHw.fontsAndRects.fontFaceCheckAlwaysTrue, false);
  assert.equal(parsedHw.fontsAndRects.inferredFontOsVersion, "macOS 13+");
  assert.deepEqual(parsedHw.fontsAndRects.desktopAppFonts, []);

  const hwLegacy = makeBaseHardware();
  delete hwLegacy.fontsAndRects.fontFaceLoadFonts;
  delete hwLegacy.fontsAndRects.fontFaceCheckAlwaysTrue;
  delete hwLegacy.fontsAndRects.inferredFontOsVersion;
  delete hwLegacy.fontsAndRects.desktopAppFonts;
  assert.ok(hardwareSchema.parse(hwLegacy));

  const lie = makeBaseLieDetection({
    prototypes: {
      fnToStringHealthy: true,
      fnToStringCrossRealmMatch: true,
      behemothToStringMatch: true,
      srcdocSharesRealm: false,
      navigatorOwnProps: [],
      entries: [
        {
          target: "Navigator.prototype.userAgent",
          kind: "getter",
          exists: true,
          hasValueDescriptor: false,
          shadowedOnInstance: false,
          toStringNative: true,
          iframeToStringNative: true,
          hasOwnToString: false,
          hasOwnPrototype: false,
          nameValid: true,
          actualName: "get userAgent",
          lengthValid: true,
          actualLength: 0,
          illegalReceiverThrowsTypeError: true,
          descriptorConfigurable: true,
          cyclicProtoCaught: true,
          objectCreateToStringThrows: true,
          objectCreateToStringV8FrameOk: true,
          reflectOwnKeysValid: true,
          newInstanceThrowsTypeError: true,
          classExtendsThrowsTypeError: true,
          nullProtoToStringThrows: true,
          strictArgsCallerThrows: true,
          automationStackFrame: null,
          issues: [],
        },
      ],
    },
  });
  const parsedLie = lieDetectionSchema.parse(lie);
  assert.equal(parsedLie.prototypes.entries[0]?.newInstanceThrowsTypeError, true);
  assert.equal(parsedLie.prototypes.entries[0]?.strictArgsCallerThrows, true);

  const auto = makeBaseAutomation();
  const parsedAuto = automationSchema.parse(auto);
  assert.equal(parsedAuto.headlessEnv.creepHeuristics?.detachedSrcdocContentWindow, false);

  const autoLegacy = makeBaseAutomation();
  delete autoLegacy.headlessEnv.creepHeuristics;
  assert.ok(automationSchema.parse(autoLegacy));
});

test("Pass 8 Fonts: detects FontFaceSet tamper, FontFace OS mismatch, and old OS font version without false positives", () => {
  const hwTamper = makeBaseHardware();
  hwTamper.fontsAndRects.fontFaceCheckAlwaysTrue = true;
  const tamperChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hwTamper,
    claimedPlatformVersion: "15.0.0",
  });
  assert.equal(
    tamperChecks.find((c) => c.id === "fonts_fontface_tamper")?.severity,
    "problem",
  );

  const hwFfMismatch = makeBaseHardware();
  hwFfMismatch.fontsAndRects.fontFaceLoadFonts = [
    "Cambria Math",
    "Consolas",
    "Segoe UI",
  ];
  const ffChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hwFfMismatch,
    claimedPlatformVersion: "15.0.0",
  });
  assert.equal(
    ffChecks.find((c) => c.id === "fonts_fontface_os_mismatch")?.severity,
    "problem",
  );

  const hwOldWin = makeBaseHardware({
    fontsAndRects: {
      detectedFonts: ["Segoe UI", "Consolas", "Cambria Math", "Lucida Console", "Segoe UI Variable"],
      windowsFonts: ["Segoe UI", "Consolas", "Cambria Math", "Lucida Console"],
      win11Fonts: ["Segoe UI Variable"],
      macosFonts: [],
      linuxFonts: [],
      androidFonts: [],
      fontFaceLoadFonts: ["Cambria Math", "Consolas", "Lucida Console", "Segoe UI", "Segoe UI Variable"],
      fontFaceCheckAlwaysTrue: false,
      inferredFontOsVersion: "Windows 7",
      totalTested: 58,
      clientRects: makeBaseHardware().fontsAndRects.clientRects,
    },
  });
  const oldWinChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "windows",
    submission: hwOldWin,
    claimedPlatformVersion: "15.0.0",
  });
  assert.equal(
    oldWinChecks.find((c) => c.id === "fonts_os_version_mismatch")?.severity,
    "inaccuracy",
  );

  // Clean profiles across Windows 11, macOS 15, Linux, Android must not trigger font errors
  for (const [os, platVer, cssOs, sysFont, fontsPayload] of [
    [
      "windows",
      "15.0.0",
      "windows",
      "Segoe UI",
      {
        detectedFonts: ["Segoe UI", "Consolas", "Cambria Math", "Lucida Console", "Segoe UI Variable"],
        windowsFonts: ["Segoe UI", "Consolas", "Cambria Math", "Lucida Console"],
        win11Fonts: ["Segoe UI Variable"],
        macosFonts: [],
        linuxFonts: [],
        androidFonts: [],
        fontFaceLoadFonts: ["Cambria Math", "Consolas", "Lucida Console", "Segoe UI", "Segoe UI Variable"],
        inferredFontOsVersion: "Windows 11",
      },
    ],
    [
      "macos",
      "15.0.0",
      "macos",
      "-apple-system",
      {
        detectedFonts: ["Menlo", "Monaco", "Geneva", "Luminari"],
        windowsFonts: [],
        win11Fonts: [],
        macosFonts: ["Menlo", "Monaco", "Geneva", "Luminari"],
        linuxFonts: [],
        androidFonts: [],
        fontFaceLoadFonts: ["Geneva", "Luminari", "Menlo", "Monaco"],
        inferredFontOsVersion: "macOS 13+",
      },
    ],
    [
      "linux",
      "",
      "linux",
      "Ubuntu",
      {
        detectedFonts: ["Ubuntu", "Cantarell", "DejaVu Sans"],
        windowsFonts: [],
        win11Fonts: [],
        macosFonts: [],
        linuxFonts: ["Ubuntu", "Cantarell", "DejaVu Sans"],
        androidFonts: [],
        fontFaceLoadFonts: ["Cantarell", "DejaVu Sans", "Ubuntu"],
        inferredFontOsVersion: null,
      },
    ],
    [
      "android",
      "14.0.0",
      "unknown",
      "Roboto",
      {
        detectedFonts: ["Roboto", "Noto Color Emoji", "Droid Sans Mono"],
        windowsFonts: [],
        win11Fonts: [],
        macosFonts: [],
        linuxFonts: [],
        androidFonts: ["Roboto", "Noto Color Emoji", "Droid Sans Mono"],
        fontFaceLoadFonts: ["Droid Sans Mono", "Noto Color Emoji", "Roboto"],
        inferredFontOsVersion: null,
      },
    ],
  ]) {
    const cleanHw = makeBaseHardware({
      cssSystemStyles: {
        supported: true,
        colorsCount: 25,
        colorsHash: "cc1",
        fontsHash: "fh1",
        systemFonts: { menu: sysFont },
        inferredOsFromFonts: cssOs,
      },
      fontsAndRects: {
        ...makeBaseHardware().fontsAndRects,
        ...fontsPayload,
        fontFaceCheckAlwaysTrue: false,
      },
    });
    const res = analyzeHardwareSignals({
      claimedBrowser: "chrome",
      claimedOs: os,
      submission: cleanHw,
      claimedPlatformVersion: platVer || null,
    });
    const fontProblems = res.filter(
      (c) => c.category === "fonts_rects" && (c.severity === "problem" || c.severity === "inaccuracy"),
    );
    assert.equal(fontProblems.length, 0, `Unexpected font warnings on ${os}: ${JSON.stringify(fontProblems)}`);
  }
});

test("Pass 8 Lies: newInstance/classExtends/nullProto/strictArgsCaller failures flag prototype tamper", () => {
  const baseEntry = {
    target: "Navigator.prototype.userAgent",
    kind: "getter",
    exists: true,
    hasValueDescriptor: false,
    shadowedOnInstance: false,
    toStringNative: true,
    iframeToStringNative: true,
    hasOwnToString: false,
    hasOwnPrototype: false,
    nameValid: true,
    actualName: "get userAgent",
    lengthValid: true,
    actualLength: 0,
    illegalReceiverThrowsTypeError: true,
    descriptorConfigurable: true,
    cyclicProtoCaught: true,
    objectCreateToStringThrows: true,
    objectCreateToStringV8FrameOk: true,
    reflectOwnKeysValid: true,
    newInstanceThrowsTypeError: true,
    classExtendsThrowsTypeError: true,
    nullProtoToStringThrows: true,
    strictArgsCallerThrows: true,
    automationStackFrame: null,
    issues: [],
  };

  for (const field of [
    "newInstanceThrowsTypeError",
    "classExtendsThrowsTypeError",
    "nullProtoToStringThrows",
    "strictArgsCallerThrows",
  ]) {
    const lie = makeBaseLieDetection({
      prototypes: {
        fnToStringHealthy: true,
        fnToStringCrossRealmMatch: true,
        behemothToStringMatch: true,
        srcdocSharesRealm: false,
        navigatorOwnProps: [],
        entries: [{ ...baseEntry, [field]: false, issues: [`failed ${field}`] }],
      },
    });
    const checks = analyzeLieDetectionSignals({
      httpHeaders: makeHeaders(lie.navigatorUserAgent),
      submission: lie,
    });
    assert.equal(
      checks.find((c) => c.id === "proto_getters_tampered")?.severity,
      "problem",
      `Expected proto_getters_tampered for ${field}=false`,
    );
  }
});

test("Pass 8 Trash: WebGL confidence evaluator and env_trash_values", () => {
  const realGpus = [
    "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 (0x00002684) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)",
    "ANGLE (AMD, AMD Radeon RX 7900 XTX (RADV NAVI31), OpenGL 4.6)",
    "ANGLE (Qualcomm, Adreno (TM) 740, OpenGL ES 3.2)",
  ];
  for (const gpu of realGpus) {
    const res = evaluateWebGlRendererConfidence(gpu);
    assert.equal(res.grade, "A", `Expected grade A for ${gpu}, got ${JSON.stringify(res)}`);
  }

  const hwBrokenAngle = makeBaseHardware();
  hwBrokenAngle.webgl.unmaskedRenderer = "ANGLE broken_renderer";
  const brokenChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hwBrokenAngle,
  });
  assert.equal(
    brokenChecks.find((c) => c.id === "webgl_renderer_trash")?.severity,
    "problem",
  );

  const hwExtraSpaces = makeBaseHardware();
  hwExtraSpaces.webgl.unmaskedRenderer = "ANGLE (Apple,  Apple M3 Pro, OpenGL 4.1)";
  const spaceChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hwExtraSpaces,
  });
  assert.equal(
    spaceChecks.find((c) => c.id === "webgl_renderer_trash")?.severity,
    "inaccuracy",
  );

  const hwFractional = makeBaseHardware();
  hwFractional.osEnv.screen.width = 1728.5;
  hwFractional.osEnv.hardware.hardwareConcurrency = 8.2;
  const trashEnvChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: hwFractional,
  });
  assert.equal(
    trashEnvChecks.find((c) => c.id === "env_trash_values")?.severity,
    "problem",
  );
});

test("Pass 8 Automation: stealth, plugin lies, headless worker/uadata, and likeHeadless rating", () => {
  // 1. Stealth + plugin lies + blank uaData + worker HeadlessChrome
  const badAuto = makeBaseAutomation({
    headlessEnv: {
      ...makeBaseAutomation().headlessEnv,
      creepHeuristics: {
        detachedSrcdocContentWindow: true,
        highChromeKeyIndex: true,
        badChromeRuntime: true,
        uaDataPlatformBlank: true,
        noTaskbar: false,
        vvpMatchesScreen: false,
        noWebShare: false,
        prefersLightColor: false,
        hasHeadlessAppVersion: false,
        pluginLies: ["invalid_mimetype"],
      },
    },
  });
  const badChecks = analyzeAutomationSignals({
    submission: badAuto,
    claimedBrowser: "chrome",
    claimedOs: "macos",
    workerUserAgent:
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
  });
  assert.equal(badChecks.find((c) => c.id === "stealth_iframe_proxy")?.severity, "problem");
  assert.equal(badChecks.find((c) => c.id === "stealth_chrome_runtime_mock")?.severity, "problem");
  assert.equal(badChecks.find((c) => c.id === "stealth_chrome_key_order")?.severity, "problem");
  assert.equal(badChecks.find((c) => c.id === "plugins_cross_integrity_lies")?.severity, "problem");
  assert.equal(badChecks.find((c) => c.id === "headless_uadata_blank")?.severity, "problem");
  assert.equal(badChecks.find((c) => c.id === "headless_worker_ua")?.severity, "problem");

  // 2. High likeHeadless rating (>= 5 indicators & >= 45%)
  const likeAuto = makeBaseAutomation({
    headlessEnv: {
      ...makeBaseAutomation().headlessEnv,
      hasWindowChrome: true,
      pluginsCount: 0,
      mimeTypesCount: 0,
      pdfViewerEnabled: false,
      creepHeuristics: {
        detachedSrcdocContentWindow: false,
        highChromeKeyIndex: false,
        badChromeRuntime: false,
        uaDataPlatformBlank: true,
        noTaskbar: true,
        vvpMatchesScreen: true,
        noWebShare: true,
        prefersLightColor: true,
        hasHeadlessAppVersion: false,
        pluginLies: [],
      },
    },
  });
  const likeChecks = analyzeAutomationSignals({
    submission: likeAuto,
    claimedBrowser: "chrome",
    claimedOs: "windows",
  });
  assert.equal(
    likeChecks.find((c) => c.id === "headless_like_rating_high")?.severity,
    "inaccuracy",
  );

  // 3. Clean desktop Chrome in light theme with auto-hide taskbar (only 2/13 ≈ 15%) -> NO penalty
  const normalDesktop = makeBaseAutomation({
    headlessEnv: {
      ...makeBaseAutomation().headlessEnv,
      creepHeuristics: {
        detachedSrcdocContentWindow: false,
        highChromeKeyIndex: false,
        badChromeRuntime: false,
        uaDataPlatformBlank: false,
        noTaskbar: true,
        vvpMatchesScreen: false,
        noWebShare: false,
        prefersLightColor: true,
        hasHeadlessAppVersion: false,
        pluginLies: [],
      },
    },
  });
  const normalChecks = analyzeAutomationSignals({
    submission: normalDesktop,
    claimedBrowser: "chrome",
    claimedOs: "macos",
  });
  assert.equal(
    normalChecks.filter((c) => c.severity === "problem" || c.severity === "inaccuracy").length,
    0,
  );
});

test("Pass 8 CAUSE_GROUPS group related findings without double penalties", () => {
  const stealthChecks = [
    {
      id: "stealth_iframe_proxy",
      category: "automation_cdp",
      categoryLabel: "Автоматизація, WebDriver & CDP",
      title: "iframe proxy",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "stealth_chrome_runtime_mock",
      category: "automation_cdp",
      categoryLabel: "Автоматизація, WebDriver & CDP",
      title: "runtime mock",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "stealth_chrome_key_order",
      category: "automation_cdp",
      categoryLabel: "Автоматизація, WebDriver & CDP",
      title: "key order",
      severity: "problem",
      summary: "s",
      details: [],
    },
  ];
  const scoreRes = buildScore(stealthChecks);
  // Single group "automation_stealth": 18 (base problem) + 2*2 (extra in group) = 22 -> score 78
  assert.equal(scoreRes.score, 78);

  const fontChecks = [
    {
      id: "fonts_os_mismatch",
      category: "fonts_rects",
      categoryLabel: "Шрифти & ClientRects",
      title: "fonts os",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "fonts_fontface_os_mismatch",
      category: "fonts_rects",
      categoryLabel: "Шрифти & ClientRects",
      title: "fontface os",
      severity: "problem",
      summary: "s",
      details: [],
    },
  ];
  const fontScore = buildScore(fontChecks);
  // Single group "os_environment_mismatch": 18 + 2 = 20 -> score 80
  assert.equal(fontScore.score, 80);
});
