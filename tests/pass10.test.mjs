import { register } from "node:module";
register("./register-alias.mjs", import.meta.url);

import test from "node:test";
import assert from "node:assert/strict";

const {
  submissionSchema,
  hardwareSchema,
} = await import("@/modules/network/schemas");
const { analyzeNetworkSignals, RULES_VERSION } = await import("@/modules/network/analyzer");
const { analyzeHardwareSignals } = await import("@/modules/hardware/analyzer");
const { buildScore } = await import("@/modules/network/scoring");

function makeBaseNetworkInput(webrtcOverrides = {}, contextOverrides = {}) {
  const chromeUa =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36";
  return {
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
      httpRttMs: 85,
      ...contextOverrides,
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
        hasPqKeyExchange: true,
        firstCipher: "1301",
        handshakeRttMs: 80,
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
      publicIps: ["198.51.100.10"],
      localIps: [],
      mdnsHosts: ["uuid.local"],
      candidateTypes: ["host", "srflx"],
      blackholeSrflxIps: [],
      srflxLatencyMs: 32.4,
      sdpEngine: "chrome",
      ...webrtcOverrides,
    },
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
      aaBlackRgbNoisePixels: 0,
      aaGrayChromaNoisePixels: 0,
      aaGrayMaxChromaDelta: 0,
      robustQ16Hash: "q16a",
      alphaMaskHash: "am1",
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
      readPixelsProbe: {
        supported: true,
        hash1: "gl1",
        hash2: "gl1",
        dataUrlHash: "gld1",
        workerHash: "gl1",
        workerNonEmpty: true,
        stable: true,
        nonEmpty: true,
        monoChromaNoisePixels: 0,
        monoMaxChromaDelta: 0,
        robustQ16Hash: "glq16",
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
      optionalFontGroups: {
        macDecorative: ["Chalkduster", "Zapfino", "Phosphate"],
        macPt: ["PT Sans", "PT Serif", "PT Mono"],
        linuxHistoricNoto: [],
        linuxMinorityNoto: [],
      },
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
        sampleNames: ["Samantha"],
        windowsMatches: [],
        appleMatches: ["Samantha"],
        linuxMatches: [],
      },
      screen: {
        width: 1728,
        height: 1117,
        availWidth: 1728,
        availHeight: 1041,
        colorDepth: 30,
        pixelDepth: 30,
        availTop: 25,
        availLeft: 0,
        screenX: 110,
        screenY: 60,
        innerWidth: 1320,
        innerHeight: 880,
        outerWidth: 1320,
        outerHeight: 960,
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
      cpuBenchmark: {
        supported: true,
        claimedCores: 8,
        workersSpawned: 16,
        singleMs: 4.5,
        parallelMs: 5.1,
        effectiveCores: 14.1,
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

test("Pass 10 RULES_VERSION bumped to 2026.12.15-10", () => {
  assert.equal(RULES_VERSION, "2026.12.15-10");
});

test("webrtc_synthetic_srflx and webrtc_srflx_instant catch synthetic C++ WebRTC candidates", () => {
  // Clean real STUN: empty blackholeSrflxIps & normal latency
  const cleanReport = analyzeNetworkSignals(makeBaseNetworkInput());
  const cleanAll = [
    ...cleanReport.grouped.problems,
    ...cleanReport.grouped.inaccuracies,
  ];
  assert.equal(cleanAll.find((c) => c.id === "webrtc_synthetic_srflx"), undefined);
  assert.equal(cleanAll.find((c) => c.id === "webrtc_srflx_instant"), undefined);

  // Synthetic srflx returned for unroutable RFC 5737 blackhole STUN
  const syntheticReport = analyzeNetworkSignals(
    makeBaseNetworkInput({ blackholeSrflxIps: ["198.51.100.10"], srflxLatencyMs: 0.4 }),
  );
  const syn = syntheticReport.grouped.problems.find((c) => c.id === "webrtc_synthetic_srflx");
  assert.ok(syn);
  assert.equal(syn.severity, "problem");

  // Fast <1.5ms srflx with high HTTP RTT when blackhole test returned []
  const instantReport = analyzeNetworkSignals(
    makeBaseNetworkInput({ blackholeSrflxIps: [], srflxLatencyMs: 0.7 }, { httpRttMs: 90 }),
  );
  const inst = instantReport.grouped.inaccuracies.find((c) => c.id === "webrtc_srflx_instant");
  assert.ok(inst);
  assert.equal(inst.severity, "inaccuracy");
});

test("canvas_monochrome_chroma_noise & webgl_monochrome_chroma_noise catch deterministic AA/shader noise", () => {
  const base = makeBaseHardware();
  const cleanChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: base,
  });
  assert.equal(cleanChecks.find((c) => c.id === "canvas_monochrome_chroma_noise"), undefined);
  assert.equal(cleanChecks.find((c) => c.id === "webgl_monochrome_chroma_noise"), undefined);

  // Solid color stays 0, complex repeats match, YET monochrome vector & gray shader have chroma noise!
  const noisySameOs = makeBaseHardware({
    canvas: {
      ...base.canvas,
      aaBlackRgbNoisePixels: 19,
      aaGrayChromaNoisePixels: 42,
      aaGrayMaxChromaDelta: 3,
    },
    webgl: {
      ...base.webgl,
      readPixelsProbe: {
        ...base.webgl.readPixelsProbe,
        monoChromaNoisePixels: 37,
        monoMaxChromaDelta: 2,
      },
    },
  });
  const noisyChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "linux",
    submission: noisySameOs,
  });
  const cCanvas = noisyChecks.find((c) => c.id === "canvas_monochrome_chroma_noise");
  const cGl = noisyChecks.find((c) => c.id === "webgl_monochrome_chroma_noise");
  assert.ok(cCanvas);
  assert.equal(cCanvas.severity, "problem");
  assert.ok(cGl);
  assert.equal(cGl.severity, "problem");

  // Firefox RFP/FPP downgrades both to inaccuracy
  const rfpChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: {
      ...noisySameOs,
      resistance: { ...base.resistance, privacyBrowser: "Firefox RFP" },
    },
  });
  assert.equal(
    rfpChecks.find((c) => c.id === "canvas_monochrome_chroma_noise")?.severity,
    "inaccuracy",
  );
  assert.equal(
    rfpChecks.find((c) => c.id === "webgl_monochrome_chroma_noise")?.severity,
    "inaccuracy",
  );
});

test("fonts_macos_sip_group_hidden and fonts_linux_noto_split catch same-OS OPTIONAL_FONT_GROUPS filtering", () => {
  const base = makeBaseHardware();

  // macOS-on-macOS missing PT group
  const macHidden = makeBaseHardware({
    fontsAndRects: {
      ...base.fontsAndRects,
      optionalFontGroups: {
        macDecorative: ["Chalkduster"],
        macPt: [],
        linuxHistoricNoto: [],
        linuxMinorityNoto: [],
      },
    },
  });
  const macChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "macos",
    submission: macHidden,
  });
  assert.equal(
    macChecks.find((c) => c.id === "fonts_macos_sip_group_hidden")?.severity,
    "inaccuracy",
  );

  // Linux-on-Linux with historic Noto present (3/3) and minority Noto completely hidden (0/3)
  const linSplit = makeBaseHardware({
    fontsAndRects: {
      ...base.fontsAndRects,
      detectedFonts: ["Ubuntu", "Cantarell", "Liberation Sans", "DejaVu Sans"],
      macosFonts: [],
      linuxFonts: ["Ubuntu", "Cantarell", "Liberation Sans", "DejaVu Sans"],
      optionalFontGroups: {
        macDecorative: [],
        macPt: [],
        linuxHistoricNoto: ["Noto Sans Runic", "Noto Sans Gothic", "Noto Sans Cuneiform"],
        linuxMinorityNoto: [],
      },
    },
  });
  const linChecks = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "linux",
    submission: linSplit,
  });
  assert.equal(linChecks.find((c) => c.id === "fonts_linux_noto_split")?.severity, "inaccuracy");

  // Stock Linux without fonts-noto-extra (both 0) must NOT fire
  const linMinimal = makeBaseHardware({
    fontsAndRects: {
      ...linSplit.fontsAndRects,
      optionalFontGroups: {
        macDecorative: [],
        macPt: [],
        linuxHistoricNoto: [],
        linuxMinorityNoto: [],
      },
    },
  });
  const linMinChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "linux",
    submission: linMinimal,
  });
  assert.equal(linMinChecks.find((c) => c.id === "fonts_linux_noto_split"), undefined);
});

test("hardware_cores_underreported catches lowered hardwareConcurrency on high-core Mac/Linux hosts", () => {
  const base = makeBaseHardware();

  // Claimed 4 cores, effective throughput ~11.2 cores
  const spoofedLow = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      hardware: { ...base.osEnv.hardware, hardwareConcurrency: 4 },
      cpuBenchmark: {
        supported: true,
        claimedCores: 4,
        workersSpawned: 12,
        singleMs: 4.0,
        parallelMs: 4.28,
        effectiveCores: 11.2,
      },
    },
  });
  const checks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: spoofedLow,
  });
  const c = checks.find((x) => x.id === "hardware_cores_underreported");
  assert.ok(c);
  assert.equal(c.severity, "inaccuracy");

  // Under RFP reduced timer precision it must NOT fire
  const rfp = analyzeHardwareSignals({
    claimedBrowser: "firefox",
    claimedOs: "linux",
    submission: {
      ...spoofedLow,
      resistance: { ...base.resistance, timerPrecisionReduced: true },
    },
  });
  assert.equal(rfp.find((x) => x.id === "hardware_cores_underreported"), undefined);
});

test("screen_synthetic_window_preset detects AliasMode 0.65x0.90@(0,0) and macOS screenY=0 menu overlap", () => {
  const base = makeBaseHardware();

  // Linux 1920x1080 exact launch preset: 1248x972 at (0,0)
  const linuxPreset = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      screen: {
        width: 1920,
        height: 1080,
        availWidth: 1920,
        availHeight: 1080,
        availTop: 0,
        availLeft: 0,
        screenX: 0,
        screenY: 0,
        outerWidth: 1248,
        outerHeight: 972,
        innerWidth: 1240,
        innerHeight: 900,
        devicePixelRatio: 1,
      },
    },
  });
  const checksLin = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "linux",
    submission: linuxPreset,
  });
  assert.equal(
    checksLin.find((c) => c.id === "screen_synthetic_window_preset")?.severity,
    "inaccuracy",
  );

  // macOS non-fullscreen window with screenY=0 when menu bar availTop=25
  const macOverlap = makeBaseHardware({
    osEnv: {
      ...base.osEnv,
      screen: {
        ...base.osEnv.screen,
        screenX: 0,
        screenY: 0,
      },
    },
  });
  const checksMac = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    submission: macOverlap,
  });
  assert.equal(
    checksMac.find((c) => c.id === "screen_synthetic_window_preset")?.severity,
    "inaccuracy",
  );
});

test("Pass 10 robust Q16 confirms LSB noise on cross-session drift, Zod stays backwards-compatible, and CAUSE_GROUPS works", () => {
  const base = makeBaseHardware();
  const driftChecks = analyzeHardwareSignals({
    claimedBrowser: "chrome",
    claimedOs: "macos",
    userAgent: "UA",
    submission: base,
    previousFingerprints: {
      userAgent: "UA",
      webglRenderer: base.webgl.unmaskedRenderer,
      dpr: base.osEnv.screen.devicePixelRatio,
      canvasHash: "c_prev",
      audioHash: "aud1",
      webglReadPixelsHash: "gl_prev",
      canvasRobustQ16: "q16a",
      canvasAlphaMask: "am1",
      webglRobustQ16: "glq16",
    },
  });
  const canvasDrift = driftChecks.find((c) => c.id === "canvas_cross_session_drift");
  assert.ok(canvasDrift);
  assert.match(canvasDrift.summary, /q16/i);

  assert.equal(hardwareSchema.safeParse(base).success, true);
  assert.equal(submissionSchema.safeParse(makeBaseNetworkInput()).success, true);

  // Strip optional Pass 10 fields -> legacy payload still validates cleanly
  const legacyHw = structuredClone(base);
  delete legacyHw.canvas.aaBlackRgbNoisePixels;
  delete legacyHw.canvas.aaGrayChromaNoisePixels;
  delete legacyHw.canvas.aaGrayMaxChromaDelta;
  delete legacyHw.canvas.robustQ16Hash;
  delete legacyHw.canvas.alphaMaskHash;
  delete legacyHw.webgl.readPixelsProbe.monoChromaNoisePixels;
  delete legacyHw.webgl.readPixelsProbe.monoMaxChromaDelta;
  delete legacyHw.webgl.readPixelsProbe.robustQ16Hash;
  delete legacyHw.fontsAndRects.optionalFontGroups;
  delete legacyHw.osEnv.screen.screenX;
  delete legacyHw.osEnv.screen.screenY;
  assert.equal(hardwareSchema.safeParse(legacyHw).success, true);

  const score = buildScore([
    {
      id: "canvas_monochrome_chroma_noise",
      category: "canvas_fp",
      categoryLabel: "Canvas",
      title: "t",
      severity: "problem",
      summary: "s",
      details: [],
    },
    {
      id: "canvas_cross_session_drift",
      category: "canvas_fp",
      categoryLabel: "Canvas",
      title: "t",
      severity: "problem",
      summary: "s",
      details: [],
    },
  ]);
  const canvasCause = score.causes.find((c) => c.cause === "canvas_tamper");
  assert.ok(canvasCause);
  assert.equal(canvasCause.checks.length, 2);
  assert.equal(canvasCause.penalty, 20);
});
