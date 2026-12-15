export interface CanvasProbeData {
  supported: boolean;
  complexHash1: string | null;
  complexHash2: string | null;
  complexDataUrlStable: boolean;
  complexPixelDiffCount: number;
  complexMaxChannelDelta: number;
  solidColorNoisePixels: number;
  solidColorTotalPixels: number;
  solidDataUrlStable: boolean;
  clearRectNoisePixels?: number;
  putImageDataDiffPixels?: number;
  isPointInPathValid?: boolean | null;
  colorSpace?: string | null;
  aaBlackRgbNoisePixels?: number;
  aaGrayChromaNoisePixels?: number;
  aaGrayMaxChromaDelta?: number;
  robustQ16Hash?: string | null;
  alphaMaskHash?: string | null;
  error?: string;
}

export interface WebGlGpuProbeData {
  webgl1Supported: boolean;
  webgl2Supported: boolean;
  vendor: string | null;
  renderer: string | null;
  unmaskedVendor: string | null;
  unmaskedRenderer: string | null;
  extensionsCount: number;
  sampleExtensions: string[];
  compressedTextureFormats?: string[];
  maxTextureSize: number | null;
  maxRenderbufferSize: number | null;
  maxViewportDims: [number, number] | null;
  maxVertexAttribs: number | null;
  maxCombinedTextureUnits: number | null;
  maxSamples?: number | null;
  aliasedLineWidthRange?: [number, number] | null;
  maxAnisotropy?: number | null;
  maxCubeMapTextureSize?: number | null;
  maxColorAttachments?: number | null;
  shaderPrecision: {
    vertexHighFloat: string | null;
    fragmentHighFloat: string | null;
    fragmentMediumFloat: string | null;
  };
  gl1UnmaskedVendor?: string | null;
  gl1UnmaskedRenderer?: string | null;
  gl2UnmaskedVendor?: string | null;
  gl2UnmaskedRenderer?: string | null;
  gl1Gl2Mismatch?: boolean;
  /** SHADING_LANGUAGE_VERSION: у Chrome містить "Chromium", у Firefox — ні. */
  shadingLanguageVersion?: string | null;
  /** WEBGL_debug_shaders: діалект перекладеного шейдера (графічний бекенд ОС). */
  debugShaders?: {
    supported: boolean;
    translatedLength: number | null;
    dialect: "metal" | "hlsl" | "glsl" | "spirv" | "unknown" | null;
    error?: string;
  };
  readPixelsProbe?: {
    supported: boolean;
    hash1: string | null;
    hash2: string | null;
    dataUrlHash: string | null;
    workerHash?: string | null;
    workerNonEmpty?: boolean | null;
    workerError?: string;
    stable: boolean;
    nonEmpty: boolean;
    readPixelsVsDataUrlDiffCount?: number;
    readPixelsVsDataUrlMaxDelta?: number;
    monoChromaNoisePixels?: number;
    monoMaxChromaDelta?: number;
    robustQ16Hash?: string | null;
  };
  webgpu: {
    supported: boolean;
    adapterAvailable: boolean;
    vendor: string | null;
    architecture: string | null;
    device: string | null;
    description: string | null;
    isFallbackAdapter: boolean | null;
    features?: string[];
    maxTextureDimension2D?: number | null;
    limits?: {
      maxTextureDimension2D: number | null;
      maxBufferSize: number | null;
      maxStorageBufferBindingSize: number | null;
      maxBindGroups: number | null;
      maxComputeWorkgroupSizeX: number | null;
      maxColorAttachments: number | null;
      minUniformBufferOffsetAlignment: number | null;
    } | null;
    workerVendor?: string | null;
    workerArchitecture?: string | null;
    workerFeaturesCount?: number | null;
    workerLimitsMismatch?: boolean;
    workerMismatch?: boolean;
    preferredCanvasFormat?: string | null;
    workerPreferredCanvasFormat?: string | null;
    computeProbe?: {
      supported: boolean;
      passed: boolean;
      firstElement: number | null;
      lastElement: number | null;
      durationMs: number | null;
      error?: string;
    };
    error?: string;
  };
}

export interface AudioProbeData {
  supported: boolean;
  sampleRate: number | null;
  maxChannelCount: number | null;
  hardwareSampleRate?: number | null;
  hardwareMaxChannelCount?: number | null;
  baseLatency?: number | null;
  outputLatency?: number | null;
  hash1: string | null;
  hash2: string | null;
  sum1: number | null;
  sum2: number | null;
  diffSamplesCount: number;
  maxSampleDiff: number;
  copyFromChannelDiffCount: number;
  analyserSilentUniqueCount: number | null;
  iframeHash?: string | null;
  iframeMismatch?: boolean;
  compressorReduction1?: number | null;
  compressorReduction2?: number | null;
  iframeCompressorReduction?: number | null;
  silenceMaxAbs?: number | null;
  constantSignalMaxDev?: number | null;
  error?: string;
}

export interface FontsRectsProbeData {
  detectedFonts: string[];
  windowsFonts: string[];
  win11Fonts?: string[];
  macosFonts: string[];
  linuxFonts: string[];
  androidFonts?: string[];
  multiScriptFallback?: Record<string, { width: number; height: number }>;
  domCrossCheck?: {
    tested: number;
    mismatches: string[];
  };
  fontFaceLoadFonts?: string[];
  fontFaceCheckAlwaysTrue?: boolean;
  inferredFontOsVersion?: string | null;
  desktopAppFonts?: string[];
  optionalFontGroups?: {
    macDecorative: string[];
    macPt: string[];
    linuxHistoricNoto: string[];
    linuxMinorityNoto: string[];
  };
  totalTested: number;
  clientRects: {
    /** false — вимірювання не відбулося (помилка DOM). */
    measured?: boolean;
    hash: string | null;
    repeatDiffCount: number;
    repeatMaxDelta: number;
    twinDiffCount: number;
    twinMaxDelta: number;
    rangeDiffCount?: number;
    rangeMaxDelta?: number;
    sampleRect: { width: number; height: number } | null;
  };
}

export interface OsEnvProbeData {
  voices: {
    supported: boolean;
    /** false — список не стабілізувався у вікні очікування. */
    loaded?: boolean;
    total: number;
    localCount: number;
    defaultVoiceName?: string | null;
    defaultVoiceLang?: string | null;
    uriBackends?: {
      sapi: number;
      osx: number;
      speechd: number;
      appleCom: number;
    };
    sampleUris?: string[];
    sampleNames: string[];
    windowsMatches: string[];
    appleMatches: string[];
    linuxMatches: string[];
  };
  screen: {
    width: number;
    height: number;
    availWidth: number;
    availHeight: number;
    colorDepth: number;
    pixelDepth: number;
    innerWidth: number;
    innerHeight: number;
    outerWidth: number;
    outerHeight: number;
    devicePixelRatio: number;
    availTop?: number;
    availLeft?: number;
    screenX?: number;
    screenY?: number;
    orientationType?: string | null;
    deviceWidthMatches?: boolean | null;
    dprMatches?: boolean | null;
    colorDepthMatches?: boolean | null;
    /** Сторінка у фоновій вкладці: Chrome тоді віддає outerWidth/Height = 0. */
    documentHidden?: boolean;
    /** screen.isExtended: boolean у Chromium, null (undefined) у Firefox. */
    isExtended?: boolean | null;
  };
  scrollbarWidth?: number | null;
  mediaCapabilities?: {
    supported: boolean;
    h264PowerEfficient: boolean | null;
    vp9PowerEfficient: boolean | null;
    av1PowerEfficient: boolean | null;
  };
  jsEngine: {
    /** other — рушій, що не є ні V8 (Chrome), ні SpiderMonkey (Firefox). */
    detectedEngine: "v8" | "spidermonkey" | "other" | "unknown";
    evalToStringLength: number;
    errorStackStyle: "v8" | "at_symbol" | "other";
    mathHash: string;
    mathSamples: {
      acos: number;
      acosh: number;
      sinh: number;
      tan: number;
      expm1: number;
      cbrt: number;
      log1p: number;
    };
    mathTanh?: number;
    cssTrigSin?: number | null;
    cssTrigTan?: number | null;
    nullPropertyError: string | null;
    hasToSource: boolean;
    errorStackTraceLimit?: number | null;
    hasNavigatorTaintEnabled?: boolean;
    /** new Error() має fileName/lineNumber/columnNumber (SpiderMonkey). */
    errorGeckoProps?: boolean | null;
  };
  hardware: {
    hardwareConcurrency: number | null;
    deviceMemory: number | null;
    maxTouchPoints: number;
    hasGetBattery?: boolean;
    jsHeapSizeLimit?: number | null;
    storageQuotaBytes?: number | null;
    storageUsageBytes?: number | null;
  };
  cpuBenchmark?: {
    supported: boolean;
    claimedCores: number;
    workersSpawned: number;
    singleMs: number | null;
    parallelMs: number | null;
    effectiveCores: number | null;
    skippedReason?: string;
  };
  mediaDevices: {
    supported: boolean;
    audioInput: number;
    videoInput: number;
    audioOutput: number;
    total: number;
    duplicateGroupIdAcrossKinds?: boolean;
    nonEmptyGroupIdCount?: number;
    error?: string;
  };
  cssMedia: {
    pointer: "fine" | "coarse" | "none";
    anyPointer: "fine" | "coarse" | "none";
    hover: "hover" | "none";
    anyHover: "hover" | "none";
    colorGamut: "rec2020" | "p3" | "srgb" | "none";
    prefersColorScheme: "dark" | "light" | "no-preference";
    forcedColors: "active" | "none";
    dynamicRange?: "high" | "standard" | null;
    videoDynamicRange?: "high" | "standard" | null;
    update?: "fast" | "slow" | "none" | null;
    scripting?: "enabled" | "initial-only" | "none" | null;
    prefersContrast?: "more" | "less" | "custom" | "no-preference" | null;
  };
  wasmArch?: {
    supported: boolean;
    sqrtNegOneHex: string | null;
    relaxedTruncNanHex: string | null;
    relaxedMinHex: string | null;
    inferredArch: "arm" | "x86" | "unknown";
    error?: string;
  };
}

export interface PlatformEstimateProbeData {
  isBlink: boolean;
  isSecureContext: boolean;
  scores: Record<string, number>;
  estimatedOs: string | null;
  highestScore: number | null;
  featuresBitmask: string;
  flags: {
    barcodeDetector: boolean;
    contentIndex: boolean;
    contactsManager: boolean;
    downlinkMax: boolean;
    eyeDropper: boolean;
    fileSystemWritable: boolean;
    hid: boolean;
    serial: boolean;
    sharedWorker: boolean;
    touch: boolean;
    appBadge: boolean;
    windowBuffer: boolean;
    mozPrefixed: boolean;
  };
}

export interface MediaCodecsProbeData {
  hasMediaSource: boolean;
  audioCanPlayTypeHash: string | null;
  videoCanPlayTypeHash: string | null;
  audioMediaSourceHash: string | null;
  videoMediaSourceHash: string | null;
  rtcAudioCapabilitiesHash: string | null;
  rtcVideoCapabilitiesHash: string | null;
  supportsH264: boolean;
  supportsAac: boolean;
  supportsVp8: boolean;
  rtcVideoCodecCount: number | null;
  rtcAudioCodecCount: number | null;
  rtcVideoMimeTypes?: string[];
  rtcH264Profiles?: string[];
  rtcHasAv1?: boolean;
  rtcHasHevc?: boolean;
  webcodecs?: {
    supported: boolean;
    decodeHw: Record<string, boolean>;
    decodeSw: Record<string, boolean>;
    encodeHw: Record<string, boolean>;
  };
  eme?: {
    supported: boolean;
    widevine: boolean | null;
    playready: boolean | null;
  };
}

export interface SvgMetricsProbeData {
  supported: boolean;
  bBoxSum: number | null;
  extentOfCharSum: number | null;
  subStringLength: number | null;
  computedTextLength: number | null;
  uniqueLengthCount: number;
  svgHash: string | null;
  shiftSvgPassed: boolean | null;
  repeatDiff: number;
  error?: string;
}

export interface CssSystemStylesProbeData {
  supported: boolean;
  colorsCount: number;
  colorsHash: string | null;
  fontsHash: string | null;
  systemColors?: Record<string, string>;
  systemFonts: Record<string, string>;
  inferredOsFromFonts: "windows" | "macos" | "linux" | "unknown";
}

export interface KeyboardLayoutProbeData {
  supported: boolean;
  layoutSize: number | null;
  layoutHash: string | null;
  layoutType: "QWERTY" | "QWERTZ" | "AZERTY" | "Cyrillic" | "Other" | null;
  sampleKeys: Record<string, string>;
  error?: string;
}

export interface ResistanceProbeData {
  timerPrecisionReduced: boolean;
  timerElapsedMs: number;
  timerLastDigits: string[];
  /** Мінімальний крок performance.now(), мс. */
  timerResolutionMs?: number | null;
  /** Знижена точність таймера в Firefox (privacy.resistFingerprinting). */
  privacyBrowser: "Firefox RFP" | null;
  extensionsBitmask: string;
  detectedExtensions: string[];
}

/**
 * Одна й та сама сцена, прочитана різними API: getImageData у головному
 * потоці, OffscreenCanvas у Worker і toDataURL → Image → getImageData.
 * Детермінований шум антидетекту часто вбудовано лише в частину цих шляхів.
 */
export interface CanvasCrossApiProbeData {
  mainHash: string | null;
  workerHash: string | null;
  iframeHash?: string | null;
  roundtripHash: string | null;
  blobRoundtripHash?: string | null;
  workerBlobRoundtripHash?: string | null;
  textMetrics?: {
    hash: string | null;
    repeatDiff: number;
    width: number;
    actualBoundingBoxAscent: number;
    actualBoundingBoxDescent: number;
  };
  workerError?: string;
}

export interface FormControlsProbeData {
  supported: boolean;
  hash: string | null;
  controls: Record<string, { w: number; h: number; font: string }>;
  zeroSizedControls: string[];
}

export interface EmojiProbeData {
  supported: boolean;
  hash: string | null;
  widths: Record<string, number>;
  zwjFlagRatio: number | null;
  hasColorPixels: boolean | null;
}

export interface HardwareSubmission {
  canvas: CanvasProbeData;
  canvasCrossApi?: CanvasCrossApiProbeData;
  webgl: WebGlGpuProbeData;
  audio: AudioProbeData;
  fontsAndRects: FontsRectsProbeData;
  formControls?: FormControlsProbeData;
  emojiProbe?: EmojiProbeData;
  osEnv: OsEnvProbeData;
  platformEstimate: PlatformEstimateProbeData;
  mediaCodecs: MediaCodecsProbeData;
  svgMetrics: SvgMetricsProbeData;
  cssSystemStyles: CssSystemStylesProbeData;
  keyboardLayout: KeyboardLayoutProbeData;
  resistance: ResistanceProbeData;
}
