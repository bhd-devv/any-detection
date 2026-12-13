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
  maxTextureSize: number | null;
  maxRenderbufferSize: number | null;
  maxViewportDims: [number, number] | null;
  maxVertexAttribs: number | null;
  maxCombinedTextureUnits: number | null;
  shaderPrecision: {
    vertexHighFloat: string | null;
    fragmentHighFloat: string | null;
    fragmentMediumFloat: string | null;
  };
  webgpu: {
    supported: boolean;
    adapterAvailable: boolean;
    vendor: string | null;
    architecture: string | null;
    device: string | null;
    description: string | null;
    isFallbackAdapter: boolean | null;
    error?: string;
  };
}

export interface AudioProbeData {
  supported: boolean;
  sampleRate: number | null;
  maxChannelCount: number | null;
  hash1: string | null;
  hash2: string | null;
  sum1: number | null;
  sum2: number | null;
  diffSamplesCount: number;
  maxSampleDiff: number;
  copyFromChannelDiffCount: number;
  analyserSilentUniqueCount: number | null;
  error?: string;
}

export interface FontsRectsProbeData {
  detectedFonts: string[];
  windowsFonts: string[];
  macosFonts: string[];
  linuxFonts: string[];
  totalTested: number;
  clientRects: {
    /** false — вимірювання не відбулося (помилка DOM). */
    measured?: boolean;
    hash: string | null;
    repeatDiffCount: number;
    repeatMaxDelta: number;
    twinDiffCount: number;
    twinMaxDelta: number;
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
    /** Сторінка у фоновій вкладці: Chrome тоді віддає outerWidth/Height = 0. */
    documentHidden?: boolean;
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
    nullPropertyError: string | null;
    hasToSource: boolean;
  };
  hardware: {
    hardwareConcurrency: number | null;
    deviceMemory: number | null;
    maxTouchPoints: number;
  };
  mediaDevices: {
    supported: boolean;
    audioInput: number;
    videoInput: number;
    audioOutput: number;
    total: number;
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
  roundtripHash: string | null;
  workerError?: string;
}

export interface HardwareSubmission {
  canvas: CanvasProbeData;
  canvasCrossApi?: CanvasCrossApiProbeData;
  webgl: WebGlGpuProbeData;
  audio: AudioProbeData;
  fontsAndRects: FontsRectsProbeData;
  osEnv: OsEnvProbeData;
  platformEstimate: PlatformEstimateProbeData;
  mediaCodecs: MediaCodecsProbeData;
  svgMetrics: SvgMetricsProbeData;
  cssSystemStyles: CssSystemStylesProbeData;
  keyboardLayout: KeyboardLayoutProbeData;
  resistance: ResistanceProbeData;
}
