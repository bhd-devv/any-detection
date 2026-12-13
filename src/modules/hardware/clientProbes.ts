"use client";

import type {
  CanvasCrossApiProbeData,
  AudioProbeData,
  CanvasProbeData,
  CssSystemStylesProbeData,
  FontsRectsProbeData,
  HardwareSubmission,
  KeyboardLayoutProbeData,
  MediaCodecsProbeData,
  OsEnvProbeData,
  PlatformEstimateProbeData,
  ResistanceProbeData,
  SvgMetricsProbeData,
  WebGlGpuProbeData,
} from "@/modules/hardware/types";

interface WebGpuAdapterInfo {
  vendor?: string;
  architecture?: string;
  device?: string;
  description?: string;
  isFallbackAdapter?: boolean;
}

interface WebGpuAdapterLike {
  info?: WebGpuAdapterInfo;
  isFallbackAdapter?: boolean;
  requestAdapterInfo?: () => Promise<WebGpuAdapterInfo>;
}

interface NavigatorWithHardware extends Navigator {
  deviceMemory?: number;
  keyboard?: {
    getLayoutMap?: () => Promise<Map<string, string>>;
  };
  gpu?: {
    requestAdapter?: () => Promise<WebGpuAdapterLike | null>;
  };
}

function hashStringHex(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch + (i & 0xff);
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return (
    (h1 >>> 0).toString(16).padStart(8, "0") +
    (h2 >>> 0).toString(16).padStart(8, "0")
  );
}

function renderComplexScene(canvas: HTMLCanvasElement): {
  dataUrl: string;
  pixels: Uint8ClampedArray;
} | null {
  canvas.width = 280;
  canvas.height = 60;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;

  ctx.textBaseline = "alphabetic";
  const grad = ctx.createLinearGradient(0, 0, 280, 60);
  grad.addColorStop(0, "#1d4ed8");
  grad.addColorStop(0.5, "#10b981");
  grad.addColorStop(1, "#f59e0b");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, 280, 60);

  ctx.globalCompositeOperation = "multiply";
  ctx.fillStyle = "rgba(255, 80, 120, 0.75)";
  ctx.beginPath();
  ctx.arc(70, 30, 24, 0, Math.PI * 2);
  ctx.fill();

  ctx.strokeStyle = "#ffffff";
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(10, 50);
  ctx.bezierCurveTo(90, 5, 190, 55, 270, 12);
  ctx.stroke();

  ctx.globalCompositeOperation = "source-over";
  ctx.fillStyle = "#09090b";
  ctx.font = "16px Arial, sans-serif";
  ctx.fillText("Привіт, Antidetect 0123!", 12, 26);
  ctx.font = "15px 'Times New Roman', serif";
  ctx.fillStyle = "rgba(255, 255, 255, 0.92)";
  ctx.fillText("🦊🔒🌍✨ Cwm fjord", 14, 48);

  const dataUrl = canvas.toDataURL("image/png");
  const pixels = ctx.getImageData(0, 0, 280, 60).data;
  return { dataUrl, pixels };
}

function collectCanvasProbe(): CanvasProbeData {
  try {
    const c1 = document.createElement("canvas");
    const c2 = document.createElement("canvas");
    const r1 = renderComplexScene(c1);
    const r2 = renderComplexScene(c2);

    if (!r1 || !r2) {
      return {
        supported: false,
        complexHash1: null,
        complexHash2: null,
        complexDataUrlStable: false,
        complexPixelDiffCount: 0,
        complexMaxChannelDelta: 0,
        solidColorNoisePixels: 0,
        solidColorTotalPixels: 0,
        solidDataUrlStable: false,
        error: "Canvas 2D контекст недоступний.",
      };
    }

    const complexHash1 = hashStringHex(r1.dataUrl);
    const complexHash2 = hashStringHex(r2.dataUrl);
    let complexPixelDiffCount = 0;
    let complexMaxChannelDelta = 0;

    for (let i = 0; i < r1.pixels.length; i += 4) {
      const dr = Math.abs(r1.pixels[i] - r2.pixels[i]);
      const dg = Math.abs(r1.pixels[i + 1] - r2.pixels[i + 1]);
      const db = Math.abs(r1.pixels[i + 2] - r2.pixels[i + 2]);
      const da = Math.abs(r1.pixels[i + 3] - r2.pixels[i + 3]);
      const maxD = Math.max(dr, dg, db, da);
      if (maxD > 0) {
        complexPixelDiffCount += 1;
        if (maxD > complexMaxChannelDelta) {
          complexMaxChannelDelta = maxD;
        }
      }
    }

    // Solid color trap: 32x32 rgb(60, 120, 180)
    const solid = document.createElement("canvas");
    solid.width = 32;
    solid.height = 32;
    const sCtx = solid.getContext("2d");
    let solidColorNoisePixels = 0;
    let solidColorTotalPixels = 0;
    let solidDataUrlStable = true;

    if (sCtx) {
      sCtx.fillStyle = "rgb(60, 120, 180)";
      sCtx.fillRect(0, 0, 32, 32);
      const sData = sCtx.getImageData(0, 0, 32, 32).data;
      solidColorTotalPixels = 32 * 32;
      for (let i = 0; i < sData.length; i += 4) {
        if (
          sData[i] !== 60 ||
          sData[i + 1] !== 120 ||
          sData[i + 2] !== 180 ||
          sData[i + 3] !== 255
        ) {
          solidColorNoisePixels += 1;
        }
      }
      const sUrl1 = solid.toDataURL("image/png");
      const sUrl2 = solid.toDataURL("image/png");
      solidDataUrlStable = sUrl1 === sUrl2;
    }

    return {
      supported: true,
      complexHash1,
      complexHash2,
      complexDataUrlStable: r1.dataUrl === r2.dataUrl,
      complexPixelDiffCount,
      complexMaxChannelDelta,
      solidColorNoisePixels,
      solidColorTotalPixels,
      solidDataUrlStable,
    };
  } catch (error) {
    return {
      supported: false,
      complexHash1: null,
      complexHash2: null,
      complexDataUrlStable: false,
      complexPixelDiffCount: 0,
      complexMaxChannelDelta: 0,
      solidColorNoisePixels: 0,
      solidColorTotalPixels: 0,
      solidDataUrlStable: false,
      error: error instanceof Error ? error.message : "Canvas error",
    };
  }
}

function formatShaderPrecision(
  gl: WebGLRenderingContext,
  shaderType: number,
  precisionType: number,
): string | null {
  try {
    const fmt = gl.getShaderPrecisionFormat(shaderType, precisionType);
    if (!fmt) return null;
    return `${fmt.rangeMin}/${fmt.rangeMax}/${fmt.precision}`;
  } catch {
    return null;
  }
}

async function collectWebGlGpuProbe(): Promise<WebGlGpuProbeData> {
  const c1 = document.createElement("canvas");
  const c2 = document.createElement("canvas");

  let gl1: WebGLRenderingContext | null = null;
  let gl2: WebGL2RenderingContext | null = null;

  try {
    gl1 = (c1.getContext("webgl") ||
      c1.getContext("experimental-webgl")) as WebGLRenderingContext | null;
  } catch {
    gl1 = null;
  }

  try {
    gl2 = c2.getContext("webgl2") as WebGL2RenderingContext | null;
  } catch {
    gl2 = null;
  }

  const activeGl = (gl2 as unknown as WebGLRenderingContext | null) ?? gl1;

  let vendor: string | null = null;
  let renderer: string | null = null;
  let unmaskedVendor: string | null = null;
  let unmaskedRenderer: string | null = null;
  let extensionsCount = 0;
  let sampleExtensions: string[] = [];
  let maxTextureSize: number | null = null;
  let maxRenderbufferSize: number | null = null;
  let maxViewportDims: [number, number] | null = null;
  let maxVertexAttribs: number | null = null;
  let maxCombinedTextureUnits: number | null = null;
  let shaderPrecision = {
    vertexHighFloat: null as string | null,
    fragmentHighFloat: null as string | null,
    fragmentMediumFloat: null as string | null,
  };

  if (activeGl) {
    try {
      vendor = String(activeGl.getParameter(activeGl.VENDOR) ?? "") || null;
      renderer = String(activeGl.getParameter(activeGl.RENDERER) ?? "") || null;
      const debugExt = activeGl.getExtension("WEBGL_debug_renderer_info");
      if (debugExt) {
        unmaskedVendor =
          String(activeGl.getParameter(debugExt.UNMASKED_VENDOR_WEBGL) ?? "") ||
          null;
        unmaskedRenderer =
          String(
            activeGl.getParameter(debugExt.UNMASKED_RENDERER_WEBGL) ?? "",
          ) || null;
      }

      const exts = activeGl.getSupportedExtensions() ?? [];
      extensionsCount = exts.length;
      sampleExtensions = exts.slice(0, 8);

      const texSize = activeGl.getParameter(activeGl.MAX_TEXTURE_SIZE);
      maxTextureSize = typeof texSize === "number" ? texSize : null;
      const rbSize = activeGl.getParameter(activeGl.MAX_RENDERBUFFER_SIZE);
      maxRenderbufferSize = typeof rbSize === "number" ? rbSize : null;
      const vp = activeGl.getParameter(activeGl.MAX_VIEWPORT_DIMS);
      if (vp && typeof vp[0] === "number" && typeof vp[1] === "number") {
        maxViewportDims = [vp[0], vp[1]];
      }
      const vAttribs = activeGl.getParameter(activeGl.MAX_VERTEX_ATTRIBS);
      maxVertexAttribs = typeof vAttribs === "number" ? vAttribs : null;
      const texUnits = activeGl.getParameter(
        activeGl.MAX_COMBINED_TEXTURE_IMAGE_UNITS,
      );
      maxCombinedTextureUnits = typeof texUnits === "number" ? texUnits : null;

      shaderPrecision = {
        vertexHighFloat: formatShaderPrecision(
          activeGl,
          activeGl.VERTEX_SHADER,
          activeGl.HIGH_FLOAT,
        ),
        fragmentHighFloat: formatShaderPrecision(
          activeGl,
          activeGl.FRAGMENT_SHADER,
          activeGl.HIGH_FLOAT,
        ),
        fragmentMediumFloat: formatShaderPrecision(
          activeGl,
          activeGl.FRAGMENT_SHADER,
          activeGl.MEDIUM_FLOAT,
        ),
      };
    } catch {
      // ignore individual parameter errors
    }
  }

  // WebGPU
  const nav = navigator as NavigatorWithHardware;
  const webgpuSupported = typeof nav.gpu?.requestAdapter === "function";
  let webgpu: WebGlGpuProbeData["webgpu"] = {
    supported: webgpuSupported,
    adapterAvailable: false,
    vendor: null,
    architecture: null,
    device: null,
    description: null,
    isFallbackAdapter: null,
  };

  if (webgpuSupported && nav.gpu?.requestAdapter) {
    try {
      const adapter = await Promise.race([
        nav.gpu.requestAdapter(),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
      ]);

      if (adapter) {
        // GPUAdapter.requestAdapterInfo() застарів і прибраний; у цільових
        // Chrome/Firefox доступний синхронний adapter.info.
        const info: WebGpuAdapterInfo | undefined = adapter.info;

        webgpu = {
          supported: true,
          adapterAvailable: true,
          vendor: info?.vendor || null,
          architecture: info?.architecture || null,
          device: info?.device || null,
          description: info?.description || null,
          isFallbackAdapter:
            typeof info?.isFallbackAdapter === "boolean"
              ? info.isFallbackAdapter
              : typeof adapter.isFallbackAdapter === "boolean"
                ? adapter.isFallbackAdapter
                : null,
        };
      } else {
        webgpu = {
          ...webgpu,
          error: "WebGPU адаптер не отримано.",
        };
      }
    } catch (error) {
      webgpu = {
        ...webgpu,
        error: error instanceof Error ? error.message : "WebGPU error",
      };
    }
  }

  return {
    webgl1Supported: Boolean(gl1),
    webgl2Supported: Boolean(gl2),
    vendor,
    renderer,
    unmaskedVendor,
    unmaskedRenderer,
    extensionsCount,
    sampleExtensions,
    maxTextureSize,
    maxRenderbufferSize,
    maxViewportDims,
    maxVertexAttribs,
    maxCombinedTextureUnits,
    shaderPrecision,
    webgpu,
  };
}

async function runSingleAudioRender(
  OfflineCtx: typeof OfflineAudioContext,
): Promise<{
  sampleRate: number;
  maxChannelCount: number;
  slice: Float32Array;
  sum: number;
  hash: string;
  copyFromChannelDiffCount: number;
}> {
  const ctx = new OfflineCtx(1, 44100, 44100);
  const osc = ctx.createOscillator();
  osc.type = "triangle";
  osc.frequency.setValueAtTime(10000, ctx.currentTime);

  const comp = ctx.createDynamicsCompressor();
  comp.threshold.setValueAtTime(-50, ctx.currentTime);
  comp.knee.setValueAtTime(40, ctx.currentTime);
  comp.ratio.setValueAtTime(12, ctx.currentTime);
  comp.attack.setValueAtTime(0, ctx.currentTime);
  comp.release.setValueAtTime(0.25, ctx.currentTime);

  osc.connect(comp);
  comp.connect(ctx.destination);
  osc.start(0);

  const buffer = await Promise.race([
    ctx.startRendering(),
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("AudioContext timeout (2500 мс)")), 2500),
    ),
  ]);

  const channel = buffer.getChannelData(0);
  const slice = channel.slice(4500, 5000);
  let copyFromChannelDiffCount = 0;
  try {
    const copyBuf = new Float32Array(500);
    buffer.copyFromChannel(copyBuf, 0, 4500);
    for (let i = 0; i < slice.length; i += 1) {
      if (Math.abs(slice[i] - copyBuf[i]) > 0) {
        copyFromChannelDiffCount += 1;
      }
    }
  } catch {
    copyFromChannelDiffCount = 0;
  }

  let sum = 0;
  let repr = "";
  for (let i = 0; i < slice.length; i += 1) {
    sum += Math.abs(slice[i]);
    if (i < 60) {
      repr += slice[i].toFixed(8) + ",";
    }
  }

  return {
    sampleRate: ctx.sampleRate,
    maxChannelCount: ctx.destination.maxChannelCount,
    slice,
    sum,
    hash: hashStringHex(`${sum.toFixed(10)}|${repr}`),
    copyFromChannelDiffCount,
  };
}

function measureAnalyserSilentUniqueCount(
  OfflineCtx: typeof OfflineAudioContext,
): number | null {
  try {
    const ctx = new OfflineCtx(1, 1, 44100);
    const analyser = ctx.createAnalyser();
    const freq = new Float32Array(analyser.frequencyBinCount);
    analyser.getFloatFrequencyData(freq);
    return new Set(freq).size;
  } catch {
    return null;
  }
}

async function collectAudioProbe(): Promise<AudioProbeData> {
  const OfflineCtx =
    typeof window !== "undefined" ? window.OfflineAudioContext : undefined;

  if (!OfflineCtx) {
    return {
      supported: false,
      sampleRate: null,
      maxChannelCount: null,
      hash1: null,
      hash2: null,
      sum1: null,
      sum2: null,
      diffSamplesCount: 0,
      maxSampleDiff: 0,
      copyFromChannelDiffCount: 0,
      analyserSilentUniqueCount: null,
      error: "OfflineAudioContext не підтримується.",
    };
  }

  const analyserSilentUniqueCount = measureAnalyserSilentUniqueCount(OfflineCtx);

  try {
    const run1 = await runSingleAudioRender(OfflineCtx);
    const run2 = await runSingleAudioRender(OfflineCtx);

    let diffSamplesCount = 0;
    let maxSampleDiff = 0;
    for (let i = 0; i < run1.slice.length; i += 1) {
      const diff = Math.abs(run1.slice[i] - run2.slice[i]);
      if (diff > 0) {
        diffSamplesCount += 1;
        if (diff > maxSampleDiff) {
          maxSampleDiff = diff;
        }
      }
    }

    return {
      supported: true,
      sampleRate: run1.sampleRate,
      maxChannelCount: run1.maxChannelCount,
      hash1: run1.hash,
      hash2: run2.hash,
      sum1: run1.sum,
      sum2: run2.sum,
      diffSamplesCount,
      maxSampleDiff,
      copyFromChannelDiffCount:
        run1.copyFromChannelDiffCount + run2.copyFromChannelDiffCount,
      analyserSilentUniqueCount,
    };
  } catch (error) {
    return {
      supported: false,
      sampleRate: null,
      maxChannelCount: null,
      hash1: null,
      hash2: null,
      sum1: null,
      sum2: null,
      diffSamplesCount: 0,
      maxSampleDiff: 0,
      copyFromChannelDiffCount: 0,
      analyserSilentUniqueCount,
      error: error instanceof Error ? error.message : "AudioContext error",
    };
  }
}

const WINDOWS_FONTS = [
  "Segoe UI",
  "Segoe UI Symbol",
  "MS Gothic",
  "Yu Gothic",
  "Consolas",
  "Calibri",
  "Cambria",
  "Candara",
  "Franklin Gothic Medium",
];

const MACOS_FONTS = [
  "Menlo",
  "Monaco",
  "Geneva",
  "Lucida Grande",
  "Avenir Next",
  "Helvetica Neue",
  "Apple Color Emoji",
  "PingFang SC",
  "SF Pro Display",
];

const LINUX_FONTS = [
  "Ubuntu",
  "Cantarell",
  "Liberation Sans",
  "DejaVu Sans",
  "Noto Sans",
  "FreeSans",
  "Droid Sans",
];

async function collectFontsAndRectsProbe(): Promise<FontsRectsProbeData> {
  // 1. System Fonts
  const detectedFonts: string[] = [];
  const windowsFonts: string[] = [];
  const macosFonts: string[] = [];
  const linuxFonts: string[] = [];
  const allFonts = [...WINDOWS_FONTS, ...MACOS_FONTS, ...LINUX_FONTS];

  try {
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    if (ctx) {
      const testStr = "mmmmmmmmmmlliWWWM0123456789";
      const baseFamilies = ["monospace", "sans-serif", "serif"];
      const baseWidths: Record<string, number> = {};
      for (const base of baseFamilies) {
        ctx.font = `72px ${base}`;
        baseWidths[base] = ctx.measureText(testStr).width;
      }

      const checkList = (list: string[], bucket: string[]) => {
        for (const fontName of list) {
          let detected = false;
          for (const base of baseFamilies) {
            ctx.font = `72px '${fontName}', ${base}`;
            const w = ctx.measureText(testStr).width;
            if (Math.abs(w - baseWidths[base]) > 0.01) {
              detected = true;
              break;
            }
          }
          if (detected) {
            detectedFonts.push(fontName);
            bucket.push(fontName);
          }
        }
      };

      checkList(WINDOWS_FONTS, windowsFonts);
      checkList(MACOS_FONTS, macosFonts);
      checkList(LINUX_FONTS, linuxFonts);
    }
  } catch {
    // ignore
  }

  // 2. ClientRects noise detection
  // Вимірюємо після завантаження шрифтів, щоб обидва елементи мали однакову
  // геометрію. Двійники накладаються в одній точці (absolute 0,0), інакше
  // різна вертикальна позиція + transform дає штатну float32-похибку.
  try {
    const fonts = (document as Document & { fonts?: { ready?: Promise<unknown> } })
      .fonts;
    if (fonts?.ready) {
      await Promise.race([
        fonts.ready,
        new Promise((resolve) => setTimeout(resolve, 1000)),
      ]);
    }
  } catch {
    // ignore
  }
  let measured = false;
  let hash: string | null = null;
  let repeatDiffCount = 0;
  let repeatMaxDelta = 0;
  let twinDiffCount = 0;
  let twinMaxDelta = 0;
  let sampleRect: { width: number; height: number } | null = null;

  const container = document.createElement("div");
  container.style.position = "fixed";
  container.style.left = "-9999px";
  container.style.top = "0";
  container.style.visibility = "hidden";
  container.style.pointerEvents = "none";

  try {
    const createTwin = () => {
      const wrap = document.createElement("div");
      wrap.style.position = "absolute";
      wrap.style.left = "0";
      wrap.style.top = "0";
      const span = document.createElement("span");
      span.style.fontFamily = "Arial, sans-serif";
      span.style.fontSize = "13.37px";
      span.style.letterSpacing = "0.15px";
      span.style.lineHeight = "1.23";
      span.textContent = "Antidetect DOMRect 0123456789 🦊";
      const box = document.createElement("div");
      box.style.width = "111.11px";
      box.style.height = "22.22px";
      box.style.transform = "scale(1.03) rotate(0.5deg)";
      wrap.appendChild(span);
      wrap.appendChild(box);
      return { span, box, wrap };
    };

    const t1 = createTwin();
    const t2 = createTwin();
    container.appendChild(t1.wrap);
    container.appendChild(t2.wrap);
    document.body.appendChild(container);

    const r1a = t1.span.getBoundingClientRect();
    const r1b = t1.span.getBoundingClientRect();
    const r2 = t2.span.getBoundingClientRect();
    const b1 = t1.box.getBoundingClientRect();
    const b2 = t2.box.getBoundingClientRect();

    sampleRect = {
      width: Number(r1a.width.toFixed(6)),
      height: Number(r1a.height.toFixed(6)),
    };
    hash = hashStringHex(
      `${r1a.width}|${r1a.height}|${b1.width}|${b1.height}`,
    );

    measured = true;

    const repeatPairs: Array<[number, number]> = [
      [r1a.width, r1b.width],
      [r1a.height, r1b.height],
      [r1a.left, r1b.left],
      [r1a.top, r1b.top],
    ];
    for (const [a, b] of repeatPairs) {
      const delta = Math.abs(a - b);
      if (delta > 0) {
        repeatDiffCount += 1;
        if (delta > repeatMaxDelta) repeatMaxDelta = delta;
      }
    }

    const twinPairs: Array<[number, number]> = [
      [r1a.width, r2.width],
      [r1a.height, r2.height],
      [b1.width, b2.width],
      [b1.height, b2.height],
    ];
    for (const [a, b] of twinPairs) {
      const delta = Math.abs(a - b);
      // Допуск: абсолютний 1e-4 CSS px або відносний 1e-6 (float32 layout).
      const tolerance = Math.max(1e-4, Math.max(Math.abs(a), Math.abs(b)) * 1e-6);
      if (delta > tolerance) {
        twinDiffCount += 1;
        if (delta > twinMaxDelta) twinMaxDelta = delta;
      }
    }
  } catch {
    // ignore
  } finally {
    container.remove();
  }

  return {
    detectedFonts,
    windowsFonts,
    macosFonts,
    linuxFonts,
    totalTested: allFonts.length,
    clientRects: {
      measured,
      hash,
      repeatDiffCount,
      repeatMaxDelta,
      twinDiffCount,
      twinMaxDelta,
      sampleRect,
    },
  };
}

async function collectVoices(): Promise<OsEnvProbeData["voices"]> {
  if (
    typeof window === "undefined" ||
    typeof window.speechSynthesis === "undefined" ||
    typeof window.speechSynthesis.getVoices !== "function"
  ) {
    return {
      supported: false,
      total: 0,
      localCount: 0,
      sampleNames: [],
      windowsMatches: [],
      appleMatches: [],
      linuxMatches: [],
    };
  }

  // Список голосів довантажується асинхронно (19 → 199, 0 → 180).
  // Чекаємо подальші voiceschanged, доки кількість не стабілізується
  // на 400 мс, але не довше 2500 мс.
  const synth = window.speechSynthesis;
  let list = synth.getVoices();
  let loaded = true;
  {
    const result = await new Promise<{ voices: SpeechSynthesisVoice[]; stable: boolean }>(
      (resolve) => {
        let done = false;
        let stableTimer: ReturnType<typeof setTimeout> | null = null;
        const finish = (stable: boolean) => {
          if (done) return;
          done = true;
          if (stableTimer) clearTimeout(stableTimer);
          clearTimeout(hardTimer);
          synth.removeEventListener("voiceschanged", onChanged);
          resolve({ voices: synth.getVoices(), stable });
        };
        const armStable = () => {
          if (stableTimer) clearTimeout(stableTimer);
          stableTimer = setTimeout(() => {
            if (synth.getVoices().length > 0) finish(true);
          }, 400);
        };
        const onChanged = () => armStable();
        synth.addEventListener("voiceschanged", onChanged);
        const hardTimer = setTimeout(
          () => finish(synth.getVoices().length > 0),
          2500,
        );
        armStable();
      },
    );
    list = result.voices;
    loaded = result.stable;
  }

  const windowsMatches: string[] = [];
  const appleMatches: string[] = [];
  const linuxMatches: string[] = [];
  let localCount = 0;

  for (const voice of list) {
    if (voice.localService) localCount += 1;
    const id = `${voice.name} ${voice.voiceURI}`.toLowerCase();
    if (id.includes("microsoft")) {
      windowsMatches.push(voice.name);
    } else if (
      id.includes("com.apple.") ||
      /\b(samantha|alex|fred|victoria|karen|moira|tessa|milena|lesya|albert)\b/i.test(
        voice.name,
      )
    ) {
      appleMatches.push(voice.name);
    } else if (
      id.includes("espeak") ||
      id.includes("festival") ||
      id.includes("speech dispatcher")
    ) {
      linuxMatches.push(voice.name);
    }
  }

  return {
    supported: true,
    loaded,
    total: list.length,
    localCount,
    sampleNames: list.slice(0, 6).map((v) => v.name),
    windowsMatches,
    appleMatches,
    linuxMatches,
  };
}

function collectJsEngine(): OsEnvProbeData["jsEngine"] {
  const mathSamples = {
    acos: Math.acos(0.12312423423423424),
    acosh: Math.acosh(1e308),
    sinh: Math.sinh(1),
    tan: Math.tan(-1e300),
    expm1: Math.expm1(1),
    cbrt: Math.cbrt(100),
    log1p: Math.log1p(10),
  };

  const mathHash = hashStringHex(Object.values(mathSamples).join("|"));
  const evalToStringLength = eval.toString().length;

  let stack = "";
  try {
    throw new Error("engine_probe");
  } catch (e) {
    stack = e instanceof Error ? (e.stack ?? "") : "";
  }

  const errorStackStyle: OsEnvProbeData["jsEngine"]["errorStackStyle"] =
    /\n\s+at\s+/.test(stack)
      ? "v8"
      : stack.includes("@")
        ? "at_symbol"
        : "other";

  let detectedEngine: OsEnvProbeData["jsEngine"]["detectedEngine"] = "unknown";
  if (errorStackStyle === "v8" && evalToStringLength === 33) {
    detectedEngine = "v8";
  } else if (errorStackStyle === "at_symbol") {
    const isMoz =
      typeof CSS !== "undefined" &&
      typeof CSS.supports === "function" &&
      CSS.supports("-moz-appearance", "none");
    detectedEngine = isMoz || evalToStringLength === 37 ? "spidermonkey" : "other";
  }

  let nullPropertyError: string | null = null;
  try {
    void (null as unknown as { usdfsh: unknown }).usdfsh;
  } catch (e) {
    nullPropertyError = String(e);
  }

  let hasToSource = false;
  try {
    throw "xyz";
  } catch (e) {
    try {
      const candidate = e as { toSource?: () => string };
      if (typeof candidate.toSource === "function") {
        candidate.toSource();
        hasToSource = true;
      }
    } catch {
      hasToSource = false;
    }
  }

  return {
    detectedEngine,
    evalToStringLength,
    errorStackStyle,
    mathHash,
    mathSamples,
    nullPropertyError,
    hasToSource,
  };
}

async function collectMediaDevices(): Promise<OsEnvProbeData["mediaDevices"]> {
  if (
    typeof navigator === "undefined" ||
    !navigator.mediaDevices ||
    typeof navigator.mediaDevices.enumerateDevices !== "function"
  ) {
    return {
      supported: false,
      audioInput: 0,
      videoInput: 0,
      audioOutput: 0,
      total: 0,
      error: "navigator.mediaDevices.enumerateDevices недоступний.",
    };
  }

  try {
    const devices = await Promise.race([
      navigator.mediaDevices.enumerateDevices(),
      new Promise<MediaDeviceInfo[]>((resolve) =>
        setTimeout(() => resolve([]), 1500),
      ),
    ]);

    let audioInput = 0;
    let videoInput = 0;
    let audioOutput = 0;
    for (const d of devices) {
      if (d.kind === "audioinput") audioInput += 1;
      else if (d.kind === "videoinput") videoInput += 1;
      else if (d.kind === "audiooutput") audioOutput += 1;
    }

    return {
      supported: true,
      audioInput,
      videoInput,
      audioOutput,
      total: devices.length,
    };
  } catch (error) {
    return {
      supported: false,
      audioInput: 0,
      videoInput: 0,
      audioOutput: 0,
      total: 0,
      error: error instanceof Error ? error.message : "MediaDevices error",
    };
  }
}

function matchMediaQuery(query: string): boolean {
  try {
    return typeof window !== "undefined" && window.matchMedia(query).matches;
  } catch {
    return false;
  }
}

function collectCssMedia(): OsEnvProbeData["cssMedia"] {
  return {
    pointer: matchMediaQuery("(pointer: fine)")
      ? "fine"
      : matchMediaQuery("(pointer: coarse)")
        ? "coarse"
        : "none",
    anyPointer: matchMediaQuery("(any-pointer: fine)")
      ? "fine"
      : matchMediaQuery("(any-pointer: coarse)")
        ? "coarse"
        : "none",
    hover: matchMediaQuery("(hover: hover)") ? "hover" : "none",
    anyHover: matchMediaQuery("(any-hover: hover)") ? "hover" : "none",
    colorGamut: matchMediaQuery("(color-gamut: rec2020)")
      ? "rec2020"
      : matchMediaQuery("(color-gamut: p3)")
        ? "p3"
        : matchMediaQuery("(color-gamut: srgb)")
          ? "srgb"
          : "none",
    prefersColorScheme: matchMediaQuery("(prefers-color-scheme: dark)")
      ? "dark"
      : matchMediaQuery("(prefers-color-scheme: light)")
        ? "light"
        : "no-preference",
    forcedColors: matchMediaQuery("(forced-colors: active)") ? "active" : "none",
  };
}

async function collectOsEnvProbe(): Promise<OsEnvProbeData> {
  const nav = navigator as NavigatorWithHardware;
  const [voices, mediaDevices] = await Promise.all([
    collectVoices(),
    collectMediaDevices(),
  ]);

  return {
    voices,
    screen: {
      width: window.screen?.width ?? 0,
      height: window.screen?.height ?? 0,
      availWidth: window.screen?.availWidth ?? 0,
      availHeight: window.screen?.availHeight ?? 0,
      colorDepth: window.screen?.colorDepth ?? 0,
      pixelDepth: window.screen?.pixelDepth ?? 0,
      innerWidth: window.innerWidth ?? 0,
      innerHeight: window.innerHeight ?? 0,
      outerWidth: window.outerWidth ?? 0,
      outerHeight: window.outerHeight ?? 0,
      devicePixelRatio: window.devicePixelRatio ?? 1,
      documentHidden: document.visibilityState === "hidden",
    },
    jsEngine: collectJsEngine(),
    hardware: {
      hardwareConcurrency:
        typeof nav.hardwareConcurrency === "number"
          ? nav.hardwareConcurrency
          : null,
      deviceMemory:
        typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
      maxTouchPoints:
        typeof nav.maxTouchPoints === "number" ? nav.maxTouchPoints : 0,
    },
    mediaDevices,
    cssMedia: collectCssMedia(),
  };
}

function safeCheck(check: () => boolean): boolean {
  try {
    return check();
  } catch {
    return false;
  }
}

function collectPlatformEstimateProbe(): PlatformEstimateProbeData {
  const isV8Engine = (() => {
    try {
      const x = ([] as unknown[]).constructor;
      try {
        (-1).toFixed(-1);
        return false;
      } catch (err) {
        const msgLen = err instanceof Error ? err.message.length : 0;
        const ctorLen = String(x).split(x.name).join("").length;
        return msgLen + ctorLen === 80;
      }
    } catch {
      return false;
    }
  })();

  const isBlink =
    isV8Engine ||
    (typeof navigator !== "undefined" &&
      ("userAgentData" in navigator || /Chrome\//.test(navigator.userAgent)) &&
      !safeCheck(() => typeof CSS !== "undefined" && CSS.supports("-moz-appearance", "none")));

  const win = typeof window !== "undefined" ? (window as unknown as Record<string, unknown>) : {};
  const nav = typeof navigator !== "undefined" ? (navigator as unknown as Record<string, unknown>) : {};

  const featureFlagsList = [
    safeCheck(() => "chrome" in win),
    safeCheck(() => nav.serial !== undefined),
    safeCheck(() => typeof Element !== "undefined" && Boolean(Element.prototype.attachShadow)),
    safeCheck(() => typeof win.caches !== "undefined"),
    safeCheck(() => typeof WebAssembly !== "undefined" && typeof WebAssembly.instantiate === "function"),
    safeCheck(() => "Buffer" in win),
    safeCheck(() => "showModalDialog" in win),
    safeCheck(() => "mozGetUserMedia" in nav),
    safeCheck(() => typeof win.USB === "function"),
    safeCheck(() => typeof win.BrowserCaptureMediaStreamTrack === "function"),
    safeCheck(() => typeof win.PaymentRequestUpdateEvent === "function"),
    safeCheck(() => typeof win.PressureObserver === "function"),
    safeCheck(
      () =>
        typeof navigator !== "undefined" &&
        typeof navigator.mediaDevices !== "undefined" &&
        typeof (navigator.mediaDevices as unknown as { selectAudioOutput?: unknown }).selectAudioOutput === "function",
    ),
    safeCheck(() => "BarcodeDetector" in win),
    safeCheck(() => "getBattery" in nav),
    safeCheck(() => "DevicePosture" in win),
    safeCheck(() => "documentPictureInPicture" in win),
    safeCheck(() => "EyeDropper" in win),
    safeCheck(() => "EditContext" in win),
    safeCheck(() => "FencedFrameConfig" in win),
    safeCheck(() => "Sanitizer" in win),
    safeCheck(() => "OTPCredential" in win),
    safeCheck(() => "sumPrecise" in Math),
  ];
  const featuresBitmask = featureFlagsList.map((v) => (v ? "1" : "0")).join("");

  const hasBarcodeDetector = safeCheck(() => "BarcodeDetector" in win);
  const hasDownlinkMax = safeCheck(
    () =>
      "downlinkMax" in
      (((win.NetworkInformation as { prototype?: object } | undefined)?.prototype) ?? {}),
  );
  const hasContentIndex = safeCheck(() => "ContentIndex" in win);
  const hasContactsManager = safeCheck(() => "ContactsManager" in win);
  const hasEyeDropper = safeCheck(() => "EyeDropper" in win);
  const hasFileSystemWritable = safeCheck(() => "FileSystemWritableFileStream" in win);
  const hasHid = safeCheck(() => "HID" in win && "HIDDevice" in win);
  const hasSerial = safeCheck(() => "SerialPort" in win && "Serial" in win);
  const hasSharedWorker = safeCheck(() => "SharedWorker" in win);
  // Дотик визначаємо за фактичним об'єктом вікна та navigator.maxTouchPoints,
  // а не за конструктором Window.
  const hasTouch = safeCheck(
    () =>
      ("ontouchstart" in window && "TouchEvent" in win) ||
      (typeof navigator !== "undefined" && navigator.maxTouchPoints > 0),
  );
  const hasAppBadge = safeCheck(() => typeof Navigator !== "undefined" && "setAppBadge" in Navigator.prototype);

  const flags: PlatformEstimateProbeData["flags"] = {
    barcodeDetector: hasBarcodeDetector,
    contentIndex: hasContentIndex,
    contactsManager: hasContactsManager,
    downlinkMax: hasDownlinkMax,
    eyeDropper: hasEyeDropper,
    fileSystemWritable: hasFileSystemWritable,
    hid: hasHid,
    serial: hasSerial,
    sharedWorker: hasSharedWorker,
    touch: hasTouch,
    appBadge: hasAppBadge,
    windowBuffer: safeCheck(() => "Buffer" in win),
    mozPrefixed: safeCheck(() => "mozGetUserMedia" in nav),
  };

  const secure = typeof window !== "undefined" ? Boolean(window.isSecureContext) : false;

  if (!isBlink) {
    return {
      isBlink: false,
      isSecureContext: secure,
      scores: {},
      estimatedOs: null,
      highestScore: null,
      featuresBitmask,
      flags,
    };
  }

  // Версійні умови для Chrome 80–95 прибрано: цільове вікно — Chrome 149+,
  // де всі ці API гарантовано присутні. Безумовні true, що лише додавали бал
  // кільком ОС одночасно, теж прибрано.
  const hasFeature = (_gate: boolean, condition: boolean): boolean[] => [condition];
  const v80 = true;
  const v81 = true;
  const v84 = true;
  const v86 = true;
  const v88 = true;
  const v89 = true;
  const v95 = true;

  const estimate: Record<string, boolean[]> = {
    android: [
      ...hasFeature(v88, hasBarcodeDetector),
      ...hasFeature(v84, hasContentIndex),
      ...hasFeature(v80, hasContactsManager),
      hasDownlinkMax,
      ...hasFeature(v95, !hasEyeDropper),
      ...hasFeature(v86, !hasFileSystemWritable),
      ...hasFeature(v89, !hasHid),
      ...hasFeature(v89, !hasSerial),
      !hasSharedWorker,
      hasTouch,
      ...hasFeature(v81, !hasAppBadge),
    ],
    chromeos: [
      ...hasFeature(v88, hasBarcodeDetector),
      ...hasFeature(v84, !hasContentIndex),
      ...hasFeature(v80, !hasContactsManager),
      hasDownlinkMax,
      ...hasFeature(v95, hasEyeDropper),
      ...hasFeature(v86, hasFileSystemWritable),
      ...hasFeature(v89, hasHid),
      ...hasFeature(v89, hasSerial),
      hasSharedWorker,
      ...hasFeature(v81, !hasAppBadge),
    ],
    windows: [
      ...hasFeature(v88, !hasBarcodeDetector),
      ...hasFeature(v84, !hasContentIndex),
      ...hasFeature(v80, !hasContactsManager),
      !hasDownlinkMax,
      ...hasFeature(v95, hasEyeDropper),
      ...hasFeature(v86, hasFileSystemWritable),
      ...hasFeature(v89, hasHid),
      ...hasFeature(v89, hasSerial),
      hasSharedWorker,
      ...hasFeature(v81, hasAppBadge),
    ],
    macos: [
      ...hasFeature(v88, hasBarcodeDetector),
      ...hasFeature(v84, !hasContentIndex),
      ...hasFeature(v80, !hasContactsManager),
      !hasDownlinkMax,
      ...hasFeature(v95, hasEyeDropper),
      ...hasFeature(v86, hasFileSystemWritable),
      ...hasFeature(v89, hasHid),
      ...hasFeature(v89, hasSerial),
      hasSharedWorker,
      !hasTouch,
      ...hasFeature(v81, hasAppBadge),
    ],
    linux: [
      ...hasFeature(v88, !hasBarcodeDetector),
      ...hasFeature(v84, !hasContentIndex),
      ...hasFeature(v80, !hasContactsManager),
      !hasDownlinkMax,
      ...hasFeature(v95, hasEyeDropper),
      ...hasFeature(v86, hasFileSystemWritable),
      ...hasFeature(v89, hasHid),
      ...hasFeature(v89, hasSerial),
      hasSharedWorker,
      ...hasFeature(v81, !hasAppBadge),
    ],
  };

  const scores: Record<string, number> = {};
  let estimatedOs: string | null = null;
  let highestScore = -1;

  for (const [osName, checksList] of Object.entries(estimate)) {
    const score =
      checksList.length > 0
        ? Number((checksList.filter(Boolean).length / checksList.length).toFixed(2))
        : 0;
    scores[osName] = score;
    if (score > highestScore) {
      highestScore = score;
      estimatedOs = osName;
    }
  }
  // Нічия між кількома ОС — результат невизначений (а не «перша в списку»).
  const tied = Object.values(scores).filter((v) => v === highestScore).length;
  if (tied > 1) {
    estimatedOs = null;
  }

  return {
    isBlink: true,
    isSecureContext: secure,
    scores,
    estimatedOs,
    highestScore: highestScore >= 0 ? highestScore : null,
    featuresBitmask,
    flags,
  };
}

const AUDIO_CODECS = [
  'audio/mp4; codecs="mp4a.40.2"',
  "audio/mpeg;",
  'audio/webm; codecs="vorbis"',
  'audio/ogg; codecs="vorbis"',
  'audio/wav; codecs="1"',
  'audio/ogg; codecs="speex"',
  'audio/ogg; codecs="flac"',
  'audio/3gpp; codecs="samr"',
];

const VIDEO_CODECS = [
  'video/mp4; codecs="avc1.42E01E, mp4a.40.2"',
  'video/mp4; codecs="avc1.42E01E"',
  'video/mp4; codecs="avc1.58A01E"',
  'video/mp4; codecs="avc1.4D401E"',
  'video/mp4; codecs="avc1.64001E"',
  'video/mp4; codecs="mp4v.20.8"',
  'video/mp4; codecs="mp4v.20.240"',
  'video/webm; codecs="vp8"',
  'video/ogg; codecs="theora"',
  'video/ogg; codecs="dirac"',
  'video/3gpp; codecs="mp4v.20.8"',
  'video/x-matroska; codecs="theora"',
];

function collectMediaCodecsProbe(): MediaCodecsProbeData {
  const audioCanPlay: Record<string, string | null> = {};
  const videoCanPlay: Record<string, string | null> = {};

  try {
    const audioEl = document.createElement("audio");
    for (const codec of AUDIO_CODECS) {
      try {
        audioCanPlay[codec] = audioEl.canPlayType(codec) || null;
      } catch {
        audioCanPlay[codec] = null;
      }
    }
  } catch {
    for (const codec of AUDIO_CODECS) audioCanPlay[codec] = null;
  }

  try {
    const videoEl = document.createElement("video");
    for (const codec of VIDEO_CODECS) {
      try {
        videoCanPlay[codec] = videoEl.canPlayType(codec) || null;
      } catch {
        videoCanPlay[codec] = null;
      }
    }
  } catch {
    for (const codec of VIDEO_CODECS) videoCanPlay[codec] = null;
  }

  const hasMediaSource =
    typeof window !== "undefined" && typeof window.MediaSource !== "undefined";
  const audioMs: Record<string, boolean | null> = {};
  const videoMs: Record<string, boolean | null> = {};

  const msSupported =
    hasMediaSource && typeof window.MediaSource.isTypeSupported === "function";
  for (const codec of AUDIO_CODECS) {
    try {
      audioMs[codec] = msSupported ? window.MediaSource.isTypeSupported(codec) : null;
    } catch {
      audioMs[codec] = null;
    }
  }
  for (const codec of VIDEO_CODECS) {
    try {
      videoMs[codec] = msSupported ? window.MediaSource.isTypeSupported(codec) : null;
    } catch {
      videoMs[codec] = null;
    }
  }

  let rtcAudioCapabilitiesHash: string | null = null;
  let rtcVideoCapabilitiesHash: string | null = null;
  let rtcAudioCodecCount: number | null = null;
  let rtcVideoCodecCount: number | null = null;

  try {
    if (
      typeof RTCRtpReceiver !== "undefined" &&
      typeof RTCRtpReceiver.getCapabilities === "function"
    ) {
      const audioCaps = RTCRtpReceiver.getCapabilities("audio");
      const videoCaps = RTCRtpReceiver.getCapabilities("video");
      if (audioCaps) {
        rtcAudioCapabilitiesHash = hashStringHex(JSON.stringify(audioCaps));
        rtcAudioCodecCount = Array.isArray(audioCaps.codecs)
          ? audioCaps.codecs.length
          : 0;
      }
      if (videoCaps) {
        rtcVideoCapabilitiesHash = hashStringHex(JSON.stringify(videoCaps));
        rtcVideoCodecCount = Array.isArray(videoCaps.codecs)
          ? videoCaps.codecs.length
          : 0;
      }
    }
  } catch {
    // ignore
  }

  const h264Codec = 'video/mp4; codecs="avc1.42E01E"';
  const aacCodec = 'audio/mp4; codecs="mp4a.40.2"';
  const vp8Codec = 'video/webm; codecs="vp8"';

  return {
    hasMediaSource,
    audioCanPlayTypeHash: hashStringHex(JSON.stringify(audioCanPlay)),
    videoCanPlayTypeHash: hashStringHex(JSON.stringify(videoCanPlay)),
    audioMediaSourceHash: hashStringHex(JSON.stringify(audioMs)),
    videoMediaSourceHash: hashStringHex(JSON.stringify(videoMs)),
    rtcAudioCapabilitiesHash,
    rtcVideoCapabilitiesHash,
    supportsH264: Boolean(videoCanPlay[h264Codec] || videoMs[h264Codec]),
    supportsAac: Boolean(audioCanPlay[aacCodec] || audioMs[aacCodec]),
    supportsVp8: Boolean(videoCanPlay[vp8Codec] || videoMs[vp8Codec]),
    rtcVideoCodecCount,
    rtcAudioCodecCount,
  };
}

const SVG_EMOJIS = [
  [128512],
  [9786],
  [129333, 8205, 9794, 65039],
  [9832],
  [9784],
  [9895],
  [8265],
  [8505],
  [127987, 65039, 8205, 9895, 65039],
  [129394],
  [9785],
  [9760],
  [129489, 8205, 129456],
  [129487, 8205, 9794, 65039],
  [9975],
  [129489, 8205, 129309, 8205, 129489],
  [9752],
  [9968],
  [9961],
  [9972],
  [9992],
  [9201],
  [9928],
  [9730],
  [9969],
  [9731],
  [9732],
  [9976],
  [9823],
  [9937],
].map((codePoints) => String.fromCodePoint(...codePoints));

const SVG_EMOJI_FONT_STACK =
  "'Segoe UI Emoji', 'Apple Color Emoji', 'Noto Color Emoji', 'Segoe Fluent Icons', 'Helvetica Neue', 'Ubuntu', 'DejaVu Sans', sans-serif";

function collectSvgMetricsProbe(): SvgMetricsProbeData {
  if (typeof document === "undefined" || !document.body) {
    return {
      supported: false,
      bBoxSum: null,
      extentOfCharSum: null,
      subStringLength: null,
      computedTextLength: null,
      uniqueLengthCount: 0,
      svgHash: null,
      shiftSvgPassed: null,
      repeatDiff: 0,
      error: "Document body unavailable",
    };
  }

  const host = document.createElement("div");
  host.setAttribute("aria-hidden", "true");
  host.style.cssText =
    "position:absolute;left:-9999px;top:0;visibility:hidden;pointer-events:none;";

  try {
    const svgNs = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNs, "svg");
    const g = document.createElementNS(svgNs, "g");
    const textEls: SVGTextElement[] = [];

    for (const emoji of SVG_EMOJIS) {
      const text = document.createElementNS(svgNs, "text");
      text.setAttribute("x", "32");
      text.setAttribute("y", "32");
      text.style.fontFamily = SVG_EMOJI_FONT_STACK;
      text.style.fontSize = "200px";
      text.textContent = emoji;
      g.appendChild(text);
      textEls.push(text);
    }

    svg.appendChild(g);
    host.appendChild(svg);
    document.body.appendChild(host);

    const b1 = g.getBBox();
    const b2 = g.getBBox();
    let repeatDiff = 0;
    if (
      Math.abs(b1.x - b2.x) > 1e-6 ||
      Math.abs(b1.y - b2.y) > 1e-6 ||
      Math.abs(b1.width - b2.width) > 1e-6 ||
      Math.abs(b1.height - b2.height) > 1e-6
    ) {
      repeatDiff += 1;
    }

    const bBoxSum = Number(
      (
        Math.abs(b1.x) +
        Math.abs(b1.y) +
        Math.abs(b1.width) +
        Math.abs(b1.height)
      ).toFixed(6),
    );

    const pattern = new Set<string>();
    const rawLengths: string[] = [];
    for (const el of textEls) {
      const lenStr = String(el.getComputedTextLength());
      rawLengths.push(lenStr);
      pattern.add(lenStr);
    }

    const firstEl = textEls[0];
    let extentOfCharSum: number | null = null;
    try {
      const extRect = firstEl.getExtentOfChar(0);
      extentOfCharSum = Number(
        (
          Math.abs(extRect.x) +
          Math.abs(extRect.y) +
          Math.abs(extRect.width) +
          Math.abs(extRect.height)
        ).toFixed(6),
      );
    } catch {
      extentOfCharSum = null;
    }

    let subStringLength: number | null = null;
    try {
      subStringLength = Number(
        firstEl
          .getSubStringLength(0, Math.min(1, firstEl.getNumberOfChars()))
          .toFixed(6),
      );
    } catch {
      subStringLength = null;
    }

    const initial = firstEl.getComputedTextLength();
    firstEl.style.transform = "scale(1.000999)";
    const shifted = firstEl.getComputedTextLength();
    firstEl.style.transform = "";
    const unshifted = firstEl.getComputedTextLength();

    const shiftSvgPassed =
      Math.abs(initial - shifted - (unshifted - shifted)) < 1e-6;

    const svgHash = hashStringHex(
      `${bBoxSum}|${extentOfCharSum}|${subStringLength}|${rawLengths.join(",")}`,
    );

    return {
      supported: true,
      bBoxSum,
      extentOfCharSum,
      subStringLength,
      computedTextLength: Number(initial.toFixed(6)),
      uniqueLengthCount: pattern.size,
      svgHash,
      shiftSvgPassed,
      repeatDiff,
    };
  } catch (error) {
    return {
      supported: false,
      bBoxSum: null,
      extentOfCharSum: null,
      subStringLength: null,
      computedTextLength: null,
      uniqueLengthCount: 0,
      svgHash: null,
      shiftSvgPassed: null,
      repeatDiff: 0,
      error: error instanceof Error ? error.message : "SVG metrics error",
    };
  } finally {
    try {
      host.remove();
    } catch {
      // ignore
    }
  }
}

const CSS_SYSTEM_COLORS = [
  "ActiveBorder",
  "ActiveCaption",
  "ActiveText",
  "AppWorkspace",
  "Background",
  "ButtonBorder",
  "ButtonFace",
  "ButtonHighlight",
  "ButtonShadow",
  "ButtonText",
  "Canvas",
  "CanvasText",
  "CaptionText",
  "Field",
  "FieldText",
  "GrayText",
  "Highlight",
  "HighlightText",
  "InactiveBorder",
  "InactiveCaption",
  "InactiveCaptionText",
  "InfoBackground",
  "InfoText",
  "LinkText",
  "Mark",
  "MarkText",
  "Menu",
  "MenuText",
  "Scrollbar",
  "ThreeDDarkShadow",
  "ThreeDFace",
  "ThreeDHighlight",
  "ThreeDLightShadow",
  "ThreeDShadow",
  "VisitedText",
  "Window",
  "WindowFrame",
  "WindowText",
];

const CSS_SYSTEM_FONTS = [
  "caption",
  "icon",
  "menu",
  "message-box",
  "small-caption",
  "status-bar",
];

function collectCssSystemStylesProbe(): CssSystemStylesProbeData {
  if (typeof document === "undefined" || !document.body) {
    return {
      supported: false,
      colorsCount: 0,
      colorsHash: null,
      fontsHash: null,
      systemFonts: {},
      inferredOsFromFonts: "unknown",
    };
  }

  const el = document.createElement("div");
  el.setAttribute("aria-hidden", "true");
  el.style.cssText =
    "position:absolute;left:-9999px;top:0;visibility:hidden;pointer-events:none;";

  try {
    document.body.appendChild(el);
    el.style.setProperty("color-scheme", "light", "important");

    const colorPairs: string[] = [];
    for (const colorName of CSS_SYSTEM_COLORS) {
      el.style.setProperty("background-color", colorName, "important");
      const val = getComputedStyle(el).backgroundColor;
      colorPairs.push(`${colorName}:${val}`);
    }
    el.style.removeProperty("background-color");

    const systemFonts: Record<string, string> = {};
    for (const fontName of CSS_SYSTEM_FONTS) {
      el.style.setProperty("font", fontName, "important");
      const computed = getComputedStyle(el);
      systemFonts[fontName] = `${computed.fontSize} ${computed.fontFamily}`;
    }

    const joinedFonts = Object.values(systemFonts).join(" ").toLowerCase();
    let inferredOsFromFonts: CssSystemStylesProbeData["inferredOsFromFonts"] =
      "unknown";
    if (
      /segoe ui|ms shell dlg|tahoma|microsoft sans serif/.test(joinedFonts)
    ) {
      inferredOsFromFonts = "windows";
    } else if (
      /-apple-system|blinkmacsystemfont|sf pro|lucida grande|helvetica neue/.test(
        joinedFonts,
      )
    ) {
      inferredOsFromFonts = "macos";
    } else if (
      /ubuntu|dejavu|liberation|cantarell|noto sans|nimbus/.test(joinedFonts)
    ) {
      inferredOsFromFonts = "linux";
    }

    return {
      supported: true,
      colorsCount: colorPairs.length,
      colorsHash: hashStringHex(colorPairs.join("|")),
      fontsHash: hashStringHex(JSON.stringify(systemFonts)),
      systemFonts,
      inferredOsFromFonts,
    };
  } catch {
    return {
      supported: false,
      colorsCount: 0,
      colorsHash: null,
      fontsHash: null,
      systemFonts: {},
      inferredOsFromFonts: "unknown",
    };
  } finally {
    try {
      el.remove();
    } catch {
      // ignore
    }
  }
}

const SAMPLE_KEY_CODES = [
  "KeyQ",
  "KeyW",
  "KeyY",
  "KeyZ",
  "KeyA",
  "KeyM",
  "Semicolon",
  "BracketLeft",
];

async function collectKeyboardLayoutProbe(): Promise<KeyboardLayoutProbeData> {
  const nav =
    typeof navigator !== "undefined"
      ? (navigator as NavigatorWithHardware)
      : undefined;

  if (
    !nav ||
    !("keyboard" in nav) ||
    !nav.keyboard ||
    typeof nav.keyboard.getLayoutMap !== "function"
  ) {
    return {
      supported: false,
      layoutSize: null,
      layoutHash: null,
      layoutType: null,
      sampleKeys: {},
    };
  }

  try {
    const layoutMap = await Promise.race([
      nav.keyboard.getLayoutMap(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
    ]);

    if (!layoutMap) {
      return {
        supported: false,
        layoutSize: null,
        layoutHash: null,
        layoutType: null,
        sampleKeys: {},
        error: "keyboard.getLayoutMap timeout",
      };
    }

    const entries = Array.from(layoutMap.entries()).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    const layoutHash = hashStringHex(
      entries.map(([k, v]) => `${k},${v}`).join(" "),
    );

    const sampleKeys: Record<string, string> = {};
    for (const code of SAMPLE_KEY_CODES) {
      const ch = layoutMap.get(code);
      if (typeof ch === "string") {
        sampleKeys[code] = ch;
      }
    }

    const q = (sampleKeys.KeyQ ?? "").toLowerCase();
    const w = (sampleKeys.KeyW ?? "").toLowerCase();
    const y = (sampleKeys.KeyY ?? "").toLowerCase();
    const z = (sampleKeys.KeyZ ?? "").toLowerCase();
    const a = (sampleKeys.KeyA ?? "").toLowerCase();

    let layoutType: KeyboardLayoutProbeData["layoutType"] = "Other";
    if (/[а-яіїєґ]/i.test(`${q}${w}${a}`)) {
      layoutType = "Cyrillic";
    } else if (q === "q" && w === "w" && y === "y" && z === "z") {
      layoutType = "QWERTY";
    } else if (q === "q" && y === "z" && z === "y") {
      layoutType = "QWERTZ";
    } else if (q === "a" && w === "z" && a === "q") {
      layoutType = "AZERTY";
    }

    return {
      supported: true,
      layoutSize: layoutMap.size,
      layoutHash,
      layoutType,
      sampleKeys,
    };
  } catch (error) {
    return {
      supported: false,
      layoutSize: null,
      layoutHash: null,
      layoutType: null,
      sampleKeys: {},
      error: error instanceof Error ? error.message : "keyboard layout error",
    };
  }
}

async function collectResistanceProbe(): Promise<ResistanceProbeData> {
  // Точність таймера вимірюємо як мінімальний ненульовий крок
  // performance.now(). Останні цифри Date.now() RFP не ідентифікують.
  const timerLastDigits: string[] = [];
  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  let minStep = Number.POSITIVE_INFINITY;
  if (typeof performance !== "undefined") {
    let prev = performance.now();
    const deadline = prev + 60;
    let samples = 0;
    while (samples < 200000) {
      const now = performance.now();
      samples += 1;
      if (now !== prev) {
        const step = now - prev;
        if (step > 0 && step < minStep) minStep = step;
        prev = now;
      }
      if (now >= deadline) break;
    }
  }
  for (let ms = 0; ms <= 9; ms += 1) {
    await new Promise<void>((resolve) => setTimeout(resolve, ms));
    timerLastDigits.push(String(Date.now()).slice(-1));
  }

  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const timerElapsedMs = Math.max(0, Math.round(t1 - t0));
  const timerResolutionMs = Number.isFinite(minStep) ? Number(minStep.toFixed(4)) : null;
  // RFP у Firefox ≈ 16.67 мс; штатно 0.005–1 мс.
  const timerPrecisionReduced = timerResolutionMs !== null && timerResolutionMs >= 15;

  const isGecko = safeCheck(
    () =>
      typeof CSS !== "undefined" &&
      typeof CSS.supports === "function" &&
      CSS.supports("-moz-appearance", "none"),
  );
  // Знижена точність таймера в Gecko — штатний privacy.resistFingerprinting.
  const privacyBrowser: ResistanceProbeData["privacyBrowser"] =
    isGecko && timerPrecisionReduced ? "Firefox RFP" : null;

  const detectedExtensions: string[] = [];
  const win =
    typeof window !== "undefined"
      ? (window as unknown as Record<string, unknown>)
      : {};
  const hasGrammarly =
    typeof document !== "undefined" &&
    Boolean(document.body?.hasAttribute("data-gr-ext-installed"));
  const hasMetamask = typeof win.ethereum !== "undefined";
  const hasCouponBirds =
    typeof document !== "undefined" &&
    document.getElementById("coupon-birds-drop-div") !== null;
  const hasDeepL =
    typeof document !== "undefined" &&
    document.querySelector("deepl-input-controller") !== null;
  const hasMonicaAi =
    typeof document !== "undefined" &&
    document.getElementById("monica-content-root") !== null;
  const hasSiderAi =
    typeof document !== "undefined" &&
    document.querySelector("chatgpt-sidebar") !== null;
  const hasRequestly = typeof win.__REQUESTLY__ !== "undefined";
  const hasVeepn =
    typeof document !== "undefined" &&
    Array.from(document.querySelectorAll("*")).some((el) =>
      el.tagName.toLowerCase().startsWith("veepn-"),
    );

  const extChecks: Array<[boolean, string]> = [
    [hasGrammarly, "grammarly"],
    [hasMetamask, "metamask"],
    [hasCouponBirds, "coupon-birds"],
    [hasDeepL, "deepl"],
    [hasMonicaAi, "monica-ai"],
    [hasSiderAi, "sider-ai"],
    [hasRequestly, "requestly"],
    [hasVeepn, "veepn"],
  ];

  const extensionsBitmask = extChecks
    .map(([present, label]) => {
      if (present) detectedExtensions.push(label);
      return present ? "1" : "0";
    })
    .join("");

  return {
    timerPrecisionReduced,
    timerElapsedMs,
    timerLastDigits,
    timerResolutionMs,
    privacyBrowser,
    extensionsBitmask,
    detectedExtensions,
  };
}

// Сцена для порівняння API читання (лише геометрія). Функція самодостатня (без замикань):
// її текст виконується і в Worker. Непрозорий фон — щоб PNG-цикл не змінював
// пікселі через премультиплікацію альфи.
function drawCrossApiScene(ctx: OffscreenCanvasRenderingContext2D | CanvasRenderingContext2D): void {
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, 240, 60);
  ctx.fillStyle = "#1d4ed8";
  ctx.beginPath();
  ctx.arc(30, 30, 18, 0, Math.PI * 2);
  ctx.fill();
  ctx.strokeStyle = "#10b981";
  ctx.lineWidth = 3;
  ctx.beginPath();
  ctx.moveTo(60, 50);
  ctx.bezierCurveTo(100, 5, 160, 55, 230, 10);
  ctx.stroke();
  ctx.strokeStyle = "#f59e0b";
  ctx.lineWidth = 1.5;
  ctx.beginPath();
  ctx.ellipse(150, 30, 40, 14, 0.4, 0, Math.PI * 2);
  ctx.stroke();
  // Без тексту: шрифти в Worker растеризуються інакше (у Firefox — штатно),
  // а краї антиаліасингу дають і криві.
}

function fnv1aHex(data: Uint8ClampedArray): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < data.length; i += 1) {
    h ^= data[i] ?? 0;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

async function collectCanvasCrossApiProbe(): Promise<CanvasCrossApiProbeData> {
  const result: CanvasCrossApiProbeData = { mainHash: null, workerHash: null, roundtripHash: null };
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    // willReadFrequently → програмна растеризація, як і в Worker.
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return result;
    drawCrossApiScene(ctx);
    result.mainHash = fnv1aHex(ctx.getImageData(0, 0, 240, 60).data);

    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("decode"));
      img.src = canvas.toDataURL("image/png");
    });
    const c2 = document.createElement("canvas");
    c2.width = 240;
    c2.height = 60;
    const ctx2 = c2.getContext("2d", { willReadFrequently: true });
    if (ctx2) {
      ctx2.drawImage(img, 0, 0);
      result.roundtripHash = fnv1aHex(ctx2.getImageData(0, 0, 240, 60).data);
    }
  } catch {
    // головний шлях недоступний — порівнювати нічого
  }

  if (typeof Worker === "undefined" || typeof OffscreenCanvas === "undefined") {
    result.workerError = "OffscreenCanvas / Worker недоступні";
    return result;
  }
  const source = `
    const drawCrossApiScene = ${drawCrossApiScene.toString()};
    const fnv1aHex = ${fnv1aHex.toString()};
    try {
      const c = new OffscreenCanvas(240, 60);
      const ctx = c.getContext("2d", { willReadFrequently: true });
      drawCrossApiScene(ctx);
      postMessage({ hash: fnv1aHex(ctx.getImageData(0, 0, 240, 60).data) });
    } catch (e) {
      postMessage({ error: String(e) });
    }`;
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  try {
    const worker = new Worker(url);
    const reply = await new Promise<{ hash?: string; error?: string }>((resolve) => {
      const timer = setTimeout(() => resolve({ error: "timeout" }), 3000);
      worker.onmessage = (e: MessageEvent) => {
        clearTimeout(timer);
        resolve(e.data as { hash?: string; error?: string });
      };
      worker.onerror = (e) => {
        clearTimeout(timer);
        resolve({ error: e.message || "worker error" });
      };
    });
    worker.terminate();
    if (reply.hash) result.workerHash = reply.hash;
    else result.workerError = reply.error ?? "немає відповіді";
  } catch (e) {
    result.workerError = e instanceof Error ? e.message : "worker error";
  } finally {
    URL.revokeObjectURL(url);
  }
  return result;
}

export async function runHardwareProbes(
  onStage?: (stage: string) => void,
): Promise<HardwareSubmission> {
  onStage?.("Збір Canvas, WebGL/WebGPU, Audio, SVG, CSS, Кодеків та ОС...");

  const canvas = collectCanvasProbe();
  const fontsAndRects = await collectFontsAndRectsProbe();
  const platformEstimate = collectPlatformEstimateProbe();
  const mediaCodecs = collectMediaCodecsProbe();
  const svgMetrics = collectSvgMetricsProbe();
  const cssSystemStyles = collectCssSystemStylesProbe();

  const [webgl, audio, osEnv, keyboardLayout] = await Promise.all([
    collectWebGlGpuProbe(),
    collectAudioProbe(),
    collectOsEnvProbe(),
    collectKeyboardLayoutProbe(),
  ]);

  const resistance = await collectResistanceProbe();
  const canvasCrossApi = await collectCanvasCrossApiProbe();

  return {
    canvas,
    canvasCrossApi,
    webgl,
    audio,
    fontsAndRects,
    osEnv,
    platformEstimate,
    mediaCodecs,
    svgMetrics,
    cssSystemStyles,
    keyboardLayout,
    resistance,
  };
}
