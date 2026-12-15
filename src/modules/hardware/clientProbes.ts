"use client";

import type {
  CanvasCrossApiProbeData,
  AudioProbeData,
  CanvasProbeData,
  CssSystemStylesProbeData,
  EmojiProbeData,
  FontsRectsProbeData,
  FormControlsProbeData,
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

interface WebGpuLimitsLike {
  maxTextureDimension2D?: number;
  maxBufferSize?: number;
  maxStorageBufferBindingSize?: number;
  maxBindGroups?: number;
  maxComputeWorkgroupSizeX?: number;
  maxColorAttachments?: number;
  minUniformBufferOffsetAlignment?: number;
}

interface WebGpuBufferLike {
  getMappedRange?: () => ArrayBuffer;
  unmap?: () => void;
  destroy?: () => void;
}

interface WebGpuCommandEncoderLike {
  beginComputePass: () => {
    setPipeline: (p: unknown) => void;
    setBindGroup: (idx: number, bg: unknown) => void;
    dispatchWorkgroups: (x: number) => void;
    end: () => void;
  };
  copyBufferToBuffer: (
    src: WebGpuBufferLike,
    srcOffset: number,
    dst: WebGpuBufferLike,
    dstOffset: number,
    size: number,
  ) => void;
  finish: () => unknown;
}

interface WebGpuDeviceLike {
  createShaderModule: (desc: { code: string }) => unknown;
  createBuffer: (desc: { size: number; usage: number }) => WebGpuBufferLike;
  createComputePipeline: (desc: {
    layout: string;
    compute: { module: unknown; entryPoint: string };
  }) => { getBindGroupLayout: (idx: number) => unknown };
  createBindGroup: (desc: {
    layout: unknown;
    entries: Array<{ binding: number; resource: { buffer: WebGpuBufferLike } }>;
  }) => unknown;
  createCommandEncoder: () => WebGpuCommandEncoderLike;
  queue: { submit: (cmds: unknown[]) => void };
  destroy?: () => void;
}

interface WebGpuAdapterLike {
  info?: WebGpuAdapterInfo;
  isFallbackAdapter?: boolean;
  features?: Iterable<string>;
  limits?: WebGpuLimitsLike;
  requestAdapterInfo?: () => Promise<WebGpuAdapterInfo>;
  requestDevice?: () => Promise<WebGpuDeviceLike | null>;
}

interface ScreenWithAvailPos extends Screen {
  availTop?: number;
  availLeft?: number;
}

interface NavigatorWithHardware extends Navigator {
  deviceMemory?: number;
  keyboard?: {
    getLayoutMap?: () => Promise<Map<string, string>>;
  };
  gpu?: {
    requestAdapter?: () => Promise<WebGpuAdapterLike | null>;
    getPreferredCanvasFormat?: () => string;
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

function computeRobustPixelHashes(pixels: ArrayLike<number>): {
  robustQ16Hash: string | null;
  alphaMaskHash: string | null;
} {
  if (!pixels || pixels.length < 4) {
    return { robustQ16Hash: null, alphaMaskHash: null };
  }
  const q = new Uint8Array(pixels.length);
  const pixelCount = Math.floor(pixels.length / 4);
  const mask = new Uint8Array(pixelCount);
  for (let i = 0; i < pixels.length; i += 1) {
    q[i] = ((pixels[i] ?? 0) + 8) >> 4;
  }
  for (let i = 0; i < pixelCount; i += 1) {
    mask[i] = (pixels[i * 4 + 3] ?? 0) > 0 ? 1 : 0;
  }
  return {
    robustQ16Hash: fnv1aHex(q),
    alphaMaskHash: fnv1aHex(mask),
  };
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
    const { robustQ16Hash, alphaMaskHash } = computeRobustPixelHashes(r1.pixels);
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

    // Blank-space clearRect trap (16x16 must stay RGBA [0,0,0,0])
    let clearRectNoisePixels = 0;
    try {
      const blank = document.createElement("canvas");
      blank.width = 16;
      blank.height = 16;
      const bCtx = blank.getContext("2d", { willReadFrequently: true });
      if (bCtx) {
        bCtx.clearRect(0, 0, 16, 16);
        const bData = bCtx.getImageData(0, 0, 16, 16).data;
        for (let i = 0; i < bData.length; i += 4) {
          if (bData[i] !== 0 || bData[i + 1] !== 0 || bData[i + 2] !== 0 || bData[i + 3] !== 0) {
            clearRectNoisePixels += 1;
          }
        }
      }
    } catch {
      // ignore
    }

    // Known-pixel putImageData -> getImageData trap (no antialiasing/compositing involved)
    let putImageDataDiffPixels = 0;
    let isPointInPathValid: boolean | null = null;
    try {
      const known = document.createElement("canvas");
      known.width = 16;
      known.height = 16;
      const kCtx = known.getContext("2d", { willReadFrequently: true });
      if (kCtx) {
        const img = kCtx.createImageData(16, 16);
        for (let y = 0; y < 16; y += 1) {
          for (let x = 0; x < 16; x += 1) {
            const idx = (y * 16 + x) * 4;
            img.data[idx] = (x * 17 + y * 31) % 256;
            img.data[idx + 1] = (x * 29 + y * 13) % 256;
            img.data[idx + 2] = (x * 7 + y * 43) % 256;
            img.data[idx + 3] = 255;
          }
        }
        kCtx.putImageData(img, 0, 0);
        const out = kCtx.getImageData(0, 0, 16, 16).data;
        for (let i = 0; i < img.data.length; i += 4) {
          if (
            out[i] !== img.data[i] ||
            out[i + 1] !== img.data[i + 1] ||
            out[i + 2] !== img.data[i + 2] ||
            out[i + 3] !== img.data[i + 3]
          ) {
            putImageDataDiffPixels += 1;
          }
        }

        kCtx.beginPath();
        kCtx.rect(10, 10, 20, 20);
        const inside1 = kCtx.isPointInPath(20, 20);
        const outside1 = kCtx.isPointInPath(5, 5);
        const inside2 = kCtx.isPointInPath(20, 20);
        kCtx.beginPath();
        kCtx.arc(50, 50, 25, 0, Math.PI * 2);
        kCtx.arc(50, 50, 10, 0, Math.PI * 2);
        const holeEvenOdd = kCtx.isPointInPath(50, 50, "evenodd");
        const ringEvenOdd = kCtx.isPointInPath(68, 50, "evenodd");
        isPointInPathValid =
          inside1 === true &&
          inside2 === true &&
          outside1 === false &&
          holeEvenOdd === false &&
          ringEvenOdd === true;
      }
    } catch {
      // ignore
    }

    let colorSpace: string | null = null;
    try {
      const p3Canvas = document.createElement("canvas");
      const p3Ctx = p3Canvas.getContext("2d", { colorSpace: "display-p3" }) as
        | (CanvasRenderingContext2D & {
            getContextAttributes?: () => { colorSpace?: string };
          })
        | null;
      colorSpace = p3Ctx?.getContextAttributes?.()?.colorSpace ?? null;
    } catch {
      colorSpace = null;
    }

    let aaBlackRgbNoisePixels = 0;
    let aaGrayChromaNoisePixels = 0;
    let aaGrayMaxChromaDelta = 0;
    try {
      // Trap A: pure #000000 anti-aliased shape on transparent background — R=G=B=0 always
      const blackAa = document.createElement("canvas");
      blackAa.width = 64;
      blackAa.height = 64;
      const baCtx = blackAa.getContext("2d", { willReadFrequently: true });
      if (baCtx) {
        baCtx.clearRect(0, 0, 64, 64);
        baCtx.fillStyle = "#000000";
        baCtx.beginPath();
        baCtx.arc(32, 32, 22, 0, Math.PI * 2);
        baCtx.fill();
        baCtx.strokeStyle = "#000000";
        baCtx.lineWidth = 2.5;
        baCtx.beginPath();
        baCtx.moveTo(6, 56);
        baCtx.bezierCurveTo(20, 8, 44, 56, 58, 12);
        baCtx.stroke();
        const bd = baCtx.getImageData(0, 0, 64, 64).data;
        for (let i = 0; i < bd.length; i += 4) {
          if (bd[i] !== 0 || bd[i + 1] !== 0 || bd[i + 2] !== 0) {
            aaBlackRgbNoisePixels += 1;
          }
        }
      }

      // Trap B: pure grayscale vector AA & gradient — native rasterizers always emit R===G===B
      const grayAa = document.createElement("canvas");
      grayAa.width = 64;
      grayAa.height = 64;
      const gaCtx = grayAa.getContext("2d", { willReadFrequently: true });
      if (gaCtx) {
        gaCtx.fillStyle = "rgb(64, 64, 64)";
        gaCtx.fillRect(0, 0, 64, 64);
        const grad = gaCtx.createRadialGradient(32, 32, 4, 32, 32, 28);
        grad.addColorStop(0, "rgb(220, 220, 220)");
        grad.addColorStop(1, "rgb(40, 40, 40)");
        gaCtx.fillStyle = grad;
        gaCtx.beginPath();
        gaCtx.arc(32, 32, 24, 0, Math.PI * 2);
        gaCtx.fill();
        gaCtx.strokeStyle = "rgb(192, 192, 192)";
        gaCtx.lineWidth = 3;
        gaCtx.beginPath();
        gaCtx.arc(32, 32, 20, 0, Math.PI * 2);
        gaCtx.stroke();
        gaCtx.beginPath();
        gaCtx.moveTo(8, 52);
        gaCtx.bezierCurveTo(26, 6, 40, 58, 56, 18);
        gaCtx.stroke();
        const gd = gaCtx.getImageData(0, 0, 64, 64).data;
        for (let i = 0; i < gd.length; i += 4) {
          const r = gd[i] ?? 0;
          const g = gd[i + 1] ?? 0;
          const b = gd[i + 2] ?? 0;
          if (r !== g || g !== b) {
            aaGrayChromaNoisePixels += 1;
            const delta = Math.max(r, g, b) - Math.min(r, g, b);
            if (delta > aaGrayMaxChromaDelta) aaGrayMaxChromaDelta = delta;
          }
        }
      }
    } catch {
      // ignore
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
      clearRectNoisePixels,
      putImageDataDiffPixels,
      isPointInPathValid,
      colorSpace,
      aaBlackRgbNoisePixels,
      aaGrayChromaNoisePixels,
      aaGrayMaxChromaDelta,
      robustQ16Hash,
      alphaMaskHash,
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

function readUnmaskedFromGl(gl: WebGLRenderingContext | null): {
  vendor: string | null;
  renderer: string | null;
} {
  if (!gl) return { vendor: null, renderer: null };
  try {
    const ext = gl.getExtension("WEBGL_debug_renderer_info");
    if (!ext) return { vendor: null, renderer: null };
    return {
      vendor: String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) ?? "") || null,
      renderer: String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) ?? "") || null,
    };
  } catch {
    return { vendor: null, renderer: null };
  }
}

function renderWebGlSceneOnce(): {
  readPixelsHash: string;
  dataUrlHash: string;
  dataUrl: string;
  pixels: Uint8Array;
  nonEmpty: boolean;
} | null {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 64;
    canvas.height = 64;
    const gl = (canvas.getContext("webgl", { preserveDrawingBuffer: true, antialias: false }) ||
      canvas.getContext("experimental-webgl", { preserveDrawingBuffer: true, antialias: false })) as WebGLRenderingContext | null;
    if (!gl) return null;

    const vsSrc =
      "attribute vec2 aPos; attribute vec3 aCol; varying vec3 vCol; void main(){ gl_Position=vec4(aPos,0.0,1.0); vCol=aCol; }";
    const fsSrc =
      "precision mediump float; varying vec3 vCol; void main(){ gl_FragColor=vec4(vCol,1.0); }";

    const compile = (type: number, src: string) => {
      const sh = gl.createShader(type);
      if (!sh) return null;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    };
    const vs = compile(gl.VERTEX_SHADER, vsSrc);
    const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return null;
    const prog = gl.createProgram();
    if (!prog) return null;
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return null;
    gl.useProgram(prog);

    const data = new Float32Array([
      -0.8, -0.7, 1.0, 0.2, 0.1,
       0.8, -0.6, 0.1, 0.9, 0.3,
       0.0,  0.85, 0.2, 0.4, 1.0,
    ]);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);

    const aPos = gl.getAttribLocation(prog, "aPos");
    const aCol = gl.getAttribLocation(prog, "aCol");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 20, 0);
    gl.enableVertexAttribArray(aCol);
    gl.vertexAttribPointer(aCol, 3, gl.FLOAT, false, 20, 8);

    gl.viewport(0, 0, 64, 64);
    gl.clearColor(0.05, 0.08, 0.12, 1.0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.finish();

    const pixels = new Uint8Array(64 * 64 * 4);
    gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    const first = pixels[0] ?? 0;
    let nonEmpty = false;
    for (let i = 4; i < pixels.length; i += 4) {
      if (pixels[i] !== first || pixels[i + 1] !== pixels[1] || pixels[i + 2] !== pixels[2]) {
        nonEmpty = true;
        break;
      }
    }
    const readPixelsHash = fnv1aHex(pixels);
    const dataUrl = canvas.toDataURL("image/png");
    const dataUrlHash = hashStringHex(dataUrl);
    return { readPixelsHash, dataUrlHash, dataUrl, pixels, nonEmpty };
  } catch {
    return null;
  }
}

function probeWebGlMonochromeNoise(): {
  monoChromaNoisePixels: number;
  monoMaxChromaDelta: number;
} | null {
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 48;
    canvas.height = 48;
    const gl = (canvas.getContext("webgl", { preserveDrawingBuffer: true, antialias: false }) ||
      canvas.getContext("experimental-webgl", { preserveDrawingBuffer: true, antialias: false })) as WebGLRenderingContext | null;
    if (!gl) return null;

    const vsSrc =
      "attribute vec2 aPos; attribute float aGray; varying float vGray; void main(){ gl_Position=vec4(aPos,0.0,1.0); vGray=aGray; }";
    const fsSrc =
      "precision mediump float; varying float vGray; void main(){ gl_FragColor=vec4(vGray,vGray,vGray,1.0); }";

    const compile = (type: number, src: string) => {
      const sh = gl.createShader(type);
      if (!sh) return null;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null;
    };
    const vs = compile(gl.VERTEX_SHADER, vsSrc);
    const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
    if (!vs || !fs) return null;
    const prog = gl.createProgram();
    if (!prog) return null;
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return null;
    gl.useProgram(prog);

    const data = new Float32Array([
      -0.85, -0.8, 0.2,
       0.85, -0.75, 0.5,
       0.0,   0.85, 0.85,
    ]);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);

    const aPos = gl.getAttribLocation(prog, "aPos");
    const aGray = gl.getAttribLocation(prog, "aGray");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 12, 0);
    gl.enableVertexAttribArray(aGray);
    gl.vertexAttribPointer(aGray, 1, gl.FLOAT, false, 12, 8);

    gl.viewport(0, 0, 48, 48);
    gl.clearColor(0.25, 0.25, 0.25, 1.0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    gl.finish();

    const pixels = new Uint8Array(48 * 48 * 4);
    gl.readPixels(0, 0, 48, 48, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
    let monoChromaNoisePixels = 0;
    let monoMaxChromaDelta = 0;
    for (let i = 0; i < pixels.length; i += 4) {
      const r = pixels[i] ?? 0;
      const g = pixels[i + 1] ?? 0;
      const b = pixels[i + 2] ?? 0;
      if (r !== g || g !== b) {
        monoChromaNoisePixels += 1;
        const delta = Math.max(r, g, b) - Math.min(r, g, b);
        if (delta > monoMaxChromaDelta) monoMaxChromaDelta = delta;
      }
    }
    return { monoChromaNoisePixels, monoMaxChromaDelta };
  } catch {
    return null;
  }
}

async function compareWebGlReadPixelsToDataUrl(
  glPixels: Uint8Array,
  dataUrl: string,
  width: number,
  height: number,
): Promise<{ diffCount: number; maxDelta: number } | null> {
  if (typeof document === "undefined" || typeof Image === "undefined") return null;
  try {
    const img = new Image();
    await Promise.race([
      new Promise<void>((resolve, reject) => {
        img.onload = () => resolve();
        img.onerror = () => reject(new Error("webgl_dataurl_decode"));
        img.src = dataUrl;
      }),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 1500)),
    ]);
    const c2 = document.createElement("canvas");
    c2.width = width;
    c2.height = height;
    const ctx2 = c2.getContext("2d", { willReadFrequently: true });
    if (!ctx2) return null;
    ctx2.drawImage(img, 0, 0);
    const p2 = ctx2.getImageData(0, 0, width, height).data;

    let diffCount = 0;
    let maxDelta = 0;
    for (let y = 0; y < height; y += 1) {
      const glRow = height - 1 - y;
      for (let x = 0; x < width; x += 1) {
        const cIdx = (y * width + x) * 4;
        const gIdx = (glRow * width + x) * 4;
        const d = Math.max(
          Math.abs((p2[cIdx] ?? 0) - (glPixels[gIdx] ?? 0)),
          Math.abs((p2[cIdx + 1] ?? 0) - (glPixels[gIdx + 1] ?? 0)),
          Math.abs((p2[cIdx + 2] ?? 0) - (glPixels[gIdx + 2] ?? 0)),
          Math.abs((p2[cIdx + 3] ?? 0) - (glPixels[gIdx + 3] ?? 0)),
        );
        if (d > 0) {
          diffCount += 1;
          if (d > maxDelta) maxDelta = d;
        }
      }
    }
    return { diffCount, maxDelta };
  } catch {
    return null;
  }
}

async function probeWorkerWebGlReadPixels(): Promise<{
  hash: string | null;
  nonEmpty: boolean;
  error?: string;
}> {
  if (typeof Worker === "undefined" || typeof OffscreenCanvas === "undefined") {
    return { hash: null, nonEmpty: false, error: "OffscreenCanvas / Worker недоступні" };
  }
  const source = `
    (() => {
      try {
        const oc = new OffscreenCanvas(64, 64);
        const gl = oc.getContext("webgl", { preserveDrawingBuffer: true, antialias: false });
        if (!gl) { postMessage({ hash: null, nonEmpty: false, error: "webgl unavailable" }); return; }
        const vsSrc = "attribute vec2 aPos; attribute vec3 aCol; varying vec3 vCol; void main(){ gl_Position=vec4(aPos,0.0,1.0); vCol=aCol; }";
        const fsSrc = "precision mediump float; varying vec3 vCol; void main(){ gl_FragColor=vec4(vCol,1.0); }";
        const compile = (t, s) => { const sh = gl.createShader(t); if (!sh) return null; gl.shaderSource(sh, s); gl.compileShader(sh); return gl.getShaderParameter(sh, gl.COMPILE_STATUS) ? sh : null; };
        const vs = compile(gl.VERTEX_SHADER, vsSrc);
        const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
        if (!vs || !fs) { postMessage({ hash: null, nonEmpty: false, error: "shader error" }); return; }
        const prog = gl.createProgram();
        gl.attachShader(prog, vs); gl.attachShader(prog, fs); gl.linkProgram(prog);
        if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) { postMessage({ hash: null, nonEmpty: false, error: "link error" }); return; }
        gl.useProgram(prog);
        const data = new Float32Array([-0.8,-0.7,1,0.2,0.1, 0.8,-0.6,0.1,0.9,0.3, 0,0.85,0.2,0.4,1]);
        const buf = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, buf); gl.bufferData(gl.ARRAY_BUFFER, data, gl.STATIC_DRAW);
        const aPos = gl.getAttribLocation(prog, "aPos"), aCol = gl.getAttribLocation(prog, "aCol");
        gl.enableVertexAttribArray(aPos); gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 20, 0);
        gl.enableVertexAttribArray(aCol); gl.vertexAttribPointer(aCol, 3, gl.FLOAT, false, 20, 8);
        gl.viewport(0,0,64,64); gl.clearColor(0.05,0.08,0.12,1); gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLES, 0, 3); gl.finish();
        const px = new Uint8Array(64*64*4);
        gl.readPixels(0,0,64,64,gl.RGBA,gl.UNSIGNED_BYTE,px);
        const first = px[0] || 0;
        let nonEmpty = false;
        for (let i=4;i<px.length;i+=4) {
          if (px[i] !== first || px[i+1] !== px[1] || px[i+2] !== px[2]) { nonEmpty = true; break; }
        }
        let h = 0x811c9dc5;
        for (let i=0;i<px.length;i++) { h ^= px[i]; h = Math.imul(h, 0x01000193) >>> 0; }
        postMessage({ hash: h.toString(16).padStart(8,"0"), nonEmpty });
      } catch (e) {
        postMessage({ hash: null, nonEmpty: false, error: String(e) });
      }
    })();
  `;
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  let worker: Worker | null = null;
  try {
    worker = new Worker(url);
    return await new Promise((resolve) => {
      const timer = setTimeout(() => resolve({ hash: null, nonEmpty: false, error: "timeout" }), 2000);
      worker!.onmessage = (e: MessageEvent) => {
        clearTimeout(timer);
        const d = (e.data ?? {}) as { hash?: string | null; nonEmpty?: boolean; error?: string };
        resolve({ hash: d.hash ?? null, nonEmpty: Boolean(d.nonEmpty), error: d.error });
      };
      worker!.onerror = () => {
        clearTimeout(timer);
        resolve({ hash: null, nonEmpty: false, error: "worker error" });
      };
    });
  } catch (e) {
    return { hash: null, nonEmpty: false, error: e instanceof Error ? e.message : "worker error" };
  } finally {
    try { worker?.terminate(); } catch {}
    URL.revokeObjectURL(url);
  }
}

function readWebGpuLimits(limits: WebGpuLimitsLike | undefined) {
  if (!limits) return null;
  const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
  return {
    maxTextureDimension2D: num(limits.maxTextureDimension2D),
    maxBufferSize: num(limits.maxBufferSize),
    maxStorageBufferBindingSize: num(limits.maxStorageBufferBindingSize),
    maxBindGroups: num(limits.maxBindGroups),
    maxComputeWorkgroupSizeX: num(limits.maxComputeWorkgroupSizeX),
    maxColorAttachments: num(limits.maxColorAttachments),
    minUniformBufferOffsetAlignment: num(limits.minUniformBufferOffsetAlignment),
  };
}

async function probeWebGpuCompute(
  adapter: WebGpuAdapterLike,
): Promise<{
  supported: boolean;
  passed: boolean;
  firstElement: number | null;
  lastElement: number | null;
  durationMs: number | null;
  error?: string;
}> {
  if (typeof adapter.requestDevice !== "function") {
    return {
      supported: false,
      passed: false,
      firstElement: null,
      lastElement: null,
      durationMs: null,
      error: "adapter.requestDevice unavailable",
    };
  }
  const t0 = performance.now();
  let device: WebGpuDeviceLike | null = null;
  let storageBuf: WebGpuBufferLike | null = null;
  let stagingBuf: WebGpuBufferLike | null = null;
  try {
    device = await Promise.race([
      adapter.requestDevice(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
    ]);
    if (!device) {
      return {
        supported: true,
        passed: false,
        firstElement: null,
        lastElement: null,
        durationMs: Number((performance.now() - t0).toFixed(2)),
        error: "requestDevice returned null or timed out",
      };
    }

    const gpuUsage = (globalThis as { GPUBufferUsage?: Record<string, number> })
      .GPUBufferUsage;
    const gpuMapMode = (globalThis as { GPUMapMode?: Record<string, number> })
      .GPUMapMode;
    const USAGE_STORAGE = gpuUsage?.STORAGE ?? 0x80;
    const USAGE_COPY_SRC = gpuUsage?.COPY_SRC ?? 0x04;
    const USAGE_COPY_DST = gpuUsage?.COPY_DST ?? 0x08;
    const USAGE_MAP_READ = gpuUsage?.MAP_READ ?? 0x01;
    const MAP_READ_MODE = gpuMapMode?.READ ?? 0x01;

    const count = 64;
    const byteSize = count * 4;
    const shaderModule = device.createShaderModule({
      code: `@group(0) @binding(0) var<storage, read_write> out: array<f32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
  if (id.x < 64u) {
    out[id.x] = f32(id.x * 7u + 3u);
  }
}`,
    });

    storageBuf = device.createBuffer({
      size: byteSize,
      usage: USAGE_STORAGE | USAGE_COPY_SRC,
    });
    stagingBuf = device.createBuffer({
      size: byteSize,
      usage: USAGE_MAP_READ | USAGE_COPY_DST,
    });
    const pipeline = device.createComputePipeline({
      layout: "auto",
      compute: { module: shaderModule, entryPoint: "main" },
    });
    const bindGroup = device.createBindGroup({
      layout: pipeline.getBindGroupLayout(0),
      entries: [{ binding: 0, resource: { buffer: storageBuf } }],
    });
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginComputePass();
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, bindGroup);
    pass.dispatchWorkgroups(1);
    pass.end();
    encoder.copyBufferToBuffer(storageBuf, 0, stagingBuf, 0, byteSize);
    device.queue.submit([encoder.finish()]);

    const mapAsyncFn = (
      stagingBuf as WebGpuBufferLike & {
        mapAsync?: (mode: number) => Promise<void>;
      }
    ).mapAsync;
    if (typeof mapAsyncFn !== "function" || typeof stagingBuf.getMappedRange !== "function") {
      return {
        supported: true,
        passed: false,
        firstElement: null,
        lastElement: null,
        durationMs: Number((performance.now() - t0).toFixed(2)),
        error: "GPUBuffer.mapAsync unavailable",
      };
    }

    await Promise.race([
      mapAsyncFn.call(stagingBuf, MAP_READ_MODE),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("WebGPU mapAsync timeout")), 1500),
      ),
    ]);
    const view = new Float32Array(stagingBuf.getMappedRange().slice(0));
    stagingBuf.unmap?.();
    const firstElement = Number.isFinite(view[0]) ? view[0] : null;
    const lastElement = Number.isFinite(view[63]) ? view[63] : null;
    const passed = firstElement === 3 && lastElement === 444;
    return {
      supported: true,
      passed,
      firstElement,
      lastElement,
      durationMs: Number((performance.now() - t0).toFixed(2)),
    };
  } catch (err) {
    return {
      supported: true,
      passed: false,
      firstElement: null,
      lastElement: null,
      durationMs: Number((performance.now() - t0).toFixed(2)),
      error: err instanceof Error ? err.message : "WebGPU compute error",
    };
  } finally {
    try {
      storageBuf?.destroy?.();
      stagingBuf?.destroy?.();
      device?.destroy?.();
    } catch {
      // ignore cleanup errors
    }
  }
}

async function probeWorkerWebGpu(): Promise<{
  vendor: string | null;
  architecture: string | null;
  available: boolean;
  featuresCount: number | null;
  preferredCanvasFormat: string | null;
  limits: ReturnType<typeof readWebGpuLimits>;
}> {
  if (typeof Worker === "undefined") {
    return {
      vendor: null,
      architecture: null,
      available: false,
      featuresCount: null,
      preferredCanvasFormat: null,
      limits: null,
    };
  }
  const source = `
    (async () => {
      try {
        if (!self.navigator || !self.navigator.gpu || typeof self.navigator.gpu.requestAdapter !== "function") {
          postMessage({ available: false, vendor: null, architecture: null, featuresCount: null, preferredCanvasFormat: null, limits: null });
          return;
        }
        const preferredCanvasFormat = typeof self.navigator.gpu.getPreferredCanvasFormat === "function"
          ? self.navigator.gpu.getPreferredCanvasFormat()
          : null;
        const adapter = await self.navigator.gpu.requestAdapter();
        if (!adapter) {
          postMessage({ available: false, vendor: null, architecture: null, featuresCount: null, preferredCanvasFormat, limits: null });
          return;
        }
        const info = adapter.info || {};
        const l = adapter.limits || {};
        postMessage({
          available: true,
          vendor: info.vendor || null,
          architecture: info.architecture || null,
          featuresCount: adapter.features ? adapter.features.size : null,
          preferredCanvasFormat,
          limits: {
            maxTextureDimension2D: typeof l.maxTextureDimension2D === "number" ? l.maxTextureDimension2D : null,
            maxBufferSize: typeof l.maxBufferSize === "number" ? l.maxBufferSize : null,
            maxStorageBufferBindingSize: typeof l.maxStorageBufferBindingSize === "number" ? l.maxStorageBufferBindingSize : null,
            maxBindGroups: typeof l.maxBindGroups === "number" ? l.maxBindGroups : null,
            maxComputeWorkgroupSizeX: typeof l.maxComputeWorkgroupSizeX === "number" ? l.maxComputeWorkgroupSizeX : null,
            maxColorAttachments: typeof l.maxColorAttachments === "number" ? l.maxColorAttachments : null,
            minUniformBufferOffsetAlignment: typeof l.minUniformBufferOffsetAlignment === "number" ? l.minUniformBufferOffsetAlignment : null,
          }
        });
      } catch (e) {
        postMessage({ available: false, vendor: null, architecture: null, featuresCount: null, preferredCanvasFormat: null, limits: null });
      }
    })();
  `;
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  let worker: Worker | null = null;
  try {
    worker = new Worker(url);
    return await new Promise((resolve) => {
      const timer = setTimeout(
        () =>
          resolve({
            available: false,
            vendor: null,
            architecture: null,
            featuresCount: null,
            preferredCanvasFormat: null,
            limits: null,
          }),
        1500,
      );
      worker!.onmessage = (e: MessageEvent) => {
        clearTimeout(timer);
        const d = (e.data ?? {}) as {
          available?: boolean;
          vendor?: string | null;
          architecture?: string | null;
          featuresCount?: number | null;
          preferredCanvasFormat?: string | null;
          limits?: ReturnType<typeof readWebGpuLimits>;
        };
        resolve({
          available: Boolean(d.available),
          vendor: d.vendor ?? null,
          architecture: d.architecture ?? null,
          featuresCount: typeof d.featuresCount === "number" ? d.featuresCount : null,
          preferredCanvasFormat: typeof d.preferredCanvasFormat === "string" ? d.preferredCanvasFormat : null,
          limits: d.limits ?? null,
        });
      };
      worker!.onerror = () => {
        clearTimeout(timer);
        resolve({
          available: false,
          vendor: null,
          architecture: null,
          featuresCount: null,
          preferredCanvasFormat: null,
          limits: null,
        });
      };
    });
  } catch {
    return {
      available: false,
      vendor: null,
      architecture: null,
      featuresCount: null,
      preferredCanvasFormat: null,
      limits: null,
    };
  } finally {
    try {
      worker?.terminate();
    } catch {
      // ignore
    }
    URL.revokeObjectURL(url);
  }
}

/**
 * WEBGL_debug_shaders: перекладений компілятором ANGLE/драйвером шейдер видає
 * справжній графічний бекенд ОС (Metal на macOS, HLSL/D3D на Windows, GLSL
 * на Linux/Android/Firefox) незалежно від підміненого UNMASKED_RENDERER.
 */
function classifyTranslatedShader(src: string): "metal" | "hlsl" | "glsl" | "spirv" | "unknown" {
  if (/#include\s*<metal_stdlib>|ANGLE_ALWAYS_INLINE|\[\[position\]\]|metal::/.test(src)) {
    return "metal";
  }
  if (/SV_Position|dx_ViewAdjust|\bfloat4\b|\bstatic\s+float/.test(src)) return "hlsl";
  if (/OpCapability|OpEntryPoint/.test(src)) return "spirv";
  if (/gl_Position|gl_PointSize|void\s+main\s*\(/.test(src)) return "glsl";
  return "unknown";
}

function collectDebugShaders(
  gl: WebGLRenderingContext | null,
): WebGlGpuProbeData["debugShaders"] {
  if (!gl) return { supported: false, translatedLength: null, dialect: null };
  try {
    const ext = gl.getExtension("WEBGL_debug_shaders") as {
      getTranslatedShaderSource?: (s: WebGLShader) => string;
    } | null;
    if (!ext || typeof ext.getTranslatedShaderSource !== "function") {
      return { supported: false, translatedLength: null, dialect: null };
    }
    const shader = gl.createShader(gl.VERTEX_SHADER);
    if (!shader) return { supported: true, translatedLength: null, dialect: null };
    gl.shaderSource(
      shader,
      "void main(){gl_PointSize=0.0;gl_Position=vec4(0.0,0.0,0.0,1.0);}",
    );
    gl.compileShader(shader);
    const src = String(ext.getTranslatedShaderSource(shader) ?? "");
    gl.deleteShader(shader);
    if (!src) return { supported: true, translatedLength: 0, dialect: null };
    return {
      supported: true,
      translatedLength: src.length,
      dialect: classifyTranslatedShader(src),
    };
  } catch (error) {
    return {
      supported: false,
      translatedLength: null,
      dialect: null,
      error: error instanceof Error ? error.message : "WEBGL_debug_shaders error",
    };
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

  const gl1Unmasked = readUnmaskedFromGl(gl1);
  const gl2Unmasked = readUnmaskedFromGl(gl2 as unknown as WebGLRenderingContext | null);
  const gl1Gl2Mismatch = Boolean(
    gl1Unmasked.renderer &&
      gl2Unmasked.renderer &&
      gl1Unmasked.renderer !== gl2Unmasked.renderer,
  );

  const activeGl = (gl2 as unknown as WebGLRenderingContext | null) ?? gl1;

  let shadingLanguageVersion: string | null = null;
  try {
    if (activeGl) {
      shadingLanguageVersion =
        String(activeGl.getParameter(activeGl.SHADING_LANGUAGE_VERSION) ?? "") || null;
    }
  } catch {
    shadingLanguageVersion = null;
  }
  const debugShaders = collectDebugShaders(gl1 ?? activeGl);

  let vendor: string | null = null;
  let renderer: string | null = null;
  let unmaskedVendor: string | null = null;
  let unmaskedRenderer: string | null = null;
  let extensionsCount = 0;
  let sampleExtensions: string[] = [];
  let compressedTextureFormats: string[] = [];
  let maxTextureSize: number | null = null;
  let maxRenderbufferSize: number | null = null;
  let maxViewportDims: [number, number] | null = null;
  let maxVertexAttribs: number | null = null;
  let maxCombinedTextureUnits: number | null = null;
  let maxSamples: number | null = null;
  let aliasedLineWidthRange: [number, number] | null = null;
  let maxAnisotropy: number | null = null;
  let maxCubeMapTextureSize: number | null = null;
  let maxColorAttachments: number | null = null;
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
      compressedTextureFormats = exts.filter((e) =>
        /compressed_texture|s3tc|astc|etc|bptc|rgtc|pvrtc/i.test(e),
      );
      if (gl2) {
        const samples = gl2.getParameter(gl2.MAX_SAMPLES);
        maxSamples = typeof samples === "number" ? samples : null;
      }
      const lineRange = activeGl.getParameter(activeGl.ALIASED_LINE_WIDTH_RANGE);
      if (lineRange && typeof lineRange[0] === "number" && typeof lineRange[1] === "number") {
        aliasedLineWidthRange = [lineRange[0], lineRange[1]];
      }
      const anisoExt =
        activeGl.getExtension("EXT_texture_filter_anisotropic") ||
        activeGl.getExtension("MOZ_EXT_texture_filter_anisotropic") ||
        activeGl.getExtension("WEBKIT_EXT_texture_filter_anisotropic");
      if (anisoExt) {
        const aniso = activeGl.getParameter(
          anisoExt.MAX_TEXTURE_MAX_ANISOTROPY_EXT,
        );
        maxAnisotropy = typeof aniso === "number" ? aniso : null;
      }
      const cubeSize = activeGl.getParameter(activeGl.MAX_CUBE_MAP_TEXTURE_SIZE);
      maxCubeMapTextureSize = typeof cubeSize === "number" ? cubeSize : null;
      if (gl2) {
        const colorAtt = gl2.getParameter(gl2.MAX_COLOR_ATTACHMENTS);
        maxColorAttachments = typeof colorAtt === "number" ? colorAtt : null;
      } else {
        const drawBufExt = activeGl.getExtension("WEBGL_draw_buffers");
        if (drawBufExt) {
          const colorAtt = activeGl.getParameter(
            drawBufExt.MAX_COLOR_ATTACHMENTS_WEBGL,
          );
          maxColorAttachments = typeof colorAtt === "number" ? colorAtt : null;
        }
      }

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

  // WebGPU (Main + Worker cross-check)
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
    features: [],
    maxTextureDimension2D: null,
    workerVendor: null,
    workerArchitecture: null,
    workerMismatch: false,
  };

  if (webgpuSupported && nav.gpu?.requestAdapter) {
    try {
      const [adapter, workerGpu] = await Promise.all([
        Promise.race([
          nav.gpu.requestAdapter(),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
        ]),
        probeWorkerWebGpu(),
      ]);

      if (adapter) {
        // GPUAdapter.requestAdapterInfo() застарів і прибраний; у цільових
        // Chrome/Firefox доступний синхронний adapter.info.
        const info: WebGpuAdapterInfo | undefined = adapter.info;
        const mainVendor = info?.vendor || null;
        const mainArch = info?.architecture || null;
        const mainLimits = readWebGpuLimits(adapter.limits);
        const mainFeatures = adapter.features ? Array.from(adapter.features) : [];
        const preferredCanvasFormat =
          typeof nav.gpu?.getPreferredCanvasFormat === "function"
            ? nav.gpu.getPreferredCanvasFormat()
            : null;
        const computeProbe = await probeWebGpuCompute(adapter);
        const limitsMismatch = Boolean(
          mainLimits &&
            workerGpu.limits &&
            (mainLimits.maxTextureDimension2D !== workerGpu.limits.maxTextureDimension2D ||
              mainLimits.maxBufferSize !== workerGpu.limits.maxBufferSize ||
              mainLimits.maxBindGroups !== workerGpu.limits.maxBindGroups ||
              mainLimits.maxComputeWorkgroupSizeX !== workerGpu.limits.maxComputeWorkgroupSizeX),
        );
        const formatMismatch = Boolean(
          preferredCanvasFormat &&
            workerGpu.preferredCanvasFormat &&
            preferredCanvasFormat !== workerGpu.preferredCanvasFormat,
        );
        const workerMismatch = Boolean(
          (mainVendor && workerGpu.vendor && mainVendor !== workerGpu.vendor) ||
            (mainArch && workerGpu.architecture && mainArch !== workerGpu.architecture) ||
            limitsMismatch ||
            formatMismatch ||
            (workerGpu.featuresCount !== null && mainFeatures.length !== workerGpu.featuresCount),
        );

        webgpu = {
          supported: true,
          adapterAvailable: true,
          vendor: mainVendor,
          architecture: mainArch,
          device: info?.device || null,
          description: info?.description || null,
          isFallbackAdapter:
            typeof info?.isFallbackAdapter === "boolean"
              ? info.isFallbackAdapter
              : typeof adapter.isFallbackAdapter === "boolean"
                ? adapter.isFallbackAdapter
                : null,
          features: mainFeatures.slice(0, 32),
          maxTextureDimension2D: mainLimits?.maxTextureDimension2D ?? null,
          limits: mainLimits,
          workerVendor: workerGpu.vendor,
          workerArchitecture: workerGpu.architecture,
          workerFeaturesCount: workerGpu.featuresCount,
          workerLimitsMismatch: limitsMismatch,
          workerMismatch,
          preferredCanvasFormat,
          workerPreferredCanvasFormat: workerGpu.preferredCanvasFormat,
          computeProbe,
        };
      } else {
        webgpu = {
          ...webgpu,
          workerVendor: workerGpu.vendor,
          workerArchitecture: workerGpu.architecture,
          workerMismatch: workerGpu.available,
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

  const rp1 = renderWebGlSceneOnce();
  const rp2 = rp1 ? renderWebGlSceneOnce() : null;
  const monoGl = rp1 ? probeWebGlMonochromeNoise() : null;
  const glRobust = rp1 ? computeRobustPixelHashes(rp1.pixels).robustQ16Hash : null;
  const [rpVsData, workerGlRp] = await Promise.all([
    rp1 ? compareWebGlReadPixelsToDataUrl(rp1.pixels, rp1.dataUrl, 64, 64) : Promise.resolve(null),
    rp1 ? probeWorkerWebGlReadPixels() : Promise.resolve({ hash: null, nonEmpty: false, error: undefined }),
  ]);
  const readPixelsProbe =
    rp1 && rp2
      ? {
          supported: true,
          hash1: rp1.readPixelsHash,
          hash2: rp2.readPixelsHash,
          dataUrlHash: rp1.dataUrlHash,
          workerHash: workerGlRp.hash,
          workerNonEmpty: workerGlRp.nonEmpty,
          workerError: workerGlRp.error,
          stable: rp1.readPixelsHash === rp2.readPixelsHash && rp1.dataUrlHash === rp2.dataUrlHash,
          nonEmpty: rp1.nonEmpty && rp2.nonEmpty,
          readPixelsVsDataUrlDiffCount: rpVsData?.diffCount,
          readPixelsVsDataUrlMaxDelta: rpVsData?.maxDelta,
          monoChromaNoisePixels: monoGl?.monoChromaNoisePixels,
          monoMaxChromaDelta: monoGl?.monoMaxChromaDelta,
          robustQ16Hash: glRobust,
        }
      : {
          supported: false,
          hash1: null,
          hash2: null,
          dataUrlHash: null,
          workerHash: null,
          workerNonEmpty: null,
          stable: true,
          nonEmpty: false,
        };

  return {
    webgl1Supported: Boolean(gl1),
    webgl2Supported: Boolean(gl2),
    vendor,
    renderer,
    unmaskedVendor,
    unmaskedRenderer,
    extensionsCount,
    sampleExtensions,
    compressedTextureFormats,
    maxTextureSize,
    maxRenderbufferSize,
    maxViewportDims,
    maxVertexAttribs,
    maxCombinedTextureUnits,
    maxSamples,
    aliasedLineWidthRange,
    maxAnisotropy,
    maxCubeMapTextureSize,
    maxColorAttachments,
    shaderPrecision,
    gl1UnmaskedVendor: gl1Unmasked.vendor,
    gl1UnmaskedRenderer: gl1Unmasked.renderer,
    gl2UnmaskedVendor: gl2Unmasked.vendor,
    gl2UnmaskedRenderer: gl2Unmasked.renderer,
    gl1Gl2Mismatch,
    shadingLanguageVersion,
    debugShaders,
    readPixelsProbe,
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
  compressorReduction: number | null;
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
  const compressorReduction =
    typeof comp.reduction === "number" && Number.isFinite(comp.reduction)
      ? Number(comp.reduction.toFixed(6))
      : null;

  return {
    sampleRate: ctx.sampleRate,
    maxChannelCount: ctx.destination.maxChannelCount,
    slice,
    sum,
    hash: hashStringHex(`${sum.toFixed(10)}|${repr}`),
    copyFromChannelDiffCount,
    compressorReduction,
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

async function probeAudioConstantAndSilence(
  OfflineCtx: typeof OfflineAudioContext,
): Promise<{
  silenceMaxAbs: number | null;
  constantSignalMaxDev: number | null;
}> {
  let silenceMaxAbs: number | null = null;
  try {
    const silentCtx = new OfflineCtx(1, 256, 44100);
    const silentBuf = await Promise.race([
      silentCtx.startRendering(),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("Audio silence timeout")), 1500),
      ),
    ]);
    const ch = silentBuf.getChannelData(0);
    let maxAbs = 0;
    for (let i = 0; i < ch.length; i += 1) {
      const a = Math.abs(ch[i]);
      if (a > maxAbs) maxAbs = a;
    }
    silenceMaxAbs = Number(maxAbs.toFixed(10));
  } catch {
    silenceMaxAbs = null;
  }

  let constantSignalMaxDev: number | null = null;
  try {
    const constCtx = new OfflineCtx(1, 256, 44100);
    if (typeof constCtx.createConstantSource === "function") {
      const src = constCtx.createConstantSource();
      src.offset.value = 0.5;
      src.connect(constCtx.destination);
      src.start(0);
      const constBuf = await Promise.race([
        constCtx.startRendering(),
        new Promise<never>((_, reject) =>
          setTimeout(() => reject(new Error("Audio constant timeout")), 1500),
        ),
      ]);
      const ch = constBuf.getChannelData(0);
      let maxDev = 0;
      for (let i = 0; i < ch.length; i += 1) {
        const d = Math.abs(ch[i] - 0.5);
        if (d > maxDev) maxDev = d;
      }
      constantSignalMaxDev = Number(maxDev.toFixed(10));
    }
  } catch {
    constantSignalMaxDev = null;
  }

  return { silenceMaxAbs, constantSignalMaxDev };
}

function collectHardwareAudioInfo(): {
  hardwareSampleRate: number | null;
  hardwareMaxChannelCount: number | null;
  baseLatency: number | null;
  outputLatency: number | null;
} {
  const Ctx =
    typeof window !== "undefined"
      ? (window.AudioContext ??
          (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext)
      : undefined;
  if (!Ctx) {
    return {
      hardwareSampleRate: null,
      hardwareMaxChannelCount: null,
      baseLatency: null,
      outputLatency: null,
    };
  }
  let ctx: AudioContext | null = null;
  try {
    ctx = new Ctx();
    const extra = ctx as AudioContext & { baseLatency?: number; outputLatency?: number };
    return {
      hardwareSampleRate: typeof ctx.sampleRate === "number" ? ctx.sampleRate : null,
      hardwareMaxChannelCount:
        typeof ctx.destination?.maxChannelCount === "number"
          ? ctx.destination.maxChannelCount
          : null,
      baseLatency:
        typeof extra.baseLatency === "number" && Number.isFinite(extra.baseLatency)
          ? Number(extra.baseLatency.toFixed(6))
          : null,
      outputLatency:
        typeof extra.outputLatency === "number" && Number.isFinite(extra.outputLatency)
          ? Number(extra.outputLatency.toFixed(6))
          : null,
    };
  } catch {
    return {
      hardwareSampleRate: null,
      hardwareMaxChannelCount: null,
      baseLatency: null,
      outputLatency: null,
    };
  } finally {
    try {
      void ctx?.close();
    } catch {
      // ignore
    }
  }
}

async function collectAudioProbe(): Promise<AudioProbeData> {
  const OfflineCtx =
    typeof window !== "undefined" ? window.OfflineAudioContext : undefined;
  const hwAudio = collectHardwareAudioInfo();

  if (!OfflineCtx) {
    return {
      supported: false,
      sampleRate: null,
      maxChannelCount: null,
      ...hwAudio,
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
    const { silenceMaxAbs, constantSignalMaxDev } =
      await probeAudioConstantAndSilence(OfflineCtx);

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

    let iframeHash: string | null = null;
    let iframeMismatch = false;
    let iframeCompressorReduction: number | null = null;
    if (typeof document !== "undefined" && document.body) {
      let iframe: HTMLIFrameElement | null = null;
      try {
        iframe = document.createElement("iframe");
        iframe.style.display = "none";
        document.body.appendChild(iframe);
        const iw = iframe.contentWindow as
          | (Window & {
              OfflineAudioContext?: typeof OfflineAudioContext;
              webkitOfflineAudioContext?: typeof OfflineAudioContext;
            })
          | null;
        const IframeOfflineCtx =
          iw?.OfflineAudioContext ?? iw?.webkitOfflineAudioContext;
        if (IframeOfflineCtx) {
          const iframeRun = await runSingleAudioRender(IframeOfflineCtx);
          iframeHash = iframeRun.hash;
          iframeCompressorReduction = iframeRun.compressorReduction;
          iframeMismatch =
            iframeHash !== run1.hash ||
            (iframeCompressorReduction !== null &&
              run1.compressorReduction !== null &&
              Math.abs(iframeCompressorReduction - run1.compressorReduction) > 1e-4);
        }
      } catch {
        // ignore blocked iframe OfflineAudioContext
      } finally {
        iframe?.remove();
      }
    }

    return {
      supported: true,
      sampleRate: run1.sampleRate,
      maxChannelCount: run1.maxChannelCount,
      ...hwAudio,
      hash1: run1.hash,
      hash2: run2.hash,
      sum1: run1.sum,
      sum2: run2.sum,
      diffSamplesCount,
      maxSampleDiff,
      copyFromChannelDiffCount:
        run1.copyFromChannelDiffCount + run2.copyFromChannelDiffCount,
      analyserSilentUniqueCount,
      iframeHash,
      iframeMismatch,
      compressorReduction1: run1.compressorReduction,
      compressorReduction2: run2.compressorReduction,
      iframeCompressorReduction,
      silenceMaxAbs,
      constantSignalMaxDev,
    };
  } catch (error) {
    return {
      supported: false,
      sampleRate: null,
      maxChannelCount: null,
      ...hwAudio,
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

const WINDOWS_VERSION_FONTS = {
  "7": ["Cambria Math", "Lucida Console"],
  "8": ["Aldhabi", "Gadugi", "Myanmar Text", "Nirmala UI"],
  "8.1": ["Leelawadee UI", "Javanese Text", "Segoe UI Emoji"],
  "10": ["HoloLens MDL2 Assets", "Segoe MDL2 Assets", "Bahnschrift", "Ink Free"],
  "11": ["Segoe UI Variable", "Segoe Fluent Icons", "Sans Serif Collection"],
} as const;

const MACOS_VERSION_FONTS = {
  "10.9": ["Helvetica Neue", "Geneva"],
  "10.10": ["Kohinoor Devanagari Medium", "Luminari"],
  "10.11": ["PingFang HK Light"],
  "10.12": [
    "American Typewriter Semibold",
    "Futura Bold",
    "SignPainter-HouseScript Semibold",
  ],
  "10.13-10.14": ["InaiMathi Bold"],
  "10.15-11": ["Galvji", "MuktaMahee Regular"],
  "12": [
    "Noto Sans Gunjala Gondi Regular",
    "Noto Sans Masaram Gondi Regular",
    "Noto Serif Yezidi Regular",
  ],
  "13": [
    "Apple SD Gothic Neo ExtraBold",
    "STIX Two Math Regular",
    "STIX Two Text Regular",
    "Noto Sans Canadian Aboriginal Regular",
  ],
} as const;

const DESKTOP_APP_FONTS: Record<string, string[]> = {
  "Microsoft Outlook": ["MS Outlook"],
  "Adobe Acrobat": ["ZWAdobeF"],
  LibreOffice: ["Amiri", "KACSTOffice", "Liberation Mono", "Source Code Pro"],
  OpenOffice: ["DejaVu Sans", "Gentium Book Basic", "OpenSymbol"],
};

const WINDOWS_FONTS = [
  "Segoe UI",
  "Segoe Print",
  "MS Gothic",
  "Yu Gothic",
  "Consolas",
  "Calibri",
  "Cambria",
  "Candara",
  "Franklin Gothic Medium",
  "Sitka Text",
  "Sitka Small",
  "Sitka Display",
  ...WINDOWS_VERSION_FONTS["7"],
  ...WINDOWS_VERSION_FONTS["8"],
  ...WINDOWS_VERSION_FONTS["8.1"],
  ...WINDOWS_VERSION_FONTS["10"],
];

const MACOS_FONTS = [
  "Menlo",
  "Monaco",
  "Geneva",
  "Lucida Grande",
  "Avenir Next",
  "Helvetica Neue",
  "Optima",
  "Apple Symbols",
  "PingFang SC",
  "SF Pro Display",
  "Hiragino Sans GB",
  "Hiragino Sans",
  "Hiragino Kaku Gothic ProN",
  ...MACOS_VERSION_FONTS["10.10"],
  ...MACOS_VERSION_FONTS["10.11"],
  ...MACOS_VERSION_FONTS["10.12"],
  ...MACOS_VERSION_FONTS["10.13-10.14"],
  ...MACOS_VERSION_FONTS["10.15-11"],
  ...MACOS_VERSION_FONTS["12"],
  ...MACOS_VERSION_FONTS["13"],
];

const LINUX_FONTS = [
  "Ubuntu",
  "Cantarell",
  "Liberation Sans",
  "DejaVu Sans",
  "Noto Sans",
  "FreeSans",
  "Droid Sans",
  "Arimo",
  "Chilanka",
  "Cousine",
  "Jomolhari",
  "MONO",
  "Noto Color Emoji",
];

const ANDROID_FONTS = [
  "Roboto",
  "Noto Color Emoji",
  "Droid Sans",
  "Dancing Script",
  "Droid Sans Mono",
];

const WIN11_FONTS = [...WINDOWS_VERSION_FONTS["11"]];

const FONT_CROSS_CHECK_LIST = [
  "Segoe UI",
  "Consolas",
  "Menlo",
  "Apple Color Emoji",
  "Ubuntu",
  "Liberation Sans",
];

function inferFontOsVersion(fonts: string[]): string | null {
  if (fonts.length === 0) return null;
  const fontSet = new Set(fonts);

  const winFlags: Record<string, boolean> = {
    "11": WINDOWS_VERSION_FONTS["11"].some((f) => fontSet.has(f)),
    "10": WINDOWS_VERSION_FONTS["10"].some((f) => fontSet.has(f)),
    "8.1": WINDOWS_VERSION_FONTS["8.1"].some((f) => fontSet.has(f)),
    "8": WINDOWS_VERSION_FONTS["8"].some((f) => fontSet.has(f)),
    "7": WINDOWS_VERSION_FONTS["7"].every((f) => fontSet.has(f)),
  };
  const winHash = Object.keys(winFlags)
    .sort()
    .filter((k) => winFlags[k])
    .join(",");
  const winMap: Record<string, string> = {
    "10,11,7,8,8.1": "Windows 11",
    "10,7,8,8.1": "Windows 10",
    "7,8,8.1": "Windows 8.1",
    "11,7,8,8.1": "Windows 8.1",
    "7,8": "Windows 8",
    "10,7,8": "Windows 8",
    "10,11,7,8": "Windows 8",
    "7": "Windows 7",
    "7,8.1": "Windows 7",
    "10,7,8.1": "Windows 7",
    "10,11,7,8.1": "Windows 7",
  };
  if (winMap[winHash]) return winMap[winHash];

  const macFlags: Record<string, boolean> = {
    "13": MACOS_VERSION_FONTS["13"].some((f) => fontSet.has(f)),
    "12": MACOS_VERSION_FONTS["12"].some((f) => fontSet.has(f)),
    "10.15-11": MACOS_VERSION_FONTS["10.15-11"].some((f) => fontSet.has(f)),
    "10.13-10.14": MACOS_VERSION_FONTS["10.13-10.14"].some((f) => fontSet.has(f)),
    "10.12": MACOS_VERSION_FONTS["10.12"].some((f) => fontSet.has(f)),
    "10.11": MACOS_VERSION_FONTS["10.11"].some((f) => fontSet.has(f)),
    "10.10": MACOS_VERSION_FONTS["10.10"].some((f) => fontSet.has(f)),
    "10.9": MACOS_VERSION_FONTS["10.9"].every((f) => fontSet.has(f)),
  };
  const macHash = Object.keys(macFlags)
    .sort()
    .filter((k) => macFlags[k])
    .join(",");
  const macMap: Record<string, string> = {
    "10.10,10.11,10.12,10.13-10.14,10.15-11,10.9,12,13": "macOS 13+",
    "10.10,10.11,10.12,10.13-10.14,10.15-11,10.9,12": "macOS 12",
    "10.10,10.11,10.12,10.13-10.14,10.15-11,10.9": "macOS 10.15-11",
    "10.10,10.11,10.12,10.13-10.14,10.9": "macOS 10.13-10.14",
    "10.10,10.11,10.12,10.9": "macOS 10.12",
    "10.10,10.11,10.9": "macOS 10.11",
    "10.10,10.9": "macOS 10.10",
    "10.9": "macOS 10.9",
  };
  return macMap[macHash] ?? null;
}

async function collectFontFaceProbe(fontList: string[]): Promise<{
  fontFaceLoadFonts: string[];
  fontFaceCheckAlwaysTrue: boolean;
}> {
  if (typeof document === "undefined") {
    return { fontFaceLoadFonts: [], fontFaceCheckAlwaysTrue: false };
  }

  let fontFaceCheckAlwaysTrue = false;
  const fontsChecked: string[] = [];

  try {
    const fontsApi = document.fonts;
    if (fontsApi && typeof fontsApi.check === "function") {
      const randName = `__fp_nonexistent_${Math.random().toString(36).slice(2, 10)}`;
      if (fontsApi.check(`0px "${randName}"`)) {
        fontFaceCheckAlwaysTrue = true;
      } else {
        for (const font of fontList) {
          if (fontsApi.check(`0px "${font}"`)) {
            fontsChecked.push(font);
          }
        }
      }
    }
  } catch {
    // ignore FontFaceSet.check errors
  }

  const fontsLoaded: string[] = [];
  if (typeof FontFace !== "undefined") {
    try {
      const faces = fontList.map((font) => new FontFace(font, `local("${font}")`));
      const settled = await Promise.race([
        Promise.allSettled(faces.map((face) => face.load())),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
      ]);
      if (Array.isArray(settled)) {
        for (const item of settled) {
          if (item.status === "fulfilled" && item.value?.family) {
            fontsLoaded.push(item.value.family);
          }
        }
      }
    } catch {
      // ignore FontFace.load errors
    }
  }

  return {
    fontFaceLoadFonts: Array.from(new Set([...fontsChecked, ...fontsLoaded])).sort(),
    fontFaceCheckAlwaysTrue,
  };
}

const MAC_DECORATIVE_GROUP = ["Chalkduster", "Zapfino", "Phosphate"];
const MAC_PT_GROUP = ["PT Sans", "PT Serif", "PT Mono"];
const LINUX_HISTORIC_NOTO_GROUP = ["Noto Sans Runic", "Noto Sans Gothic", "Noto Sans Cuneiform"];
const LINUX_MINORITY_NOTO_GROUP = ["Noto Sans Adlam", "Noto Sans Bamum", "Noto Sans Vai"];
const OPTIONAL_GROUP_FONTS = [
  ...MAC_DECORATIVE_GROUP,
  ...MAC_PT_GROUP,
  ...LINUX_HISTORIC_NOTO_GROUP,
  ...LINUX_MINORITY_NOTO_GROUP,
];

async function collectFontsAndRectsProbe(): Promise<FontsRectsProbeData> {
  // 1. System Fonts (Canvas measureText + DOM offsetWidth cross-check)
  const detectedFonts: string[] = [];
  const windowsFonts: string[] = [];
  const macosFonts: string[] = [];
  const linuxFonts: string[] = [];
  const androidFonts: string[] = [];
  const win11Fonts: string[] = [];
  const allFonts = Array.from(
    new Set([
      ...WINDOWS_FONTS,
      ...WIN11_FONTS,
      ...MACOS_FONTS,
      ...LINUX_FONTS,
      ...ANDROID_FONTS,
    ]),
  );
  const allFontFaceCandidates = Array.from(
    new Set([
      ...allFonts,
      ...OPTIONAL_GROUP_FONTS,
      ...Object.values(DESKTOP_APP_FONTS).flat(),
    ]),
  ).sort();
  const fontFacePromise = collectFontFaceProbe(allFontFaceCandidates);
  const canvasDetectedSet = new Set<string>();
  const optionalCanvasDetected = new Set<string>();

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
            canvasDetectedSet.add(fontName);
            if (!detectedFonts.includes(fontName)) detectedFonts.push(fontName);
            bucket.push(fontName);
          }
        }
      };

      checkList(WINDOWS_FONTS, windowsFonts);
      checkList(WIN11_FONTS, win11Fonts);
      checkList(MACOS_FONTS, macosFonts);
      checkList(LINUX_FONTS, linuxFonts);
      checkList(ANDROID_FONTS, androidFonts);

      for (const fontName of OPTIONAL_GROUP_FONTS) {
        for (const base of baseFamilies) {
          ctx.font = `72px '${fontName}', ${base}`;
          if (Math.abs(ctx.measureText(testStr).width - baseWidths[base]) > 0.01) {
            optionalCanvasDetected.add(fontName);
            break;
          }
        }
      }
    }
  } catch {
    // ignore
  }

  let domTested = 0;
  const domMismatches: string[] = [];
  if (typeof document !== "undefined" && document.body && canvasDetectedSet.size > 0) {
    const domHost = document.createElement("div");
    domHost.style.cssText =
      "position:fixed;left:-9999px;top:0;visibility:hidden;pointer-events:none;white-space:nowrap;";
    const span = document.createElement("span");
    span.style.fontSize = "72px";
    span.textContent = "mmmmmmmmmmlliWWWM0123456789";
    domHost.appendChild(span);
    const canvasEl2 = document.createElement("canvas");
    const canvasCtx2 = canvasEl2.getContext("2d");
    try {
      document.body.appendChild(domHost);
      const baseFamilies = ["monospace", "sans-serif", "serif"];
      const baseDomWidths: Record<string, number> = {};
      const baseCanvasWidths: Record<string, number> = {};
      for (const base of baseFamilies) {
        span.style.fontFamily = base;
        baseDomWidths[base] = span.getBoundingClientRect().width;
        if (canvasCtx2) {
          canvasCtx2.font = `72px ${base}`;
          baseCanvasWidths[base] = canvasCtx2.measureText(span.textContent).width;
        }
      }
      for (const fontName of FONT_CROSS_CHECK_LIST) {
        domTested += 1;
        let domDetected = false;
        let canvasDetectedFloat = canvasDetectedSet.has(fontName);
        if (canvasCtx2) {
          canvasDetectedFloat = false;
          for (const base of baseFamilies) {
            canvasCtx2.font = `72px '${fontName}', ${base}`;
            if (Math.abs(canvasCtx2.measureText(span.textContent).width - (baseCanvasWidths[base] ?? 0)) > 0.05) {
              canvasDetectedFloat = true;
              break;
            }
          }
        }
        for (const base of baseFamilies) {
          span.style.fontFamily = `'${fontName}', ${base}`;
          if (Math.abs(span.getBoundingClientRect().width - baseDomWidths[base]) > 0.05) {
            domDetected = true;
            break;
          }
        }
        if (domDetected !== canvasDetectedFloat) {
          domMismatches.push(`${fontName}(canvas=${canvasDetectedFloat},dom=${domDetected})`);
        }
      }
    } catch {
      // ignore
    } finally {
      domHost.remove();
    }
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
  let rangeDiffCount = 0;
  let rangeMaxDelta = 0;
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

    if (typeof document.createRange === "function") {
      try {
        const rangeSpan = document.createElement("span");
        rangeSpan.style.cssText =
          "display:inline-block;white-space:nowrap;font:16px sans-serif;";
        rangeSpan.textContent = "Antidetect DOMRect 0123456789";
        container.appendChild(rangeSpan);
        const elRect = rangeSpan.getBoundingClientRect();
        const elClientRect = rangeSpan.getClientRects()[0];
        const range = document.createRange();
        range.selectNodeContents(rangeSpan);
        const rangeRect = range.getBoundingClientRect();
        const rangeClientRect = range.getClientRects()[0];
        const rangePairs: Array<[number, number]> = [
          [elRect.width, rangeRect.width],
          [elRect.height, rangeRect.height],
          ...(elClientRect
            ? ([
                [elRect.width, elClientRect.width],
                [elRect.height, elClientRect.height],
              ] as Array<[number, number]>)
            : []),
          ...(rangeClientRect
            ? ([
                [elRect.width, rangeClientRect.width],
                [elRect.height, rangeClientRect.height],
              ] as Array<[number, number]>)
            : []),
        ];
        for (const [a, b] of rangePairs) {
          const delta = Math.abs(a - b);
          const tolerance = Math.max(1e-4, Math.max(Math.abs(a), Math.abs(b)) * 1e-6);
          if (delta > tolerance) {
            rangeDiffCount += 1;
            if (delta > rangeMaxDelta) rangeMaxDelta = delta;
          }
        }
      } catch {
        // ignore unsupported Range rect probe
      }
    }
  } catch {
    // ignore
  } finally {
    container.remove();
  }

  const multiScriptFallback: Record<string, { width: number; height: number }> = {};
  try {
    if (document.body) {
      const msContainer = document.createElement("div");
      msContainer.style.cssText =
        "position:absolute;left:-9999px;top:-9999px;visibility:hidden;pointer-events:none;font-family:sans-serif;font-size:16px;line-height:normal;";
      const msSamples: Array<[string, string]> = [
        ["ar", "العربية"],
        ["ja", "日本語"],
        ["hi", "हिन्दी"],
        ["math", "∑∫∂√∞"],
      ];
      const spans: Array<[string, HTMLSpanElement]> = [];
      for (const [key, text] of msSamples) {
        const sp = document.createElement("span");
        sp.style.cssText = "display:inline-block;white-space:nowrap;";
        sp.textContent = text;
        msContainer.appendChild(sp);
        spans.push([key, sp]);
      }
      document.body.appendChild(msContainer);
      for (const [key, sp] of spans) {
        const r = sp.getBoundingClientRect();
        multiScriptFallback[key] = {
          width: Number(r.width.toFixed(3)),
          height: Number(r.height.toFixed(3)),
        };
      }
      msContainer.remove();
    }
  } catch {
    // ignore
  }

  const fontFaceRes = await fontFacePromise;
  const combinedForVersion = Array.from(
    new Set([...fontFaceRes.fontFaceLoadFonts, ...detectedFonts]),
  );
  const inferredFontOsVersion = inferFontOsVersion(combinedForVersion);
  const fontFaceSet = new Set(fontFaceRes.fontFaceLoadFonts);
  const desktopAppFonts = Object.entries(DESKTOP_APP_FONTS)
    .filter(([, reqFonts]) => reqFonts.every((f) => fontFaceSet.has(f)))
    .map(([app]) => app);
  const optionalUnion = new Set([...optionalCanvasDetected, ...fontFaceSet]);
  const optionalFontGroups = {
    macDecorative: MAC_DECORATIVE_GROUP.filter((f) => optionalUnion.has(f)),
    macPt: MAC_PT_GROUP.filter((f) => optionalUnion.has(f)),
    linuxHistoricNoto: LINUX_HISTORIC_NOTO_GROUP.filter((f) => optionalUnion.has(f)),
    linuxMinorityNoto: LINUX_MINORITY_NOTO_GROUP.filter((f) => optionalUnion.has(f)),
  };

  return {
    detectedFonts,
    windowsFonts,
    win11Fonts,
    macosFonts,
    linuxFonts,
    androidFonts,
    multiScriptFallback,
    domCrossCheck: {
      tested: domTested,
      mismatches: domMismatches,
    },
    fontFaceLoadFonts: fontFaceRes.fontFaceLoadFonts,
    fontFaceCheckAlwaysTrue: fontFaceRes.fontFaceCheckAlwaysTrue,
    inferredFontOsVersion,
    desktopAppFonts,
    optionalFontGroups,
    totalTested: allFonts.length,
    clientRects: {
      measured,
      hash,
      repeatDiffCount,
      repeatMaxDelta,
      twinDiffCount,
      twinMaxDelta,
      rangeDiffCount,
      rangeMaxDelta,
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
      uriBackends: { sapi: 0, osx: 0, speechd: 0, appleCom: 0 },
      sampleUris: [],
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
  const uriBackends = { sapi: 0, osx: 0, speechd: 0, appleCom: 0 };
  let localCount = 0;

  for (const voice of list) {
    if (voice.localService) localCount += 1;
    const uriLower = (voice.voiceURI ?? "").toLowerCase();
    if (uriLower.startsWith("urn:moz-tts:sapi:")) {
      uriBackends.sapi += 1;
    } else if (uriLower.startsWith("urn:moz-tts:osx:")) {
      uriBackends.osx += 1;
    } else if (uriLower.startsWith("urn:moz-tts:speechd:")) {
      uriBackends.speechd += 1;
    }
    if (uriLower.includes("com.apple.")) {
      uriBackends.appleCom += 1;
    }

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

  const defVoice = list.find((v) => v.default) ?? null;

  return {
    supported: true,
    loaded,
    total: list.length,
    localCount,
    defaultVoiceName: defVoice ? defVoice.name : null,
    defaultVoiceLang: defVoice ? defVoice.lang : null,
    uriBackends,
    sampleUris: list.slice(0, 6).map((v) => v.voiceURI),
    sampleNames: list.slice(0, 6).map((v) => v.name),
    windowsMatches,
    appleMatches,
    linuxMatches,
  };
}

function measureCssTrigonometric(): {
  cssTrigSin: number | null;
  cssTrigTan: number | null;
} {
  if (typeof document === "undefined" || !document.body) {
    return { cssTrigSin: null, cssTrigTan: null };
  }
  const el = document.createElement("div");
  el.style.cssText =
    "position:fixed;left:-9999px;top:0;visibility:hidden;pointer-events:none;width:calc(sin(1) * 100000px);height:calc(tan(1) * 10000px);";
  try {
    document.body.appendChild(el);
    const cs = getComputedStyle(el);
    const w = parseFloat(cs.width);
    const h = parseFloat(cs.height);
    return {
      cssTrigSin: Number.isFinite(w) && w > 0 ? w : null,
      cssTrigTan: Number.isFinite(h) && h > 0 ? h : null,
    };
  } catch {
    return { cssTrigSin: null, cssTrigTan: null };
  } finally {
    try {
      el.remove();
    } catch {
      // ignore
    }
  }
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
  const mathTanh = Math.tanh(-2e-17);
  const { cssTrigSin, cssTrigTan } = measureCssTrigonometric();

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

  const isGecko = isGeckoEngine();
  let detectedEngine: OsEnvProbeData["jsEngine"]["detectedEngine"] = "unknown";
  if (errorStackStyle === "v8" && evalToStringLength === 33) {
    detectedEngine = "v8";
  } else if (errorStackStyle === "at_symbol") {
    detectedEngine = isGecko || evalToStringLength === 37 ? "spidermonkey" : "other";
  }

  let nullPropertyError: string | null = null;
  try {
    void (null as unknown as { usdfsh: unknown }).usdfsh;
  } catch (e) {
    nullPropertyError = String(e);
  }

  const errorStackTraceLimit =
    typeof (Error as { stackTraceLimit?: unknown }).stackTraceLimit === "number"
      ? (Error as { stackTraceLimit: number }).stackTraceLimit
      : null;
  const hasNavigatorTaintEnabled =
    typeof navigator !== "undefined" &&
    typeof (navigator as { taintEnabled?: unknown }).taintEnabled === "function";
  // SpiderMonkey додає до кожного Error власні fileName/lineNumber/columnNumber;
  // у V8 їх немає.
  let errorGeckoProps: boolean | null = null;
  try {
    const probeErr = new Error("gecko_props") as Error & Record<string, unknown>;
    errorGeckoProps =
      "fileName" in probeErr && "lineNumber" in probeErr && "columnNumber" in probeErr;
  } catch {
    errorGeckoProps = null;
  }

  return {
    detectedEngine,
    evalToStringLength,
    errorStackStyle,
    mathHash,
    mathSamples,
    mathTanh,
    cssTrigSin,
    cssTrigTan,
    nullPropertyError,
    hasToSource: false,
    errorStackTraceLimit,
    hasNavigatorTaintEnabled,
    errorGeckoProps,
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
    const groupKinds = new Map<string, Set<string>>();
    let nonEmptyGroupIdCount = 0;
    for (const d of devices) {
      if (d.kind === "audioinput") audioInput += 1;
      else if (d.kind === "videoinput") videoInput += 1;
      else if (d.kind === "audiooutput") audioOutput += 1;
      const gid = (d.groupId ?? "").trim();
      if (gid.length > 0) {
        nonEmptyGroupIdCount += 1;
        const set = groupKinds.get(gid) ?? new Set<string>();
        set.add(d.kind);
        groupKinds.set(gid, set);
      }
    }
    const duplicateGroupIdAcrossKinds = Array.from(groupKinds.values()).some(
      (kinds) => kinds.has("videoinput") && (kinds.has("audioinput") || kinds.has("audiooutput")),
    );

    return {
      supported: true,
      audioInput,
      videoInput,
      audioOutput,
      total: devices.length,
      duplicateGroupIdAcrossKinds,
      nonEmptyGroupIdCount,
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
    dynamicRange: matchMediaQuery("(dynamic-range: high)")
      ? "high"
      : matchMediaQuery("(dynamic-range: standard)")
        ? "standard"
        : null,
    videoDynamicRange: matchMediaQuery("(video-dynamic-range: high)")
      ? "high"
      : matchMediaQuery("(video-dynamic-range: standard)")
        ? "standard"
        : null,
    update: matchMediaQuery("(update: fast)")
      ? "fast"
      : matchMediaQuery("(update: slow)")
        ? "slow"
        : matchMediaQuery("(update: none)")
          ? "none"
          : null,
    scripting: matchMediaQuery("(scripting: enabled)")
      ? "enabled"
      : matchMediaQuery("(scripting: initial-only)")
        ? "initial-only"
        : matchMediaQuery("(scripting: none)")
          ? "none"
          : null,
    prefersContrast: matchMediaQuery("(prefers-contrast: more)")
      ? "more"
      : matchMediaQuery("(prefers-contrast: less)")
        ? "less"
        : matchMediaQuery("(prefers-contrast: custom)")
          ? "custom"
          : matchMediaQuery("(prefers-contrast: no-preference)")
            ? "no-preference"
            : null,
  };
}

function collectScrollbarWidth(): number | null {
  if (typeof document === "undefined" || !document.body) return null;
  const el = document.createElement("div");
  el.style.cssText =
    "position:fixed;left:-9999px;top:0;width:100px;height:100px;overflow:scroll;visibility:hidden;pointer-events:none;";
  try {
    document.body.appendChild(el);
    return Math.max(0, el.offsetWidth - el.clientWidth);
  } catch {
    return null;
  } finally {
    try {
      el.remove();
    } catch {
      // ignore
    }
  }
}

async function collectMediaCapabilities(): Promise<NonNullable<OsEnvProbeData["mediaCapabilities"]>> {
  const mc =
    typeof navigator !== "undefined"
      ? (navigator as Navigator & {
          mediaCapabilities?: {
            decodingInfo?: (cfg: unknown) => Promise<{ powerEfficient?: boolean }>;
          };
        }).mediaCapabilities
      : undefined;
  if (!mc || typeof mc.decodingInfo !== "function") {
    return {
      supported: false,
      h264PowerEfficient: null,
      vp9PowerEfficient: null,
      av1PowerEfficient: null,
    };
  }
  const probeCodec = async (contentType: string): Promise<boolean | null> => {
    try {
      const res = await Promise.race([
        mc.decodingInfo!({
          type: "media-source",
          video: {
            contentType,
            width: 1920,
            height: 1080,
            bitrate: 4_000_000,
            framerate: 30,
          },
        }),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
      ]);
      return res && typeof res.powerEfficient === "boolean" ? res.powerEfficient : null;
    } catch {
      return null;
    }
  };
  const [h264PowerEfficient, vp9PowerEfficient, av1PowerEfficient] = await Promise.all([
    probeCodec('video/mp4; codecs="avc1.640028"'),
    probeCodec('video/webm; codecs="vp09.00.10.08"'),
    probeCodec('video/mp4; codecs="av01.0.04M.08"'),
  ]);
  return {
    supported: true,
    h264PowerEfficient,
    vp9PowerEfficient,
    av1PowerEfficient,
  };
}

async function collectStorageEstimate(): Promise<{
  quota: number | null;
  usage: number | null;
}> {
  if (
    typeof navigator === "undefined" ||
    !navigator.storage ||
    typeof navigator.storage.estimate !== "function"
  ) {
    return { quota: null, usage: null };
  }
  try {
    const est = await Promise.race([
      navigator.storage.estimate(),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
    ]);
    return {
      quota: typeof est?.quota === "number" ? est.quota : null,
      usage: typeof est?.usage === "number" ? est.usage : null,
    };
  } catch {
    return { quota: null, usage: null };
  }
}

async function collectCpuCoreBenchmark(
  claimedCores: number | null,
): Promise<NonNullable<OsEnvProbeData["cpuBenchmark"]>> {
  const claimed = claimedCores ?? 0;
  if (typeof Worker === "undefined") {
    return {
      supported: false,
      claimedCores: claimed,
      workersSpawned: 0,
      singleMs: null,
      parallelMs: null,
      effectiveCores: null,
      skippedReason: "WebWorker недоступний",
    };
  }
  if (claimed < 2) {
    return {
      supported: false,
      claimedCores: claimed,
      workersSpawned: 0,
      singleMs: null,
      parallelMs: null,
      effectiveCores: null,
      skippedReason: "Менше 2 заявлених ядер",
    };
  }

  const workerCount =
    claimed <= 8 ? Math.min(16, Math.max(claimed * 2, 12)) : Math.min(claimed, 16);
  const src = `
    self.onmessage = function() {
      var t0 = performance.now();
      var x = 0x12345678;
      for (var i = 0; i < 3000000; i++) {
        x = (Math.imul(x ^ (i & 0xff), 0x45d9f3b) + i) | 0;
      }
      postMessage({ ms: performance.now() - t0, x: x });
    };
  `;
  const url = URL.createObjectURL(new Blob([src], { type: "text/javascript" }));
  const workers: Worker[] = [];
  const runOne = (w: Worker): Promise<number> =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("timeout")), 1500);
      w.onmessage = (e: MessageEvent<{ ms?: number }>) => {
        clearTimeout(t);
        resolve(typeof e.data?.ms === "number" ? e.data.ms : 0);
      };
      w.onerror = () => {
        clearTimeout(t);
        reject(new Error("worker error"));
      };
      w.postMessage(1);
    });

  try {
    const singleWorker = new Worker(url);
    workers.push(singleWorker);
    const s1 = await runOne(singleWorker);
    const s2 = await runOne(singleWorker);
    const singleMs = Math.min(s1, s2);
    singleWorker.terminate();
    workers.length = 0;

    for (let i = 0; i < workerCount; i += 1) {
      workers.push(new Worker(url));
    }
    const wallStart = performance.now();
    await Promise.race([
      Promise.all(workers.map((w) => runOne(w))),
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 1500)),
    ]);
    const parallelMs = performance.now() - wallStart;
    const effectiveCores =
      singleMs > 0.2 && parallelMs > 0.2
        ? Number(((singleMs * workerCount) / parallelMs).toFixed(2))
        : null;

    return {
      supported: true,
      claimedCores: claimed,
      workersSpawned: workerCount,
      singleMs: Number(singleMs.toFixed(2)),
      parallelMs: Number(parallelMs.toFixed(2)),
      effectiveCores,
    };
  } catch (e) {
    return {
      supported: false,
      claimedCores: claimed,
      workersSpawned: workerCount,
      singleMs: null,
      parallelMs: null,
      effectiveCores: null,
      skippedReason: e instanceof Error ? e.message : "benchmark error",
    };
  } finally {
    for (const w of workers) {
      try {
        w.terminate();
      } catch {
        // ignore
      }
    }
    URL.revokeObjectURL(url);
  }
}

async function collectOsEnvProbe(): Promise<OsEnvProbeData> {
  const nav = navigator as NavigatorWithHardware;
  const claimedCores =
    typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : null;
  const [voices, mediaDevices, mediaCapabilities, storageEst, cpuBenchmark] = await Promise.all([
    collectVoices(),
    collectMediaDevices(),
    collectMediaCapabilities(),
    collectStorageEstimate(),
    collectCpuCoreBenchmark(claimedCores),
  ]);
  const scr = window.screen as ScreenWithAvailPos | undefined;
  const screenWidth = scr?.width ?? 0;
  const dpr = window.devicePixelRatio ?? 1;
  const colorDepth = scr?.colorDepth ?? 0;
  const bitsPerChannel =
    colorDepth === 30 ? 10 : colorDepth >= 24 ? 8 : Math.max(1, Math.floor(colorDepth / 3));
  const perfMem = (
    typeof performance !== "undefined"
      ? (performance as unknown as { memory?: { jsHeapSizeLimit?: number } }).memory
      : undefined
  );

  return {
    voices,
    screen: {
      width: screenWidth,
      height: scr?.height ?? 0,
      availWidth: scr?.availWidth ?? 0,
      availHeight: scr?.availHeight ?? 0,
      colorDepth,
      pixelDepth: scr?.pixelDepth ?? 0,
      innerWidth: window.innerWidth ?? 0,
      innerHeight: window.innerHeight ?? 0,
      outerWidth: window.outerWidth ?? 0,
      outerHeight: window.outerHeight ?? 0,
      devicePixelRatio: dpr,
      availTop: typeof scr?.availTop === "number" ? scr.availTop : 0,
      availLeft: typeof scr?.availLeft === "number" ? scr.availLeft : 0,
      screenX: typeof window.screenX === "number" ? window.screenX : 0,
      screenY: typeof window.screenY === "number" ? window.screenY : 0,
      orientationType: scr?.orientation?.type ?? null,
      deviceWidthMatches:
        screenWidth > 0 ? matchMediaQuery(`(device-width: ${screenWidth}px)`) : null,
      dprMatches:
        dpr > 0
          ? matchMediaQuery(
              `(min-resolution: ${(dpr - 0.02).toFixed(3)}dppx) and (max-resolution: ${(dpr + 0.02).toFixed(3)}dppx)`,
            )
          : null,
      colorDepthMatches:
        colorDepth > 0
          ? matchMediaQuery(`(color: ${bitsPerChannel})`) ||
            matchMediaQuery(`(min-color: ${bitsPerChannel})`)
          : null,
      documentHidden: document.visibilityState === "hidden",
      // Window Management API: boolean у Chromium, відсутній у Firefox.
      isExtended:
        typeof (scr as { isExtended?: unknown } | undefined)?.isExtended === "boolean"
          ? Boolean((scr as { isExtended?: boolean }).isExtended)
          : null,
    },
    scrollbarWidth: collectScrollbarWidth(),
    mediaCapabilities,
    jsEngine: collectJsEngine(),
    hardware: {
      hardwareConcurrency: claimedCores,
      deviceMemory:
        typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
      maxTouchPoints:
        typeof nav.maxTouchPoints === "number" ? nav.maxTouchPoints : 0,
      hasGetBattery: typeof navigator !== "undefined" && "getBattery" in navigator,
      jsHeapSizeLimit:
        typeof perfMem?.jsHeapSizeLimit === "number" ? perfMem.jsHeapSizeLimit : null,
      storageQuotaBytes: storageEst.quota,
      storageUsageBytes: storageEst.usage,
    },
    cpuBenchmark,
    mediaDevices,
    cssMedia: collectCssMedia(),
    wasmArch: collectWasmArchProbe(),
  };
}

function collectWasmArchProbe(): OsEnvProbeData["wasmArch"] {
  if (typeof WebAssembly === "undefined") {
    return {
      supported: false,
      sqrtNegOneHex: null,
      relaxedTruncNanHex: null,
      relaxedMinHex: null,
      inferredArch: "unknown",
    };
  }
  const runHex = (bytes: number[], fnName: string, args: number[]): string | null => {
    try {
      const mod = new WebAssembly.Module(new Uint8Array(bytes));
      const inst = new WebAssembly.Instance(mod);
      const fn = inst.exports[fnName] as ((...a: number[]) => number) | undefined;
      if (typeof fn !== "function") return null;
      return (fn(...args) >>> 0).toString(16).padStart(8, "0");
    } catch {
      return null;
    }
  };

  // (param f32) -> (result i32): local.get 0, f32.sqrt, i32.reinterpret_f32
  const nanBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60, 0x01, 0x7d,
    0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x07, 0x01, 0x03, 0x6e, 0x61, 0x6e, 0x00,
    0x00, 0x0a, 0x08, 0x01, 0x06, 0x00, 0x20, 0x00, 0x91, 0xbc, 0x0b,
  ];
  // (param f32) -> (result i32): f32x4.splat, i32x4.relaxed_trunc_f32x4_s, i32x4.extract_lane 0
  const simdBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60, 0x01, 0x7d,
    0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, 0x73, 0x69, 0x6d, 0x64,
    0x00, 0x00, 0x0a, 0x0e, 0x01, 0x0c, 0x00, 0x20, 0x00, 0xfd, 0x13, 0xfd, 0x81, 0x02,
    0xfd, 0x1b, 0x00, 0x0b,
  ];
  // (param f32 f32) -> (result i32): splats, f32x4.relaxed_min, extract_lane 0, i32.reinterpret_f32
  const minBytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x02, 0x7d,
    0x7d, 0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, 0x72, 0x6d, 0x69,
    0x6e, 0x00, 0x00, 0x0a, 0x13, 0x01, 0x11, 0x00, 0x20, 0x00, 0xfd, 0x13, 0x20, 0x01,
    0xfd, 0x13, 0xfd, 0x8d, 0x02, 0xfd, 0x1f, 0x00, 0xbc, 0x0b,
  ];

  const sqrtNegOneHex = runHex(nanBytes, "nan", [-1.0]);
  const relaxedTruncNanHex = runHex(simdBytes, "simd", [Number.NaN]);
  const relaxedMinHex = runHex(minBytes, "rmin", [Number.NaN, 1.0]);

  let inferredArch: "arm" | "x86" | "unknown" = "unknown";
  if (sqrtNegOneHex === "7fc00000") {
    inferredArch = "arm";
  } else if (sqrtNegOneHex === "ffc00000") {
    inferredArch = "x86";
  } else if (relaxedTruncNanHex === "80000000") {
    inferredArch = "x86";
  } else if (relaxedTruncNanHex === "00000000" && relaxedMinHex === "7fc00000") {
    inferredArch = "arm";
  }

  return {
    supported: true,
    sqrtNegOneHex,
    relaxedTruncNanHex,
    relaxedMinHex,
    inferredArch,
  };
}

function isGeckoEngine(): boolean {
  return safeCheck(
    () =>
      (typeof CSS !== "undefined" &&
        typeof CSS.supports === "function" &&
        (CSS.supports("-moz-user-select", "none") ||
          CSS.supports("-moz-appearance", "none"))) ||
      (typeof window !== "undefined" && "mozInnerScreenX" in window) ||
      (typeof navigator !== "undefined" && "buildID" in navigator),
  );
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
      !isGeckoEngine());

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

async function collectMediaCodecsProbe(): Promise<MediaCodecsProbeData> {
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
  let rtcVideoMimeTypes: string[] = [];
  let rtcH264Profiles: string[] = [];
  let rtcHasAv1 = false;
  let rtcHasHevc = false;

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
        if (Array.isArray(videoCaps.codecs)) {
          const mimeSet = new Set<string>();
          const h264Set = new Set<string>();
          for (const codec of videoCaps.codecs) {
            const mime = String(codec?.mimeType ?? "")
              .replace(/^video\//i, "")
              .toUpperCase();
            if (
              mime &&
              mime !== "RTX" &&
              mime !== "RED" &&
              mime !== "ULPFEC" &&
              mime !== "FLEXFEC-03"
            ) {
              mimeSet.add(mime);
              if (mime === "AV1" || mime === "AV1X") rtcHasAv1 = true;
              if (mime === "H265" || mime === "HEVC") rtcHasHevc = true;
            }
            const fmtp = String(codec?.sdpFmtpLine ?? "");
            const m = /profile-level-id=([0-9a-fA-F]+)/i.exec(fmtp);
            if (mime === "H264" && m?.[1]) {
              h264Set.add(m[1].toLowerCase());
            }
          }
          rtcVideoMimeTypes = Array.from(mimeSet).slice(0, 12);
          rtcH264Profiles = Array.from(h264Set).slice(0, 10);
        }
      }
    }
  } catch {
    // ignore
  }

  let webcodecs: MediaCodecsProbeData["webcodecs"] = {
    supported: false,
    decodeHw: {},
    decodeSw: {},
    encodeHw: {},
  };
  try {
    const wc = globalThis as unknown as {
      VideoDecoder?: {
        isConfigSupported?: (cfg: {
          codec: string;
          hardwareAcceleration?: string;
        }) => Promise<{ supported?: boolean }>;
      };
      VideoEncoder?: {
        isConfigSupported?: (cfg: {
          codec: string;
          width: number;
          height: number;
          hardwareAcceleration?: string;
        }) => Promise<{ supported?: boolean }>;
      };
    };
    const vdSupported = typeof wc.VideoDecoder?.isConfigSupported === "function";
    const veSupported = typeof wc.VideoEncoder?.isConfigSupported === "function";
    if (vdSupported || veSupported) {
      const decodeHw: Record<string, boolean> = {};
      const decodeSw: Record<string, boolean> = {};
      const encodeHw: Record<string, boolean> = {};
      const defs: Array<[string, string]> = [
        ["h264", "avc1.42E01E"],
        ["vp9", "vp09.00.10.08"],
        ["av1", "av01.0.04M.08"],
        ["hevc", "hvc1.1.6.L93.B0"],
      ];
      const probeTimed = async (p: Promise<{ supported?: boolean }>): Promise<boolean> => {
        try {
          const r = await Promise.race([
            p,
            new Promise<{ supported?: boolean }>((resolve) =>
              setTimeout(() => resolve({ supported: false }), 1000),
            ),
          ]);
          return Boolean(r?.supported);
        } catch {
          return false;
        }
      };

      await Promise.all([
        ...(vdSupported
          ? defs.flatMap(([k, codec]) => [
              probeTimed(
                wc.VideoDecoder!.isConfigSupported!({
                  codec,
                  hardwareAcceleration: "prefer-hardware",
                }),
              ).then((v) => {
                decodeHw[k] = v;
              }),
              probeTimed(
                wc.VideoDecoder!.isConfigSupported!({
                  codec,
                  hardwareAcceleration: "prefer-software",
                }),
              ).then((v) => {
                decodeSw[k] = v;
              }),
            ])
          : []),
        ...(veSupported
          ? defs.slice(0, 3).map(([k, codec]) =>
              probeTimed(
                wc.VideoEncoder!.isConfigSupported!({
                  codec,
                  width: 640,
                  height: 360,
                  hardwareAcceleration: "prefer-hardware",
                }),
              ).then((v) => {
                encodeHw[k] = v;
              }),
            )
          : []),
      ]);
      webcodecs = {
        supported: true,
        decodeHw,
        decodeSw,
        encodeHw,
      };
    }
  } catch {
    // ignore WebCodecs errors
  }

  let eme: MediaCodecsProbeData["eme"] = {
    supported:
      typeof navigator !== "undefined" &&
      typeof navigator.requestMediaKeySystemAccess === "function",
    widevine: null,
    playready: null,
  };
  if (eme.supported) {
    const testKeySystem = async (ks: string): Promise<boolean> => {
      try {
        await Promise.race([
          navigator.requestMediaKeySystemAccess(ks, [
            {
              initDataTypes: ["cenc"],
              videoCapabilities: [{ contentType: 'video/mp4; codecs="avc1.42E01E"' }],
            },
          ]),
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error("eme timeout")), 1200),
          ),
        ]);
        return true;
      } catch {
        return false;
      }
    };
    const [widevine, playready] = await Promise.all([
      testKeySystem("com.widevine.alpha"),
      testKeySystem("com.microsoft.playready.recommendation"),
    ]);
    eme = { supported: true, widevine, playready };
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
    rtcVideoMimeTypes,
    rtcH264Profiles,
    rtcHasAv1,
    rtcHasHevc,
    webcodecs,
    eme,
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
  "AccentColor",
  "AccentColorText",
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
  "SelectedItem",
  "SelectedItemText",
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

const KEY_SYSTEM_COLORS = new Set([
  "Highlight",
  "SelectedItem",
  "AccentColor",
  "ButtonFace",
  "Canvas",
  "ActiveText",
  "LinkText",
]);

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
      systemColors: {},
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
    const systemColors: Record<string, string> = {};
    for (const colorName of CSS_SYSTEM_COLORS) {
      el.style.setProperty("background-color", colorName, "important");
      const val = getComputedStyle(el).backgroundColor;
      colorPairs.push(`${colorName}:${val}`);
      if (KEY_SYSTEM_COLORS.has(colorName)) {
        systemColors[colorName] = val;
      }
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
      systemColors,
      systemFonts,
      inferredOsFromFonts,
    };
  } catch {
    return {
      supported: false,
      colorsCount: 0,
      colorsHash: null,
      fontsHash: null,
      systemColors: {},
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

  const isGecko = isGeckoEngine();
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

function fnv1aHex(data: ArrayLike<number>): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < data.length; i += 1) {
    h ^= data[i] ?? 0;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

async function collectCanvasCrossApiProbe(): Promise<CanvasCrossApiProbeData> {
  const result: CanvasCrossApiProbeData = {
    mainHash: null,
    workerHash: null,
    roundtripHash: null,
    blobRoundtripHash: null,
    iframeHash: null,
    workerBlobRoundtripHash: null,
  };
  const decodeIntoHash = async (src: string): Promise<string | null> => {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("decode"));
      img.src = src;
    });
    const c2 = document.createElement("canvas");
    c2.width = 240;
    c2.height = 60;
    const ctx2 = c2.getContext("2d", { willReadFrequently: true });
    if (!ctx2) return null;
    ctx2.drawImage(img, 0, 0);
    return fnv1aHex(ctx2.getImageData(0, 0, 240, 60).data);
  };
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 240;
    canvas.height = 60;
    // willReadFrequently → програмна растеризація, як і в Worker.
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) return result;
    drawCrossApiScene(ctx);
    result.mainHash = fnv1aHex(ctx.getImageData(0, 0, 240, 60).data);

    // Повні TextMetrics (DirectWrite vs CoreText vs FreeType + стабільність повтору)
    try {
      ctx.font = "16px Arial, sans-serif";
      const tm1 = ctx.measureText("Antidetect TextMetrics 0123456789 🦊");
      const tm2 = ctx.measureText("Antidetect TextMetrics 0123456789 🦊");
      const ascent = Number((tm1.actualBoundingBoxAscent ?? 0).toFixed(4));
      const descent = Number((tm1.actualBoundingBoxDescent ?? 0).toFixed(4));
      const width = Number((tm1.width ?? 0).toFixed(4));
      const repeatDiff =
        Math.abs((tm1.width ?? 0) - (tm2.width ?? 0)) +
        Math.abs((tm1.actualBoundingBoxAscent ?? 0) - (tm2.actualBoundingBoxAscent ?? 0)) +
        Math.abs((tm1.actualBoundingBoxDescent ?? 0) - (tm2.actualBoundingBoxDescent ?? 0));
      result.textMetrics = {
        hash: hashStringHex(`${width}|${ascent}|${descent}`),
        repeatDiff: Number(repeatDiff.toFixed(6)),
        width,
        actualBoundingBoxAscent: ascent,
        actualBoundingBoxDescent: descent,
      };
    } catch {
      // ignore TextMetrics extras
    }

    result.roundtripHash = await decodeIntoHash(canvas.toDataURL("image/png"));

    if (typeof canvas.toBlob === "function") {
      try {
        const blob = await new Promise<Blob | null>((resolve) =>
          canvas.toBlob((b) => resolve(b), "image/png"),
        );
        if (blob) {
          const blobUrl = URL.createObjectURL(blob);
          try {
            result.blobRoundtripHash = await decodeIntoHash(blobUrl);
          } finally {
            URL.revokeObjectURL(blobUrl);
          }
        }
      } catch {
        // ignore toBlob errors
      }
    }

    if (document.body) {
      let iframe: HTMLIFrameElement | null = null;
      try {
        iframe = document.createElement("iframe");
        iframe.style.cssText = "position:fixed;left:-9999px;width:0;height:0;border:0;";
        document.body.appendChild(iframe);
        const iDoc = iframe.contentDocument;
        if (iDoc) {
          const iCanvas = iDoc.createElement("canvas");
          iCanvas.width = 240;
          iCanvas.height = 60;
          const iCtx = iCanvas.getContext("2d", { willReadFrequently: true });
          if (iCtx) {
            drawCrossApiScene(iCtx);
            result.iframeHash = fnv1aHex(iCtx.getImageData(0, 0, 240, 60).data);
          }
        }
      } catch {
        // ignore blocked iframe canvas
      } finally {
        iframe?.remove();
      }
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
    (async () => {
      try {
        const c = new OffscreenCanvas(240, 60);
        const ctx = c.getContext("2d", { willReadFrequently: true });
        drawCrossApiScene(ctx);
        const hash = fnv1aHex(ctx.getImageData(0, 0, 240, 60).data);
        let blobBuffer = null;
        if (typeof c.convertToBlob === "function") {
          try {
            const b = await c.convertToBlob({ type: "image/png" });
            blobBuffer = await b.arrayBuffer();
          } catch {}
        }
        postMessage({ hash, blobBuffer }, blobBuffer ? [blobBuffer] : []);
      } catch (e) {
        postMessage({ error: String(e) });
      }
    })();`;
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  try {
    const worker = new Worker(url);
    const reply = await new Promise<{
      hash?: string;
      blobBuffer?: ArrayBuffer | null;
      error?: string;
    }>((resolve) => {
      const timer = setTimeout(() => resolve({ error: "timeout" }), 3000);
      worker.onmessage = (e: MessageEvent) => {
        clearTimeout(timer);
        resolve(
          e.data as { hash?: string; blobBuffer?: ArrayBuffer | null; error?: string },
        );
      };
      worker.onerror = (e) => {
        clearTimeout(timer);
        resolve({ error: e.message || "worker error" });
      };
    });
    worker.terminate();
    if (reply.hash) {
      result.workerHash = reply.hash;
      if (reply.blobBuffer) {
        const workerBlobUrl = URL.createObjectURL(
          new Blob([reply.blobBuffer], { type: "image/png" }),
        );
        try {
          result.workerBlobRoundtripHash = await decodeIntoHash(workerBlobUrl);
        } catch {
          // ignore decode error
        } finally {
          URL.revokeObjectURL(workerBlobUrl);
        }
      }
    } else {
      result.workerError = reply.error ?? "немає відповіді";
    }
  } catch (e) {
    result.workerError = e instanceof Error ? e.message : "worker error";
  } finally {
    URL.revokeObjectURL(url);
  }
  return result;
}

function collectFormControlsProbe(): FormControlsProbeData {
  if (typeof document === "undefined" || !document.body) {
    return { supported: false, hash: null, controls: {}, zeroSizedControls: [] };
  }
  const wrap = document.createElement("div");
  wrap.style.cssText =
    "position:fixed;left:-9999px;top:0;visibility:hidden;pointer-events:none;all:initial;";
  const specs: Array<[string, () => HTMLElement]> = [
    [
      "select",
      () => {
        const el = document.createElement("select");
        const opt = document.createElement("option");
        opt.textContent = "Option";
        el.appendChild(opt);
        return el;
      },
    ],
    [
      "checkbox",
      () => {
        const el = document.createElement("input");
        el.type = "checkbox";
        return el;
      },
    ],
    [
      "range",
      () => {
        const el = document.createElement("input");
        el.type = "range";
        return el;
      },
    ],
    [
      "date",
      () => {
        const el = document.createElement("input");
        el.type = "date";
        return el;
      },
    ],
    [
      "color",
      () => {
        const el = document.createElement("input");
        el.type = "color";
        return el;
      },
    ],
    [
      "meter",
      () => {
        const el = document.createElement("meter");
        el.value = 0.5;
        return el;
      },
    ],
    [
      "progress",
      () => {
        const el = document.createElement("progress");
        el.value = 0.5;
        return el;
      },
    ],
    [
      "button",
      () => {
        const el = document.createElement("button");
        el.textContent = "OK";
        return el;
      },
    ],
  ];
  const elements: Array<[string, HTMLElement]> = [];
  try {
    for (const [key, mk] of specs) {
      const el = mk();
      wrap.appendChild(el);
      elements.push([key, el]);
    }
    document.body.appendChild(wrap);

    const controls: Record<string, { w: number; h: number; font: string }> = {};
    const zeroSizedControls: string[] = [];
    const hashParts: string[] = [];
    for (const [key, el] of elements) {
      const r = el.getBoundingClientRect();
      const cs = getComputedStyle(el);
      const w = Number(r.width.toFixed(2));
      const h = Number(r.height.toFixed(2));
      const font = cs.fontFamily || "";
      controls[key] = { w, h, font };
      hashParts.push(`${key}:${w}x${h}:${font}`);
      if (w <= 0 || h <= 0) {
        zeroSizedControls.push(key);
      }
    }
    return {
      supported: true,
      hash: hashStringHex(hashParts.join("|")),
      controls,
      zeroSizedControls,
    };
  } catch {
    return { supported: false, hash: null, controls: {}, zeroSizedControls: [] };
  } finally {
    try {
      wrap.remove();
    } catch {
      // ignore
    }
  }
}

function collectEmojiProbe(): EmojiProbeData {
  if (typeof document === "undefined") {
    return { supported: false, hash: null, widths: {}, zwjFlagRatio: null, hasColorPixels: null };
  }
  try {
    const canvas = document.createElement("canvas");
    canvas.width = 48;
    canvas.height = 48;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) {
      return { supported: false, hash: null, widths: {}, zwjFlagRatio: null, hasColorPixels: null };
    }
    ctx.font = "32px sans-serif";
    const samples = ["😀", "🏳️‍🌈", "🐦‍🔥", "🫩"];
    const widths: Record<string, number> = {};
    for (const em of samples) {
      widths[em] = Number(ctx.measureText(em).width.toFixed(3));
    }
    const baseW = widths["😀"] ?? 0;
    const flagW = widths["🏳️‍🌈"] ?? 0;
    const zwjFlagRatio = baseW > 0 ? Number((flagW / baseW).toFixed(3)) : null;

    ctx.clearRect(0, 0, 48, 48);
    ctx.fillText("😀", 4, 34);
    const px = ctx.getImageData(0, 0, 48, 48).data;
    let colorPixels = 0;
    for (let i = 0; i < px.length; i += 4) {
      if ((px[i + 3] ?? 0) > 0 && (px[i] !== px[i + 1] || px[i + 1] !== px[i + 2])) {
        colorPixels += 1;
      }
    }
    const hash = hashStringHex(
      `${Object.entries(widths).map(([k, v]) => `${k}=${v}`).join("|")}|color=${colorPixels > 0}`,
    );
    return {
      supported: true,
      hash,
      widths,
      zwjFlagRatio,
      hasColorPixels: colorPixels > 0,
    };
  } catch {
    return { supported: false, hash: null, widths: {}, zwjFlagRatio: null, hasColorPixels: null };
  }
}

export async function runHardwareProbes(
  onStage?: (stage: string) => void,
): Promise<HardwareSubmission> {
  onStage?.("Збір Canvas, WebGL/WebGPU, Audio, SVG, CSS, Кодеків та ОС...");

  const canvas = collectCanvasProbe();
  const fontsAndRects = await collectFontsAndRectsProbe();
  const formControls = collectFormControlsProbe();
  const emojiProbe = collectEmojiProbe();
  const platformEstimate = collectPlatformEstimateProbe();
  const svgMetrics = collectSvgMetricsProbe();
  const cssSystemStyles = collectCssSystemStylesProbe();

  const [webgl, audio, osEnv, keyboardLayout, mediaCodecs] = await Promise.all([
    collectWebGlGpuProbe(),
    collectAudioProbe(),
    collectOsEnvProbe(),
    collectKeyboardLayoutProbe(),
    collectMediaCodecsProbe(),
  ]);

  const resistance = await collectResistanceProbe();
  const canvasCrossApi = await collectCanvasCrossApiProbe();

  return {
    canvas,
    canvasCrossApi,
    webgl,
    audio,
    fontsAndRects,
    formControls,
    emojiProbe,
    osEnv,
    platformEstimate,
    mediaCodecs,
    svgMetrics,
    cssSystemStyles,
    keyboardLayout,
    resistance,
  };
}
