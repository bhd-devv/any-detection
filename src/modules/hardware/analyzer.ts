import type { HardwareSubmission } from "@/modules/hardware/types";
import type {
  CheckSeverity,
  ClaimedBrowser,
  ClaimedOs,
  NetworkCategory,
  NetworkCheck,
  NetworkCheckDetail,
  PreviousFingerprintSnapshot,
} from "@/modules/network/types";

const STANDARD_SAMPLE_RATES = new Set([
  8000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 88200, 96000, 176400,
  192000, 384000,
]);
const VALID_DEVICE_MEMORY = new Set([0.25, 0.5, 1, 2, 4, 8, 16, 32]);
const CYRILLIC_BASE_LANGS = new Set([
  "uk",
  "ru",
  "be",
  "bg",
  "sr",
  "mk",
  "kk",
  "ky",
  "mn",
  "tg",
  "uz",
]);
const AZERTY_BASE_LANGS = new Set(["fr", "nl", "be"]);

type HardwareCategory = Extract<
  NetworkCategory,
  "canvas_fp" | "webgl_webgpu" | "audio_fp" | "fonts_rects" | "os_env_engine"
>;

const CATEGORY_LABELS: Record<HardwareCategory, string> = {
  canvas_fp: "Canvas 2D & Noise",
  webgl_webgpu: "WebGL / WebGL2 / WebGPU",
  audio_fp: "AudioContext",
  fonts_rects: "Шрифти & ClientRects",
  os_env_engine: "ОС, Екран, Голоси, JS Engine",
};

const WINDOWS_EXCLUSIVE_FONTS = new Set([
  "Segoe UI",
  "MS Gothic",
  "Yu Gothic",
  "Consolas",
]);
const MACOS_EXCLUSIVE_FONTS = new Set([
  "Menlo",
  "Monaco",
  "Geneva",
  "Lucida Grande",
  "Apple Color Emoji",
]);
const LINUX_EXCLUSIVE_FONTS = new Set([
  "Ubuntu",
  "Cantarell",
  "Liberation Sans",
]);

function makeCheck(
  id: string,
  category: HardwareCategory,
  severity: CheckSeverity,
  title: string,
  summary: string,
  details: NetworkCheckDetail[],
): NetworkCheck {
  return {
    id,
    category,
    categoryLabel: CATEGORY_LABELS[category],
    title,
    severity,
    summary,
    details,
  };
}

function detectMajorGpuVendor(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const lower = raw.toLowerCase();
  if (lower.includes("nvidia") || lower.includes("geforce") || lower.includes("rtx") || lower.includes("gtx")) {
    return "nvidia";
  }
  if (lower.includes("amd") || lower.includes("radeon") || lower.includes("ati ")) {
    return "amd";
  }
  if (lower.includes("intel") || lower.includes("uhd") || lower.includes("iris")) {
    return "intel";
  }
  if (lower.includes("apple")) {
    return "apple";
  }
  if (lower.includes("qualcomm") || lower.includes("adreno")) {
    return "qualcomm";
  }
  if (lower.includes("arm") || lower.includes("mali")) {
    return "arm";
  }
  return null;
}

export function analyzeHardwareSignals(input: {
  claimedBrowser: ClaimedBrowser;
  claimedOs: ClaimedOs;
  submission: HardwareSubmission;
  navigatorLanguages?: string[];
  userAgent?: string;
  claimedPlatformVersion?: string | null;
  previousFingerprints?: PreviousFingerprintSnapshot | null;
}): NetworkCheck[] {
  const checks: NetworkCheck[] = [];
  const {
    claimedBrowser,
    claimedOs,
    submission,
    navigatorLanguages,
    userAgent,
    claimedPlatformVersion,
    previousFingerprints,
  } = input;
  const {
    canvas,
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
    canvasCrossApi,
  } = submission;

  // ---------------------------------------------------------------------------
  // 1. Canvas 2D + Noise Detection
  // ---------------------------------------------------------------------------
  const canvasDetails: NetworkCheckDetail[] = [
    { label: "Hash #1 / #2", value: `${canvas.complexHash1 ?? "—"} / ${canvas.complexHash2 ?? "—"}` },
    {
      label: "DataURL стабільний",
      value: canvas.complexDataUrlStable && canvas.solidDataUrlStable ? "так" : "ні",
    },
    {
      label: "Різниця між рендерами",
      value: `${canvas.complexPixelDiffCount} px (max Δ=${canvas.complexMaxChannelDelta})`,
    },
    {
      label: "Шум на суцільній заливці",
      value: `${canvas.solidColorNoisePixels} / ${canvas.solidColorTotalPixels} px`,
    },
    ...(canvas.clearRectNoisePixels !== undefined
      ? [
          {
            label: "clearRect / putImageData / path",
            value: `${canvas.clearRectNoisePixels} / ${canvas.putImageDataDiffPixels ?? 0} px / path=${String(canvas.isPointInPathValid ?? "—")}`,
          },
        ]
      : []),
    ...(canvas.colorSpace
      ? [{ label: "Canvas colorSpace (display-p3)", value: canvas.colorSpace }]
      : []),
  ];

  if (!canvas.supported) {
    checks.push(
      makeCheck(
        "canvas_unsupported",
        "canvas_fp",
        "inaccuracy",
        "Canvas 2D недоступний",
        canvas.error ?? "Не вдалося ініціалізувати Canvas 2D контекст.",
        canvasDetails,
      ),
    );
  } else if (
    !canvas.complexDataUrlStable ||
    canvas.complexPixelDiffCount > 0 ||
    !canvas.solidDataUrlStable
  ) {
    checks.push(
      makeCheck(
        "canvas_dynamic_noise",
        "canvas_fp",
        "problem",
        "Виявлено динамічний шум у Canvas 2D",
        `Два ідентичні рендери повернули різні пікселі (${canvas.complexPixelDiffCount} px, max Δ=${canvas.complexMaxChannelDelta}) або нестабільний toDataURL(). Сильна ознака рандомізації Canvas на кожному виклику (антидетект або розширення).`,
        canvasDetails,
      ),
    );
  } else if (canvas.solidColorNoisePixels > 0) {
    if (claimedBrowser === "firefox") {
      // Firefox Fingerprinting Protection (приватні вікна / ETP Strict) штатно
      // додає сталий у межах сеансу шум Canvas.
      checks.push(
        makeCheck(
          "canvas_firefox_fpp",
          "canvas_fp",
          "inaccuracy",
          "Шум Canvas, сумісний із захистом Firefox",
          `На суцільній заливці змінено ${canvas.solidColorNoisePixels} пікселів. У Firefox це дає вбудований Fingerprinting Protection (приватне вікно або ETP Strict), сталий у межах сеансу. Порівняйте з новим сеансом, щоб відрізнити від антидетекту.`,
          canvasDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "canvas_solid_noise",
          "canvas_fp",
          "problem",
          "Виявлено інжекцію шуму на суцільній заливці Canvas",
          `Область суцільного кольору rgb(60,120,180) містить ${canvas.solidColorNoisePixels} спотворених пікселів — характерний детермінований шум антидетекту на getImageData(). Для підтвердження порівняйте повторне відкриття сторінки й новий сеанс.`,
          canvasDetails,
        ),
      );
    }
  } else {
    checks.push(
      makeCheck(
        "canvas_ok",
        "canvas_fp",
        "ok",
        "Canvas 2D стабільний, випадкового шуму не виявлено",
        `Обидва рендери тексту/емодзі/геометрії ідентичні (${canvas.complexHash1}), суцільна заливка чиста (0 спотворених пікселів). Це виключає лише випадковий шум і шум на заливці: детермінований шум (однаковий у межах сесії, лише на краях антиаліасингу) цей тест не відрізняє від справжнього рендеру.`,
        canvasDetails,
      ),
    );
  }

  // 1a. Canvas colorSpace: Chromium виконує запит { colorSpace: "display-p3" },
  // Firefox (без підтримки широкої гами у 2D) повертає "srgb".
  if (canvas.supported && canvas.colorSpace) {
    const cs = canvas.colorSpace.toLowerCase();
    const csLeak =
      (claimedBrowser === "firefox" && cs === "display-p3") ||
      (claimedBrowser === "chrome" && cs === "srgb");
    if (csLeak) {
      checks.push(
        makeCheck(
          "canvas_colorspace_browser_mismatch",
          "canvas_fp",
          "inaccuracy",
          `Canvas colorSpace "${canvas.colorSpace}" не відповідає ${claimedBrowser === "firefox" ? "Firefox" : "Chrome"}`,
          claimedBrowser === "firefox"
            ? "На запит getContext('2d', { colorSpace: 'display-p3' }) контекст повернув display-p3. Firefox цього не підтримує й лишає srgb — ознака рушія Blink під Firefox UA."
            : "На запит getContext('2d', { colorSpace: 'display-p3' }) контекст лишився srgb. Chrome 111+ завжди виконує цей запит — ознака іншого рушія під Chrome UA.",
          canvasDetails,
        ),
      );
    }
  }

  // 1b. Одна сцена через різні API читання (детермінований шум на краях
  // не дає різниці між двома рендерами, але часто вбудований лише в частину API).
  if (canvasCrossApi && canvasCrossApi.mainHash) {
    const crossDetails: NetworkCheckDetail[] = [
      { label: "getImageData (main)", value: canvasCrossApi.mainHash },
      {
        label: "OffscreenCanvas (Worker)",
        value: canvasCrossApi.workerHash ?? `— (${canvasCrossApi.workerError ?? "недоступно"})`,
      },
      { label: "toDataURL → Image", value: canvasCrossApi.roundtripHash ?? "—" },
      ...(canvasCrossApi.blobRoundtripHash !== undefined
        ? [{ label: "toBlob → Image", value: canvasCrossApi.blobRoundtripHash ?? "—" }]
        : []),
      ...(canvasCrossApi.textMetrics
        ? [
            {
              label: "TextMetrics (W / A / D)",
              value: `${canvasCrossApi.textMetrics.width} / ${canvasCrossApi.textMetrics.actualBoundingBoxAscent} / ${canvasCrossApi.textMetrics.actualBoundingBoxDescent} (Δ=${canvasCrossApi.textMetrics.repeatDiff})`,
            },
          ]
        : []),
    ];
    const workerDiff =
      canvasCrossApi.workerHash !== null && canvasCrossApi.workerHash !== canvasCrossApi.mainHash;
    const roundtripDiff =
      canvasCrossApi.roundtripHash !== null &&
      canvasCrossApi.roundtripHash !== canvasCrossApi.mainHash;
    const blobRoundtripDiff =
      canvasCrossApi.blobRoundtripHash !== undefined &&
      canvasCrossApi.blobRoundtripHash !== null &&
      canvasCrossApi.blobRoundtripHash !== canvasCrossApi.mainHash;
    const textRepeatNoisy = (canvasCrossApi.textMetrics?.repeatDiff ?? 0) > 1e-4;
    const firefoxNoise = claimedBrowser === "firefox" && canvas.solidColorNoisePixels > 0;

    if (workerDiff || roundtripDiff || blobRoundtripDiff) {
      const paths = [
        workerDiff ? "OffscreenCanvas у Worker" : null,
        roundtripDiff ? "toDataURL → Image" : null,
        blobRoundtripDiff ? "toBlob → Image" : null,
      ]
        .filter(Boolean)
        .join(" і ");
      const isHardChromeTamper =
        claimedBrowser === "chrome" && (roundtripDiff || blobRoundtripDiff);
      checks.push(
        makeCheck(
          "canvas_cross_api_mismatch",
          "canvas_fp",
          isHardChromeTamper ? "problem" : "inaccuracy",
          "Та сама сцена Canvas дає різні пікселі через різні API",
          `getImageData у головному потоці відрізняється від шляху ${paths}. ${firefoxNoise ? "У Firefox це пояснює Fingerprinting Protection (шум на заливці теж є)." : "Типово для підміни або детермінованого шуму, вбудованого лише в частину API читання."}`,
          crossDetails,
        ),
      );
    } else if (
      canvasCrossApi.workerHash === null &&
      canvasCrossApi.roundtripHash === null &&
      (canvasCrossApi.blobRoundtripHash ?? null) === null
    ) {
      checks.push(
        makeCheck(
          "canvas_cross_api_unknown",
          "canvas_fp",
          "unknown",
          "Шляхи читання Canvas не порівняно",
          `Немає результату Worker (${canvasCrossApi.workerError ?? "недоступно"}) і PNG-циклу.`,
          crossDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "canvas_cross_api_ok",
          "canvas_fp",
          "ok",
          "Різні API читання Canvas дають ті самі пікселі",
          `getImageData, ${canvasCrossApi.workerHash ? "OffscreenCanvas у Worker, " : ""}${canvasCrossApi.roundtripHash ? "toDataURL → Image" : ""}${canvasCrossApi.blobRoundtripHash ? " і toBlob → Image" : ""} збігаються (${canvasCrossApi.mainHash}).`,
          crossDetails,
        ),
      );
    }

    if (textRepeatNoisy) {
      checks.push(
        makeCheck(
          "canvas_textmetrics_noise",
          "canvas_fp",
          firefoxNoise ? "inaccuracy" : "problem",
          "Виявлено шум у повторних вимірах Canvas TextMetrics",
          `Повторний measureText() дав відхилення Δ=${canvasCrossApi.textMetrics?.repeatDiff} (ознака рандомізації метрик тексту).`,
          crossDetails,
        ),
      );
    }
  }

  // 1c. clearRect blank-space, putImageData -> getImageData known-pixel & isPointInPath traps
  if (
    canvas.supported &&
    ((canvas.clearRectNoisePixels ?? 0) > 0 ||
      (canvas.putImageDataDiffPixels ?? 0) > 0 ||
      canvas.isPointInPathValid === false)
  ) {
    const trapReasons: string[] = [];
    if ((canvas.clearRectNoisePixels ?? 0) > 0) {
      trapReasons.push(`clearRect() містить ${canvas.clearRectNoisePixels} ненульових пікселів`);
    }
    if ((canvas.putImageDataDiffPixels ?? 0) > 0) {
      trapReasons.push(`putImageData()→getImageData() змінив ${canvas.putImageDataDiffPixels} px`);
    }
    if (canvas.isPointInPathValid === false) {
      trapReasons.push("isPointInPath() повернув хибну геометрію");
    }
    const isFirefoxFpp = claimedBrowser === "firefox" && canvas.solidColorNoisePixels > 0;
    checks.push(
      makeCheck(
        "canvas_pixel_trap_tamper",
        "canvas_fp",
        isFirefoxFpp ? "inaccuracy" : "problem",
        "Виявлено шум у буфері Canvas (clearRect / putImageData / isPointInPath)",
        `${trapReasons.join("; ")}. Ознака детермінованого шуму або підміни читання Canvas 2D.`,
        canvasDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 2. WebGL / WebGL2 / WebGPU
  // ---------------------------------------------------------------------------
  const gpuString = `${webgl.unmaskedVendor ?? ""} ${webgl.unmaskedRenderer ?? ""} ${webgl.renderer ?? ""}`;
  const gpuLower = gpuString.toLowerCase();
  const webglDetails: NetworkCheckDetail[] = [
    {
      label: "WebGL1 / WebGL2",
      value: `${webgl.webgl1Supported ? "так" : "ні"} / ${webgl.webgl2Supported ? "так" : "ні"}`,
    },
    { label: "Unmasked Vendor", value: webgl.unmaskedVendor ?? webgl.vendor ?? "—" },
    { label: "Unmasked Renderer", value: webgl.unmaskedRenderer ?? webgl.renderer ?? "—" },
    {
      label: "Ext / MAX_TEXTURE / Samples",
      value: `${webgl.extensionsCount} / ${webgl.maxTextureSize ?? "?"} / MSAA=${webgl.maxSamples ?? "?"}${webgl.aliasedLineWidthRange ? ` (line ${webgl.aliasedLineWidthRange.join("..")})` : ""}`,
    },
    {
      label: "Shader HighFloat (V/F)",
      value: `${webgl.shaderPrecision.vertexHighFloat ?? "?"} | ${webgl.shaderPrecision.fragmentHighFloat ?? "?"}`,
    },
    ...(webgl.shadingLanguageVersion
      ? [{ label: "SHADING_LANGUAGE_VERSION", value: webgl.shadingLanguageVersion }]
      : []),
    ...(webgl.debugShaders?.supported
      ? [
          {
            label: "WEBGL_debug_shaders",
            value: `${webgl.debugShaders.dialect ?? "—"} (${webgl.debugShaders.translatedLength ?? "?"} B)`,
          },
        ]
      : []),
    {
      label: "WebGPU",
      value: webgl.webgpu.adapterAvailable
        ? `${webgl.webgpu.vendor ?? "?"} ${webgl.webgpu.architecture ?? ""} ${webgl.webgpu.device ?? webgl.webgpu.description ?? ""}`.trim()
        : webgl.webgpu.supported
          ? "адаптер не отримано"
          : "не підтримується",
    },
    ...(webgl.readPixelsProbe?.supported
      ? [
          {
            label: "WebGL readPixels (Main / Worker)",
            value: `${webgl.readPixelsProbe.hash1 ?? "—"} / ${webgl.readPixelsProbe.workerHash ?? "—"} (stable=${webgl.readPixelsProbe.stable})`,
          },
        ]
      : []),
    ...(webgl.webgpu.workerVendor || webgl.webgpu.workerArchitecture || webgl.webgpu.limits
      ? [
          {
            label: "WebGPU Worker / Limits",
            value: `${webgl.webgpu.workerVendor ?? "?"} ${webgl.webgpu.workerArchitecture ?? ""} | buf=${webgl.webgpu.limits?.maxBufferSize ? `${Math.round(webgl.webgpu.limits.maxBufferSize / 1e6)}MB` : "?"} bg=${webgl.webgpu.limits?.maxBindGroups ?? "?"}`.trim(),
          },
        ]
      : []),
    ...(webgl.webgpu.features && webgl.webgpu.features.length > 0
      ? [
          {
            label: "WebGPU Compression / MaxTex2D",
            value: `${webgl.webgpu.features.filter((f) => f.startsWith("texture-compression-")).join(", ") || "—"} | ${webgl.webgpu.maxTextureDimension2D ?? "?"}`,
          },
        ]
      : []),
    ...(webgl.compressedTextureFormats && webgl.compressedTextureFormats.length > 0
      ? [
          {
            label: "WebGL Compressed Ext",
            value: webgl.compressedTextureFormats.slice(0, 6).join(", "),
          },
        ]
      : []),
    ...(webgl.maxAnisotropy != null ||
    webgl.maxCubeMapTextureSize != null ||
    webgl.maxColorAttachments != null ||
    webgl.aliasedLineWidthRange != null
      ? [
          {
            label: "WebGL Anisotropy / CubeMap / ColorAtt / LineWidth",
            value: `aniso=${webgl.maxAnisotropy ?? "—"} / cube=${webgl.maxCubeMapTextureSize ?? "—"} / colorAtt=${webgl.maxColorAttachments ?? "—"} / line=${webgl.aliasedLineWidthRange ? webgl.aliasedLineWidthRange.join("..") : "—"}`,
          },
        ]
      : []),
    ...(webgl.webgpu.computeProbe
      ? [
          {
            label: "WebGPU Compute Shader",
            value: webgl.webgpu.computeProbe.supported
              ? `${webgl.webgpu.computeProbe.passed ? "OK" : "FAILED"} (${webgl.webgpu.computeProbe.durationMs ?? "?"} ms, out=[${webgl.webgpu.computeProbe.firstElement ?? "?"}, ${webgl.webgpu.computeProbe.lastElement ?? "?"}])`
              : "unsupported",
          },
        ]
      : []),
    ...(webgl.webgpu.preferredCanvasFormat
      ? [
          {
            label: "WebGPU Canvas Format (Main / Worker)",
            value: `${webgl.webgpu.preferredCanvasFormat} / ${webgl.webgpu.workerPreferredCanvasFormat ?? "—"}`,
          },
        ]
      : []),
  ];

  if (!webgl.webgl1Supported && !webgl.webgl2Supported) {
    checks.push(
      makeCheck(
        "webgl_unsupported",
        "webgl_webgpu",
        "inaccuracy",
        "WebGL та WebGL2 вимкнено або недоступні",
        "Жоден контекст WebGL не ініціалізувався — часто буває при жорсткому блокуванні або headless-оточенні.",
        webglDetails,
      ),
    );
  } else {
    const isSoftwareGpu =
      /swiftshader|llvmpipe|softpipe|microsoft basic render|vmware|virtualbox/i.test(
        gpuString,
      ) || webgl.webgpu.isFallbackAdapter === true;

    const absurdReasons: string[] = [];
    if (
      (claimedOs === "windows" || claimedOs === "linux") &&
      /apple m\d|apple gpu|apple.*metal/i.test(gpuString)
    ) {
      absurdReasons.push(`Apple GPU ("${webgl.unmaskedRenderer}") на ОС ${claimedOs}`);
    }
    if (
      (claimedOs === "windows" || claimedOs === "linux" || claimedOs === "android") &&
      /\bmetal\b/i.test(gpuString)
    ) {
      absurdReasons.push(`ANGLE Metal ("${webgl.unmaskedRenderer}") на ОС ${claimedOs}`);
    }
    if (
      (claimedOs === "macos" ||
        claimedOs === "linux" ||
        claimedOs === "ios" ||
        claimedOs === "android") &&
      /direct3d|d3d11/i.test(gpuString)
    ) {
      absurdReasons.push(`Direct3D/ANGLE D3D11 на ОС ${claimedOs}`);
    }
    if (
      (claimedOs === "windows" || claimedOs === "macos") &&
      /\b(adreno|mali-|powervr)\b/i.test(gpuString)
    ) {
      absurdReasons.push(`Мобільний GPU ("${webgl.unmaskedRenderer}") на десктопі ${claimedOs}`);
    }
    if (
      (claimedOs === "ios" || claimedOs === "android") &&
      /\b(geforce rtx|geforce gtx|radeon rx)\b/i.test(gpuString)
    ) {
      absurdReasons.push(`Десктопний GPU ("${webgl.unmaskedRenderer}") на мобільній ОС ${claimedOs}`);
    }
    const gpuFeatures = new Set(webgl.webgpu.features ?? []);
    const hasGpuBc = gpuFeatures.has("texture-compression-bc");
    const hasGpuAstc = gpuFeatures.has("texture-compression-astc");
    const hasGpuEtc2 = gpuFeatures.has("texture-compression-etc2");

    if (
      claimedOs === "macos" &&
      /nvidia|geforce/i.test(gpuString) &&
      (/arm|apple/i.test(webgl.webgpu.architecture ?? "") ||
        (hasGpuBc && hasGpuAstc && hasGpuEtc2) ||
        /\b(?:rtx|gtx\s*(?:16|20|30|40|50)\d{2})\b/i.test(gpuString))
    ) {
      absurdReasons.push(`NVIDIA GPU ("${webgl.unmaskedRenderer}") на macOS (неможливо на Apple Silicon / сучасній macOS)`);
    }

    const webglVendorNorm = detectMajorGpuVendor(
      webgl.unmaskedVendor ?? webgl.unmaskedRenderer,
    );
    const webgpuVendorNorm = detectMajorGpuVendor(
      `${webgl.webgpu.vendor ?? ""} ${webgl.webgpu.description ?? ""}`,
    );
    const vendorConflict =
      Boolean(webglVendorNorm && webgpuVendorNorm && webglVendorNorm !== webgpuVendorNorm);

    const badAliasedLineWidth =
      Array.isArray(webgl.aliasedLineWidthRange) &&
      (webgl.aliasedLineWidthRange[1] <= 0 ||
        webgl.aliasedLineWidthRange[0] > webgl.aliasedLineWidthRange[1]);
    const lowColorAtt =
      webgl.webgl2Supported &&
      typeof webgl.maxColorAttachments === "number" &&
      webgl.maxColorAttachments < 4;
    const lowAnisotropy =
      typeof webgl.maxAnisotropy === "number" && webgl.maxAnisotropy < 1;

    if (isSoftwareGpu) {
      checks.push(
        makeCheck(
          "webgl_software_renderer",
          "webgl_webgpu",
          "problem",
          "Виявлено софтовий або віртуальний GPU-рендерер",
          `Рендерер "${webgl.unmaskedRenderer ?? webgl.renderer ?? "fallback"}" (або WebGPU fallbackAdapter=${webgl.webgpu.isFallbackAdapter}) вказує на headless-сервер, VM або відсутність апаратного прискорення.`,
          webglDetails,
        ),
      );
    } else if (absurdReasons.length > 0) {
      checks.push(
        makeCheck(
          "webgl_os_gpu_mismatch",
          "webgl_webgpu",
          "problem",
          "Абсурдна зв'язка GPU та заявленої ОС",
          absurdReasons.join("; "),
          webglDetails,
        ),
      );
    } else if (vendorConflict) {
      checks.push(
        makeCheck(
          "webgl_webgpu_conflict",
          "webgl_webgpu",
          "problem",
          "Розбіжність GPU між WebGL та WebGPU",
          `WebGL повідомляє виробника ${webglVendorNorm}, тоді як WebGPU адаптер — ${webgpuVendorNorm}. Антидетект підмінив WebGL, але забув WebGPU.`,
          webglDetails,
        ),
      );
    } else if (
      (webgl.maxTextureSize !== null && webgl.maxTextureSize < 4096) ||
      badAliasedLineWidth ||
      lowColorAtt ||
      lowAnisotropy
    ) {
      checks.push(
        makeCheck(
          "webgl_low_limits",
          "webgl_webgpu",
          "inaccuracy",
          "Підозріло низькі або некоректні ліміти WebGL",
          `maxTexture=${webgl.maxTextureSize}, colorAtt=${webgl.maxColorAttachments ?? "—"}, lineWidth=${webgl.aliasedLineWidthRange?.join("..") ?? "—"}, aniso=${webgl.maxAnisotropy ?? "—"} — нетипово для сучасних відеокарт.`,
          webglDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "webgl_ok",
          "webgl_webgpu",
          "ok",
          "WebGL / WebGL2 / WebGPU профіль узгоджений",
          `Апаратний рендерер (${webgl.unmaskedRenderer ?? webgl.renderer ?? "WebGL"}) відповідає ОС ${claimedOs} без софтової емуляції чи конфліктів з WebGPU.`,
          webglDetails,
        ),
      );
    }

    if (webgl.gl1Gl2Mismatch) {
      checks.push(
        makeCheck(
          "webgl_gl1_gl2_mismatch",
          "webgl_webgpu",
          "problem",
          "Розбіжність GPU між WebGL1 та WebGL2",
          `WebGL1 ("${webgl.gl1UnmaskedRenderer}") ≠ WebGL2 ("${webgl.gl2UnmaskedRenderer}"). Антидетект перехопив лише один з контекстів.`,
          webglDetails,
        ),
      );
    }

    // Перекладений шейдер видає справжній графічний бекенд: Metal існує лише на
    // Apple, HLSL (D3D) — лише на Windows. Решту (GLSL/SPIR-V) не судимо.
    const shaderDialect = webgl.debugShaders?.dialect ?? null;
    if (
      (shaderDialect === "metal" &&
        (claimedOs === "windows" || claimedOs === "linux" || claimedOs === "android")) ||
      (shaderDialect === "hlsl" &&
        (claimedOs === "macos" ||
          claimedOs === "ios" ||
          claimedOs === "linux" ||
          claimedOs === "android"))
    ) {
      checks.push(
        makeCheck(
          "webgl_debug_shaders_os_mismatch",
          "webgl_webgpu",
          "problem",
          `Компілятор шейдерів WebGL видає ${shaderDialect === "metal" ? "Metal (macOS)" : "HLSL/Direct3D (Windows)"} замість ${claimedOs}`,
          `WEBGL_debug_shaders.getTranslatedShaderSource() повернув ${shaderDialect === "metal" ? "Metal-шейдер (metal_stdlib)" : "HLSL-шейдер (SV_Position)"}, що можливо лише на ${shaderDialect === "metal" ? "macOS/iOS" : "Windows"}. Справжній графічний бекенд ОС не збігається із заявленою ${claimedOs}, навіть якщо UNMASKED_RENDERER підмінено.`,
          webglDetails,
        ),
      );
    }

    const slv = webgl.shadingLanguageVersion ?? "";
    if (slv) {
      const hasChromium = /chromium/i.test(slv);
      if (claimedBrowser === "firefox" && hasChromium) {
        checks.push(
          makeCheck(
            "webgl_shading_lang_browser_mismatch",
            "webgl_webgpu",
            "problem",
            "SHADING_LANGUAGE_VERSION містить Chromium під Firefox UA",
            `WebGL повідомляє "${slv}". Позначка Chromium є лише у Blink — Firefox віддає "WebGL GLSL ES x.xx" без неї.`,
            webglDetails,
          ),
        );
      } else if (claimedBrowser === "chrome" && !hasChromium && /webgl glsl es/i.test(slv)) {
        checks.push(
          makeCheck(
            "webgl_shading_lang_browser_mismatch",
            "webgl_webgpu",
            "inaccuracy",
            "SHADING_LANGUAGE_VERSION без позначки Chromium під Chrome UA",
            `WebGL повідомляє "${slv}". Chrome завжди додає "(OpenGL ES GLSL ES x.x Chromium)" — рядок схожий на Firefox або на ручну підміну getParameter.`,
            webglDetails,
          ),
        );
      }
    }

    if (
      webgl.readPixelsProbe?.supported &&
      (!webgl.readPixelsProbe.stable || !webgl.readPixelsProbe.nonEmpty)
    ) {
      checks.push(
        makeCheck(
          "webgl_readpixels_noise",
          "webgl_webgpu",
          "problem",
          !webgl.readPixelsProbe.nonEmpty
            ? "WebGL readPixels() повернув порожній буфер"
            : "Виявлено динамічний шум у WebGL readPixels()",
          !webgl.readPixelsProbe.nonEmpty
            ? "Відрендерений трикутник WebGL повернув однорідні пікселі — ознака заглушки readPixels()."
            : `Два ідентичні рендери WebGL дали різні хеші (${webgl.readPixelsProbe.hash1} vs ${webgl.readPixelsProbe.hash2}) — ознака інжекції шуму в readPixels().`,
          webglDetails,
        ),
      );
    }

    if (
      claimedBrowser === "chrome" &&
      !webgl.unmaskedVendor &&
      !webgl.unmaskedRenderer
    ) {
      checks.push(
        makeCheck(
          "webgl_debug_info_missing",
          "webgl_webgpu",
          "inaccuracy",
          "Відсутній WEBGL_debug_renderer_info у Chrome",
          "Розширення WEBGL_debug_renderer_info не віддало реальний GPU — можливе примусове маскування або блокування.",
          webglDetails,
        ),
      );
    }

    if (webgl.webgpu.workerMismatch) {
      checks.push(
        makeCheck(
          "webgpu_worker_mismatch",
          "webgl_webgpu",
          "problem",
          "Розбіжність WebGPU адаптера між Main Thread і Web Worker",
          `Main (${webgl.webgpu.vendor ?? "—"} / ${webgl.webgpu.architecture ?? "—"}, limitsMismatch=${String(webgl.webgpu.workerLimitsMismatch ?? false)}) ≠ Worker (${webgl.webgpu.workerVendor ?? "—"} / ${webgl.webgpu.workerArchitecture ?? "—"}, features=${webgl.webgpu.workerFeaturesCount ?? "?"}).`,
          webglDetails,
        ),
      );
    }

    if (
      webgl.readPixelsProbe?.supported &&
      webgl.readPixelsProbe.nonEmpty &&
      webgl.readPixelsProbe.workerNonEmpty === true &&
      webgl.readPixelsProbe.hash1 &&
      webgl.readPixelsProbe.workerHash &&
      webgl.readPixelsProbe.hash1 !== webgl.readPixelsProbe.workerHash
    ) {
      const isFirefoxFpp = claimedBrowser === "firefox" && canvas.solidColorNoisePixels > 0;
      checks.push(
        makeCheck(
          "webgl_worker_readpixels_mismatch",
          "webgl_webgpu",
          isFirefoxFpp ? "inaccuracy" : "problem",
          "WebGL readPixels() у Main не збігається з Worker OffscreenCanvas",
          `Main (${webgl.readPixelsProbe.hash1}) ≠ Worker (${webgl.readPixelsProbe.workerHash}). Ознака шуму readPixels, вбудованого лише в контексті вікна.`,
          webglDetails,
        ),
      );
    }

    if (
      webgl.webgl2Supported &&
      !isSoftwareGpu &&
      (claimedOs === "windows" || claimedOs === "macos" || claimedOs === "linux") &&
      webgl.maxSamples === 0
    ) {
      checks.push(
        makeCheck(
          "webgl_msaa_zero",
          "webgl_webgpu",
          "inaccuracy",
          "WebGL2 MAX_SAMPLES === 0 на десктопному GPU",
          "Апаратні GPU на десктопах підтримують MSAA (MAX_SAMPLES >= 4); значення 0 характерне для віртуалізації або софтового рендерера.",
          webglDetails,
        ),
      );
    }

    // WebGPU & WebGL texture-compression OS/GPU matrix + limits + readPixels↔toDataURL
    if (webgl.webgpu.adapterAvailable && gpuFeatures.size > 0 && webgl.webgpu.isFallbackAdapter !== true) {
      const isDesktop = claimedOs === "windows" || claimedOs === "macos" || claimedOs === "linux";
      if ((claimedOs === "windows" || claimedOs === "linux") && hasGpuBc && hasGpuAstc && hasGpuEtc2) {
        checks.push(
          makeCheck(
            "webgpu_compression_os_mismatch",
            "webgl_webgpu",
            "problem",
            "Розширення текстур WebGPU видають Apple Silicon (Metal)",
            `WebGPU одночасно підтримує BC + ASTC + ETC2 — апаратна сигнатура Apple Silicon, несумісна із заявленою ОС ${claimedOs}.`,
            webglDetails,
          ),
        );
      } else if (isDesktop && !hasGpuBc && (hasGpuAstc || hasGpuEtc2)) {
        checks.push(
          makeCheck(
            "webgpu_compression_os_mismatch",
            "webgl_webgpu",
            "problem",
            "Розширення текстур WebGPU належать мобільному GPU",
            `WebGPU підтримує ASTC/ETC2 без BC на десктопній ОС ${claimedOs}.`,
            webglDetails,
          ),
        );
      } else if (claimedOs === "android" && hasGpuBc && !hasGpuAstc && !hasGpuEtc2) {
        checks.push(
          makeCheck(
            "webgpu_compression_os_mismatch",
            "webgl_webgpu",
            "problem",
            "Десктопна компресія текстур BC у WebGPU на Android",
            "Профіль Android містить лише десктопну texture-compression-bc без ASTC/ETC2.",
            webglDetails,
          ),
        );
      }
    } else if (webgl.compressedTextureFormats && webgl.compressedTextureFormats.length > 0 && !isSoftwareGpu) {
      const compLower = webgl.compressedTextureFormats.join(" ").toLowerCase();
      const hasS3tc = compLower.includes("s3tc") || compLower.includes("bptc");
      const hasAstc = compLower.includes("astc");
      const hasEtc = compLower.includes("etc");
      if ((claimedOs === "windows" || claimedOs === "linux") && hasS3tc && hasAstc && hasEtc) {
        checks.push(
          makeCheck(
            "webgl_compression_os_mismatch",
            "webgl_webgpu",
            "inaccuracy",
            "Стиснуті текстури WebGL мають підпис Apple Silicon / мобільного GPU",
            `WebGL одночасно підтримує S3TC + ASTC + ETC на ОС ${claimedOs}.`,
            webglDetails,
          ),
        );
      }
    }

    const webgpuLimitsOutOfRange = Boolean(
      webgl.webgpu.adapterAvailable &&
        webgl.webgpu.limits &&
        ((webgl.webgpu.limits.maxBufferSize !== null &&
          webgl.webgpu.limits.maxBufferSize > 0 &&
          webgl.webgpu.limits.maxBufferSize < 268435456) ||
          (webgl.webgpu.limits.maxBindGroups !== null &&
            webgl.webgpu.limits.maxBindGroups < 4)),
    );
    if (
      webgpuLimitsOutOfRange ||
      (typeof webgl.maxTextureSize === "number" &&
        webgl.maxTextureSize > 0 &&
        typeof webgl.webgpu.maxTextureDimension2D === "number" &&
        webgl.webgpu.maxTextureDimension2D > 0 &&
        (webgl.maxTextureSize > webgl.webgpu.maxTextureDimension2D * 2 ||
          webgl.webgpu.maxTextureDimension2D > webgl.maxTextureSize * 2))
    ) {
      checks.push(
        makeCheck(
          "webgpu_limits_mismatch",
          "webgl_webgpu",
          "inaccuracy",
          "Аномальні або неузгоджені ліміти WebGPU",
          webgpuLimitsOutOfRange
            ? `Ліміти WebGPU нижчі за мінімум специфікації (maxBufferSize=${webgl.webgpu.limits?.maxBufferSize}, maxBindGroups=${webgl.webgpu.limits?.maxBindGroups}).`
            : `WebGL MAX_TEXTURE_SIZE=${webgl.maxTextureSize} проти WebGPU maxTextureDimension2D=${webgl.webgpu.maxTextureDimension2D}.`,
          webglDetails,
        ),
      );
    }

    if (
      webgl.webgpu.adapterAvailable &&
      webgl.webgpu.computeProbe?.supported &&
      !webgl.webgpu.computeProbe.passed
    ) {
      checks.push(
        makeCheck(
          "webgpu_compute_failed",
          "webgl_webgpu",
          "problem",
          "Провал виконання WGSL Compute Shader у WebGPU",
          `WebGPU адаптер (${webgl.webgpu.description ?? webgl.webgpu.vendor ?? "adapter"}) повернув помилку або некоректний результат у compute pass (${webgl.webgpu.computeProbe.error ?? `out=[${webgl.webgpu.computeProbe.firstElement}, ${webgl.webgpu.computeProbe.lastElement}]`}). Ознака мока navigator.gpu.`,
          webglDetails,
        ),
      );
    }

    if (
      webgl.webgpu.preferredCanvasFormat &&
      (claimedOs === "windows" || claimedOs === "macos") &&
      webgl.webgpu.preferredCanvasFormat !== "bgra8unorm"
    ) {
      checks.push(
        makeCheck(
          "webgpu_format_os_mismatch",
          "webgl_webgpu",
          "inaccuracy",
          `Формат WebGPU композитора (${webgl.webgpu.preferredCanvasFormat}) нетиповий для ${claimedOs}`,
          `Нативні підсистеми Windows (Direct3D 12) та macOS (Metal) повертають bgra8unorm у navigator.gpu.getPreferredCanvasFormat(), а отримано "${webgl.webgpu.preferredCanvasFormat}".`,
          webglDetails,
        ),
      );
    }

    if (
      webgl.readPixelsProbe?.supported &&
      (webgl.readPixelsProbe.readPixelsVsDataUrlDiffCount ?? 0) > 16 &&
      (webgl.readPixelsProbe.readPixelsVsDataUrlMaxDelta ?? 0) > 3
    ) {
      const isFirefoxFpp = claimedBrowser === "firefox" && canvas.solidColorNoisePixels > 0;
      checks.push(
        makeCheck(
          "webgl_readpixels_dataurl_mismatch",
          "webgl_webgpu",
          isFirefoxFpp ? "inaccuracy" : "problem",
          "WebGL readPixels() не збігається з canvas.toDataURL()",
          `Розбіжність ${webgl.readPixelsProbe.readPixelsVsDataUrlDiffCount} px (max Δ=${webgl.readPixelsProbe.readPixelsVsDataUrlMaxDelta}) між gl.readPixels() та декодованим toDataURL(). Антидетект вніс шум лише в один із шляхів.`,
          webglDetails,
        ),
      );
    }
    void gpuLower;
  }

  // ---------------------------------------------------------------------------
  // 3. AudioContext + Stability/Noise Detection
  // ---------------------------------------------------------------------------
  const audioDetails: NetworkCheckDetail[] = [
    {
      label: "HW SampleRate / Latency",
      value:
        audio.hardwareSampleRate != null
          ? `${audio.hardwareSampleRate} Hz / base=${audio.baseLatency ?? "?"}s`
          : `${audio.sampleRate ?? "?"} Hz (offline)`,
    },
    { label: "Hash #1 / #2", value: `${audio.hash1 ?? "—"} / ${audio.hash2 ?? "—"}` },
    { label: "Sum #1", value: audio.sum1 !== null ? audio.sum1.toFixed(6) : "—" },
    {
      label: "Відмінності семплів",
      value: `${audio.diffSamplesCount} (max Δ=${audio.maxSampleDiff})`,
    },
    {
      label: "copyFromChannel / Analyser / Iframe",
      value: `${audio.copyFromChannelDiffCount} diff / silent=${audio.analyserSilentUniqueCount ?? "—"} / iframe=${audio.iframeHash ?? "—"}`,
    },
  ];

  if (!audio.supported) {
    checks.push(
      makeCheck(
        "audio_unsupported",
        "audio_fp",
        "inaccuracy",
        "OfflineAudioContext недоступний",
        audio.error ?? "Браузер не повернув результат OfflineAudioContext.",
        audioDetails,
      ),
    );
  } else if (audio.hash1 !== audio.hash2 || audio.diffSamplesCount > 0) {
    checks.push(
      makeCheck(
        "audio_dynamic_noise",
        "audio_fp",
        "problem",
        "Виявлено динамічний шум в OfflineAudioContext",
        `Два ідентичні рендери аудіографа дали різні семпли (${audio.diffSamplesCount}, max Δ=${audio.maxSampleDiff}). Ознака рандомізації аудіо-фінгерпринту.`,
        audioDetails,
      ),
    );
  } else if (audio.sum1 === 0) {
    checks.push(
      makeCheck(
        "audio_zero_buffer",
        "audio_fp",
        "problem",
        "OfflineAudioContext повернув нульовий буфер",
        "Сума амплітуд аудіобуфера дорівнює 0 — підозра на заглушку/блокування аудіостеку.",
        audioDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "audio_ok",
        "audio_fp",
        "ok",
        "OfflineAudioContext стабільний (без шуму)",
        `Обидва прогони дали ідентичний відбиток (${audio.hash1}) без динамічного підмішування шуму.`,
        audioDetails,
      ),
    );
  }

  if (audio.copyFromChannelDiffCount > 0) {
    checks.push(
      makeCheck(
        "audio_copy_channel_mismatch",
        "audio_fp",
        "problem",
        "Розбіжність getChannelData() та copyFromChannel()",
        `Виявлено ${audio.copyFromChannelDiffCount} різних семплів між getChannelData(0) та copyFromChannel(0) — підміна аудіобуфера перехопила лише один із методів.`,
        audioDetails,
      ),
    );
  }

  if (
    audio.analyserSilentUniqueCount !== null &&
    audio.analyserSilentUniqueCount > 1
  ) {
    checks.push(
      makeCheck(
        "audio_analyser_noise",
        "audio_fp",
        "problem",
        "Виявлено шум у AnalyserNode.getFloatFrequencyData()",
        `Невідрендерений AnalyserNode повернув ${audio.analyserSilentUniqueCount} унікальних значень замість одного (-Infinity) — ознака аудіо-підміни розширенням або антидетектом.`,
        audioDetails,
      ),
    );
  }

  if (audio.supported && audio.iframeMismatch) {
    checks.push(
      makeCheck(
        "audio_iframe_mismatch",
        "audio_fp",
        "problem",
        "Розбіжність OfflineAudioContext між Main та Iframe",
        `Аудіобуфер основного вікна (${audio.hash1}) відрізняється від чистого iframe (${audio.iframeHash}). Ознака перехоплення AudioBuffer лише в window.`,
        audioDetails,
      ),
    );
  }

  if (
    (audio.hardwareSampleRate != null && !STANDARD_SAMPLE_RATES.has(audio.hardwareSampleRate)) ||
    (claimedBrowser === "chrome" && audio.baseLatency === 0 && audio.outputLatency === 0)
  ) {
    checks.push(
      makeCheck(
        "audio_hardware_anomaly",
        "audio_fp",
        "inaccuracy",
        "Аномальні параметри апаратного AudioContext",
        audio.hardwareSampleRate != null && !STANDARD_SAMPLE_RATES.has(audio.hardwareSampleRate)
          ? `Нестандартна частота дискретизації AudioContext (${audio.hardwareSampleRate} Hz).`
          : "AudioContext baseLatency === 0 і outputLatency === 0 у Chrome (характерно для віртуального/заглушеного аудіостеку).",
        audioDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 4. System Fonts & ClientRects Noise
  // ---------------------------------------------------------------------------
  const winExclCount = fontsAndRects.windowsFonts.filter((f) =>
    WINDOWS_EXCLUSIVE_FONTS.has(f),
  ).length;
  const macExclCount = fontsAndRects.macosFonts.filter((f) =>
    MACOS_EXCLUSIVE_FONTS.has(f),
  ).length;
  const linExclCount = fontsAndRects.linuxFonts.filter((f) =>
    LINUX_EXCLUSIVE_FONTS.has(f),
  ).length;

  const fontDetails: NetworkCheckDetail[] = [
    {
      label: "Знайдено шрифтів",
      value: `${fontsAndRects.detectedFonts.length} / ${fontsAndRects.totalTested}`,
    },
    {
      label: "Windows шрифти",
      value:
        fontsAndRects.windowsFonts.length > 0
          ? fontsAndRects.windowsFonts.join(", ")
          : "немає",
    },
    {
      label: "macOS шрифти",
      value:
        fontsAndRects.macosFonts.length > 0
          ? fontsAndRects.macosFonts.join(", ")
          : "немає",
    },
    {
      label: "Linux шрифти",
      value:
        fontsAndRects.linuxFonts.length > 0
          ? fontsAndRects.linuxFonts.join(", ")
          : "немає",
    },
    ...(fontsAndRects.androidFonts && fontsAndRects.androidFonts.length > 0
      ? [
          {
            label: "Android шрифти",
            value: fontsAndRects.androidFonts.join(", "),
          },
        ]
      : []),
    ...(fontsAndRects.win11Fonts && fontsAndRects.win11Fonts.length > 0
      ? [
          {
            label: "Windows 11 шрифти",
            value: fontsAndRects.win11Fonts.join(", "),
          },
        ]
      : []),
    ...(fontsAndRects.multiScriptFallback &&
    Object.keys(fontsAndRects.multiScriptFallback).length > 0
      ? [
          {
            label: "Multi-Script Fallback",
            value: Object.entries(fontsAndRects.multiScriptFallback)
              .map(([k, v]) => `${k}=${v.width}x${v.height}`)
              .join(", "),
          },
        ]
      : []),
  ];

  if (
    claimedOs === "windows" &&
    (macExclCount >= 2 || (winExclCount === 0 && linExclCount >= 2))
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не Windows)",
        `Заявлено Windows, але виявлено ${macExclCount >= 2 ? "ексклюзивні macOS-шрифти" : "Linux-шрифти без базових Windows-шрифтів"}.`,
        fontDetails,
      ),
    );
  } else if (
    claimedOs === "macos" &&
    ((macExclCount === 0 && (winExclCount >= 2 || linExclCount >= 2)) || winExclCount >= 3)
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не macOS)",
        `Заявлено macOS, але виявлено сторонні ${winExclCount >= 2 ? "Windows" : "Linux"}-шрифти (macOS=${macExclCount}, win=${winExclCount}).`,
        fontDetails,
      ),
    );
  } else if (
    claimedOs === "linux" &&
    (macExclCount >= 2 || (linExclCount === 0 && winExclCount >= 2))
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не Linux)",
        `Заявлено Linux, але виявлено сторонні ${macExclCount >= 2 ? "macOS" : "Windows"}-шрифти.`,
        fontDetails,
      ),
    );
  } else if (
    claimedOs === "android" &&
    (winExclCount >= 2 || macExclCount >= 2)
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають десктопну ОС замість Android",
        `Заявлено Android, але присутні десктопні ${macExclCount >= 2 ? "macOS" : "Windows"}-шрифти.`,
        fontDetails,
      ),
    );
  } else if (fontsAndRects.detectedFonts.length === 0) {
    checks.push(
      makeCheck(
        "fonts_none_detected",
        "fonts_rects",
        "inaccuracy",
        "Не виявлено жодного системного шрифту зі списку",
        "Можливе блокування метрик тексту або мінімальний контейнер без системних шрифтів.",
        fontDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "fonts_ok",
        "fonts_rects",
        "ok",
        "Набір системних шрифтів відповідає заявленій ОС",
        `Виявлено ${fontsAndRects.detectedFonts.length} шрифтів, узгоджених із платформою ${claimedOs}.`,
        fontDetails,
      ),
    );
  }

  if (
    fontsAndRects.domCrossCheck &&
    fontsAndRects.domCrossCheck.mismatches.length >= 2
  ) {
    checks.push(
      makeCheck(
        "fonts_canvas_dom_mismatch",
        "fonts_rects",
        "problem",
        "Розбіжність шрифтів між Canvas measureText() та DOM getBoundingClientRect()",
        `Часткова підміна метрик шрифтів: ${fontsAndRects.domCrossCheck.mismatches.join(", ")}.`,
        fontDetails,
      ),
    );
  }

  const winMajorVersion = claimedPlatformVersion
    ? Number.parseFloat(claimedPlatformVersion)
    : NaN;
  if (
    claimedOs === "windows" &&
    Number.isFinite(winMajorVersion) &&
    winMajorVersion >= 13 &&
    Array.isArray(fontsAndRects.win11Fonts) &&
    fontsAndRects.win11Fonts.length === 0 &&
    winExclCount >= 2
  ) {
    checks.push(
      makeCheck(
        "fonts_win11_version_mismatch",
        "fonts_rects",
        "inaccuracy",
        "Відсутні ексклюзивні шрифти Windows 11 при platformVersion >= 13",
        `Клієнт заявляє Windows 11 (platformVersion=${claimedPlatformVersion}), але не знайдено жодного системного шрифту Win11 (Segoe UI Variable / Segoe Fluent Icons / Sans Serif Collection).`,
        fontDetails,
      ),
    );
  }

  if (fontsAndRects.multiScriptFallback) {
    const msEntries = Object.entries(fontsAndRects.multiScriptFallback);
    const zeroScripts = msEntries
      .filter(([, m]) => m.width <= 0 || m.height <= 0)
      .map(([k]) => k);
    if (msEntries.length > 0 && zeroScripts.length >= 2) {
      checks.push(
        makeCheck(
          "fonts_multiscript_empty",
          "fonts_rects",
          "inaccuracy",
          "Нульовий рендеринг не-латинських скриптів (Multi-Script Fallback)",
          `Браузер повернув нульову ширину/висоту для ${zeroScripts.join(", ")} — підозра на headless-контейнер без системних шрифтів.`,
          fontDetails,
        ),
      );
    }
  }

  // 4c. Native HTML Form Controls & Emoji OS/Unicode Support
  if (submission.formControls?.supported) {
    const fc = submission.formControls;
    const fonts = Object.values(fc.controls).map((c) => c.font).join(" | ");
    let leakedOs: string | null = null;
    if (
      (claimedOs === "windows" || claimedOs === "linux") &&
      /(-apple-system|AppleSystemUIFont|BlinkMacSystemFont|\.SF\s)/i.test(fonts)
    ) {
      leakedOs = "macOS";
    } else if (
      (claimedOs === "macos" || claimedOs === "linux") &&
      /(Segoe UI|MS Shell Dlg|Microsoft Sans Serif)/i.test(fonts)
    ) {
      leakedOs = "Windows";
    } else if (
      (claimedOs === "windows" || claimedOs === "macos") &&
      Object.values(fc.controls).some((c) =>
        /^"?(?:Ubuntu|Cantarell|DejaVu Sans|Liberation Sans)\b/i.test(c.font),
      )
    ) {
      leakedOs = "Linux";
    }
    const fcDetails: NetworkCheckDetail[] = [
      { label: "Form Controls Hash", value: fc.hash ?? "—" },
      { label: "Zero-sized", value: fc.zeroSizedControls.join(", ") || "немає" },
      { label: "Select / Button Font", value: `${fc.controls.select?.font ?? "—"} / ${fc.controls.button?.font ?? "—"}` },
    ];
    if (leakedOs) {
      checks.push(
        makeCheck(
          "form_controls_os_mismatch",
          "os_env_engine",
          "problem",
          `Системні форми HTML видають ОС ${leakedOs}`,
          `Шрифти нативних елементів (<select>/<button>) належать тулкіту ${leakedOs}, що суперечить заявленій ОС ${claimedOs}.`,
          fcDetails,
        ),
      );
    } else if (fc.zeroSizedControls.length >= 2) {
      checks.push(
        makeCheck(
          "form_controls_os_mismatch",
          "os_env_engine",
          "inaccuracy",
          "Нульові розміри нативних HTML-контролів",
          `Елементи [${fc.zeroSizedControls.join(", ")}] мають нульову геометрію — нетипово для нормального рендерингу.`,
          fcDetails,
        ),
      );
    }
  }

  if (submission.emojiProbe?.supported) {
    const ep = submission.emojiProbe;
    const isWinOrMac = claimedOs === "windows" || claimedOs === "macos";
    if (ep.hasColorPixels === false || (isWinOrMac && (ep.zwjFlagRatio ?? 0) >= 1.75)) {
      checks.push(
        makeCheck(
          "emoji_render_anomaly",
          "fonts_rects",
          "inaccuracy",
          ep.hasColorPixels === false
            ? "Відсутній кольоровий рендеринг Emoji (headless / відсутні шрифти)"
            : "ZWJ Emoji розпадається на кілька гліфів",
          ep.hasColorPixels === false
            ? "Смайл 😀 відрендерився без кольорових пікселів — ознака відсутності системного Emoji-шрифту."
            : `Співвідношення ширини 🏳️‍🌈/😀 = ${ep.zwjFlagRatio} (>= 1.75) свідчить про старий або неповноцінний Emoji-стек ОС.`,
          [
            { label: "Emoji Hash", value: ep.hash ?? "—" },
            { label: "ZWJ Flag Ratio", value: String(ep.zwjFlagRatio ?? "—") },
            { label: "Color Pixels", value: String(ep.hasColorPixels) },
          ],
        ),
      );
    }
  }

  const rects = fontsAndRects.clientRects;
  const rectsDetails: NetworkCheckDetail[] = [
    { label: "Rect Hash", value: rects.hash ?? "—" },
    {
      label: "Розбіжність повторів",
      value: `${rects.repeatDiffCount} (max Δ=${rects.repeatMaxDelta})`,
    },
    {
      label: "Розбіжність twins",
      value: `${rects.twinDiffCount} (max Δ=${rects.twinMaxDelta})`,
    },
    {
      label: "Зразок rect",
      value: rects.sampleRect
        ? `${rects.sampleRect.width} × ${rects.sampleRect.height}`
        : "—",
    },
    ...(rects.rangeDiffCount !== undefined
      ? [
          {
            label: "Element vs Range rect",
            value: `${rects.rangeDiffCount} diff (max Δ=${rects.rangeMaxDelta ?? 0})`,
          },
        ]
      : []),
  ];

  // Допуск для двійників (різні елементи): abs 1e-4 CSS px — float32-похибка
  // layout/transform у Chrome дає ~2e-6. Повторне читання одного елемента має
  // бути бітово стабільним, тому там допуск мінімальний.
  const RECT_TWIN_TOLERANCE = 1e-4;
  const RECT_REPEAT_TOLERANCE = 1e-9;
  const rectsMeasured = rects.measured ?? rects.hash !== null;
  const repeatNoisy = rects.repeatMaxDelta > RECT_REPEAT_TOLERANCE;
  const twinNoisy = rects.twinMaxDelta > RECT_TWIN_TOLERANCE;

  if (!rectsMeasured) {
    checks.push(
      makeCheck(
        "clientrects_unmeasured",
        "fonts_rects",
        "unknown",
        "DOMRect не виміряно",
        "Не вдалося створити тестові елементи — перевірку ClientRects пропущено.",
        rectsDetails,
      ),
    );
  } else if (repeatNoisy) {
    checks.push(
      makeCheck(
        "clientrects_noise",
        "fonts_rects",
        "problem",
        "Повторне читання одного DOMRect дає різні значення",
        `Один і той самий елемент без змін layout повернув різні координати (Δmax=${rects.repeatMaxDelta}). Штатний рушій повертає стабільний результат — ознака рандомізації ClientRects.`,
        rectsDetails,
      ),
    );
  } else if (twinNoisy) {
    checks.push(
      makeCheck(
        "clientrects_twin_noise",
        "fonts_rects",
        "inaccuracy",
        "Ідентичні DOM-елементи мають різні розміри понад допуск",
        `Два однакові елементи в тій самій геометрії відрізняються на ${rects.twinMaxDelta} px (допуск ${RECT_TWIN_TOLERANCE}). Можливий шум ClientRects; потребує повторного запуску для підтвердження.`,
        rectsDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "clientrects_ok",
        "fonts_rects",
        "ok",
        "Метрики DOMRect / getBoundingClientRect() стабільні",
        `Повторні виміри стабільні, різниця двійників ${rects.twinMaxDelta} px у межах допуску ${RECT_TWIN_TOLERANCE}.`,
        rectsDetails,
      ),
    );
  }

  if (rectsMeasured && (rects.rangeDiffCount ?? 0) > 0) {
    checks.push(
      makeCheck(
        "clientrects_range_mismatch",
        "fonts_rects",
        "problem",
        "Розбіжність Element.getBoundingClientRect() та Range.getClientRects()",
        `На тому самому текстовому вузлі Element DOMRect відрізняється від Range DOMRect (${rects.rangeDiffCount} відмінностей, max Δ=${rects.rangeMaxDelta ?? 0} px). Ознака часткового хука ClientRects лише на Element.prototype.`,
        rectsDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 5. OS & Browser Environment: Voices, Screen, Math/JS Engine, Hardware, Media
  // ---------------------------------------------------------------------------
  const { voices, screen, jsEngine, hardware, mediaDevices, cssMedia } = osEnv;

  // 5a. SpeechSynthesis Voices
  const voicesDetails: NetworkCheckDetail[] = [
    { label: "Усього голосів / local", value: `${voices.total} / ${voices.localCount}` },
    { label: "Microsoft / Apple / Linux", value: `${voices.windowsMatches.length} / ${voices.appleMatches.length} / ${voices.linuxMatches.length}` },
    ...(voices.defaultVoiceName || voices.defaultVoiceLang
      ? [
          {
            label: "Голос за замовчуванням",
            value: `${voices.defaultVoiceName ?? "—"} (${voices.defaultVoiceLang ?? "—"})`,
          },
        ]
      : []),
    {
      label: "Приклади",
      value: voices.sampleNames.length > 0 ? voices.sampleNames.join(", ") : "немає",
    },
  ];

  // Голос за замовчуванням — системний голос ОС, тому навіть один
  // дефолтний голос чужої ОС є конфліктом (поріг >= 2 його не ловить).
  const defVoiceName = voices.defaultVoiceName ?? "";
  const defVoiceMicrosoft = /\bmicrosoft\b/i.test(defVoiceName);
  const defVoiceApple =
    voices.defaultVoiceName != null && voices.appleMatches.includes(voices.defaultVoiceName);
  const defVoiceConflict =
    (defVoiceMicrosoft &&
      (claimedOs === "macos" || claimedOs === "ios" || claimedOs === "linux" || claimedOs === "android")) ||
    (defVoiceApple && (claimedOs === "windows" || claimedOs === "linux" || claimedOs === "android"));

  if (defVoiceConflict) {
    checks.push(
      makeCheck(
        "voices_os_mismatch",
        "os_env_engine",
        "problem",
        `Голос за замовчуванням належить ${defVoiceMicrosoft ? "Windows" : "macOS"}, а заявлено ${claimedOs}`,
        `speechSynthesis повертає системний голос за замовчуванням "${defVoiceName}" (${defVoiceMicrosoft ? "Microsoft SAPI/OneCore" : "Apple"}), що не відповідає ОС профілю.`,
        voicesDetails,
      ),
    );
  } else if (
    claimedOs === "windows" &&
    (voices.appleMatches.length >= 2 ||
      (voices.windowsMatches.length === 0 && voices.linuxMatches.length >= 2))
  ) {
    checks.push(
      makeCheck(
        "voices_os_mismatch",
        "os_env_engine",
        "problem",
        "speechSynthesis.getVoices() видає іншу ОС (не Windows)",
        `Заявлено Windows, але голоси належать ${voices.appleMatches.length >= 2 ? "Apple (macOS/iOS)" : "Linux (eSpeak)"}.`,
        voicesDetails,
      ),
    );
  } else if (
    claimedOs === "macos" &&
    voices.windowsMatches.length >= 2
  ) {
    checks.push(
      makeCheck(
        "voices_os_mismatch",
        "os_env_engine",
        "problem",
        `speechSynthesis.getVoices() видає Windows замість ${claimedOs}`,
        `Виявлено голоси Microsoft (${voices.windowsMatches.slice(0, 3).join(", ")}) на профілі ${claimedOs}.`,
        voicesDetails,
      ),
    );
  } else if (
    claimedOs === "linux" &&
    voices.linuxMatches.length === 0 &&
    (voices.appleMatches.length >= 2 || voices.windowsMatches.length >= 2)
  ) {
    checks.push(
      makeCheck(
        "voices_os_mismatch",
        "os_env_engine",
        "problem",
        "speechSynthesis.getVoices() видає macOS/Windows замість Linux",
        "Синтезатори мовлення не відповідають Linux-системі.",
        voicesDetails,
      ),
    );
  } else if (!voices.supported || voices.total === 0) {
    // Порожній список часто є лише ранньою відповіддю до voiceschanged —
    // фіксуємо як брак даних без штрафу.
    checks.push(
      makeCheck(
        "voices_empty",
        "os_env_engine",
        "unknown",
        "Список speechSynthesis.getVoices() порожній",
        voices.loaded === false
          ? "Голоси не завантажилися у вікні очікування (2,5 с). Перевірку пропущено; це не ознака підміни."
          : "API повернуло 0 голосів. Буває в headless, Docker або при блокуванні API — розглядати лише разом з іншими ознаками.",
        voicesDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "voices_ok",
        "os_env_engine",
        "ok",
        "Синтезатори мовлення (speechSynthesis) узгоджені з ОС",
        `Отримано ${voices.total} голос(ів) без конфлікту з платформою ${claimedOs}.`,
        voicesDetails,
      ),
    );
  }

  // 5b. Screen & Window Geometry
  const screenDetails: NetworkCheckDetail[] = [
    { label: "screen (W×H)", value: `${screen.width} × ${screen.height}` },
    { label: "avail (W×H)", value: `${screen.availWidth} × ${screen.availHeight}` },
    { label: "inner (W×H)", value: `${screen.innerWidth} × ${screen.innerHeight}` },
    { label: "outer (W×H)", value: `${screen.outerWidth} × ${screen.outerHeight}` },
    { label: "DPR / Depth", value: `${screen.devicePixelRatio} / ${screen.colorDepth}-bit` },
    {
      label: "availTop / Left / Orient",
      value: `${screen.availTop ?? 0} / ${screen.availLeft ?? 0} / ${screen.orientationType ?? "—"}`,
    },
    ...(screen.deviceWidthMatches !== undefined
      ? [
          {
            label: "matchMedia (W / DPR / Color)",
            value: `${String(screen.deviceWidthMatches)} / ${String(screen.dprMatches ?? "—")} / ${String(screen.colorDepthMatches ?? "—")}`,
          },
        ]
      : []),
  ];

  // screen.isExtended (Window Management API) існує лише в Chromium.
  if (claimedBrowser === "firefox" && typeof screen.isExtended === "boolean") {
    checks.push(
      makeCheck(
        "screen_isextended_browser_leak",
        "os_env_engine",
        "problem",
        "screen.isExtended присутній під Firefox UA",
        `screen.isExtended = ${screen.isExtended}. Цю властивість Window Management API реалізує лише Chromium; у Firefox вона undefined — витік рушія Blink.`,
        screenDetails,
      ),
    );
  }

  // У фоновій вкладці Chrome віддає outerWidth/outerHeight = 0 — це не
  // ознака headless, тому нульові outer-розміри враховуємо лише на видимій сторінці.
  const outerZero = screen.outerWidth <= 0 || screen.outerHeight <= 0;
  const outerZeroExplained = outerZero && screen.documentHidden === true;
  if (
    screen.width <= 0 ||
    screen.height <= 0 ||
    (outerZero && !outerZeroExplained) ||
    screen.availWidth > screen.width ||
    screen.availHeight > screen.height ||
    screen.devicePixelRatio <= 0
  ) {
    checks.push(
      makeCheck(
        "screen_geometry_invalid",
        "os_env_engine",
        "problem",
        "Аномальна або неможлива геометрія екрана / вікна",
        "Нульові розміри outerWidth/outerHeight/screen або avail перевищує повний екран — ознака headless або зламаної підміни Screen.",
        screenDetails,
      ),
    );
  } else if (
    (claimedOs === "windows" &&
      ((screen.availHeight === screen.height && screen.availWidth === screen.width) ||
        (!outerZero &&
          screen.outerWidth === screen.innerWidth &&
          screen.outerHeight === screen.innerHeight))) ||
    // macOS: поза повноекранним режимом рядок меню завжди зменшує availHeight
    // (1050/1080 у Chrome, 1004/1080 у Firefox). Fullscreen (outer≈inner)
    // і фонову вкладку не судимо.
    (claimedOs === "macos" &&
      !outerZero &&
      screen.outerHeight - screen.innerHeight > 1 &&
      screen.availHeight === screen.height)
  ) {
    const isMac = claimedOs === "macos";
    checks.push(
      makeCheck(
        "screen_headless_like",
        "os_env_engine",
        "inaccuracy",
        isMac
          ? "Відсутній рядок меню macOS у screen.availHeight (headless/контейнер)"
          : "Відсутні рамки вікна або панель задач на Windows (headless/fullscreen ознака)",
        isMac
          ? "screen.availHeight === screen.height поза повноекранним режимом. На macOS рядок меню зменшує availHeight; рівність буває лише при автоприховуванні рядка меню або в headless/віртуальному дисплеї."
          : screen.availHeight === screen.height
            ? "screen.availHeight === screen.height (на Windows зазвичай менше через taskbar)."
            : "outerWidth/outerHeight дорівнюють innerWidth/innerHeight (відсутній UI браузера або повноекранний режим).",
        screenDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "screen_geometry_ok",
        "os_env_engine",
        "ok",
        "Геометрія екрана та вікна виглядає природно",
        `Екран ${screen.width}×${screen.height} (avail ${screen.availWidth}×${screen.availHeight}, DPR ${screen.devicePixelRatio}).${outerZeroExplained ? " Сторінка була у фоновій вкладці — outerWidth/Height = 0 штатні й не порівнювались." : ""}`,
        screenDetails,
      ),
    );
  }

  if (
    screen.documentHidden !== true &&
    !(claimedBrowser === "firefox" && resistance.privacyBrowser === "Firefox RFP") &&
    (screen.deviceWidthMatches === false ||
      screen.dprMatches === false ||
      screen.colorDepthMatches === false)
  ) {
    const mmFailed = [
      screen.deviceWidthMatches === false ? "device-width" : null,
      screen.dprMatches === false ? "resolution (DPR)" : null,
      screen.colorDepthMatches === false ? "colorDepth" : null,
    ].filter(Boolean);
    checks.push(
      makeCheck(
        "screen_matchmedia_mismatch",
        "os_env_engine",
        "problem",
        "JS Screen / DPR суперечить CSS matchMedia()",
        `Геттери window.screen/devicePixelRatio не збігаються з CSS Media Queries (${mmFailed.join(", ")}). Антидетект перехопив JS, але не CSS-рушій.`,
        screenDetails,
      ),
    );
  }
  if (
    claimedOs === "windows" &&
    typeof screen.availTop === "number" &&
    screen.availTop >= 20
  ) {
    checks.push(
      makeCheck(
        "screen_availtop_os_mismatch",
        "os_env_engine",
        "inaccuracy",
        `Підозрілий screen.availTop=${screen.availTop}px при заявленій Windows`,
        "Відступ зверху >= 20 px типовий для рядка меню macOS, а не для стандартного робочого столу Windows.",
        screenDetails,
      ),
    );
  }

  // 5c. Math / JS Engine Fingerprint
  const engineDetails: NetworkCheckDetail[] = [
    { label: "Визначений JS рушій", value: jsEngine.detectedEngine },
    { label: "Заявлений браузер", value: claimedBrowser },
    { label: "eval.toString().length", value: String(jsEngine.evalToStringLength) },
    {
      label: "Error.stack стиль",
      value: jsEngine.errorStackStyle,
    },
    { label: "Math Hash", value: jsEngine.mathHash },
    ...(jsEngine.cssTrigSin != null || jsEngine.mathTanh !== undefined
      ? [
          {
            label: "CSS sin / expm1 / tanh",
            value: `${jsEngine.cssTrigSin ?? "—"} / ${jsEngine.mathSamples.expm1} / ${jsEngine.mathTanh ?? "—"}`,
          },
        ]
      : []),
    {
      label: "nullPropertyError / stackTraceLimit / taintEnabled",
      value: `${jsEngine.nullPropertyError ?? "—"} (limit=${jsEngine.errorStackTraceLimit ?? "—"}, taint=${jsEngine.hasNavigatorTaintEnabled ?? "—"})`,
    },
    ...(typeof jsEngine.errorGeckoProps === "boolean"
      ? [
          {
            label: "Error.fileName/lineNumber/columnNumber",
            value: jsEngine.errorGeckoProps ? "є (SpiderMonkey)" : "немає (V8)",
          },
        ]
      : []),
  ];

  const nullErr = jsEngine.nullPropertyError ?? "";
  const isV8NullErr = /Cannot read properties of null/i.test(nullErr);
  const isGeckoNullErr = /is null|can't access property/i.test(nullErr);

  const toSourceMismatch =
    (isV8NullErr && claimedBrowser === "firefox") ||
    (isGeckoNullErr && claimedBrowser === "chrome");

  const stackLimitMismatch =
    typeof jsEngine.errorStackTraceLimit === "number" &&
    ((claimedBrowser === "chrome" && jsEngine.errorStackTraceLimit > 32) ||
      (claimedBrowser === "firefox" && jsEngine.errorStackTraceLimit === 10));
  const taintMismatch =
    typeof jsEngine.hasNavigatorTaintEnabled === "boolean" &&
    ((claimedBrowser === "chrome" && jsEngine.hasNavigatorTaintEnabled) ||
      (claimedBrowser === "firefox" && !jsEngine.hasNavigatorTaintEnabled));

  const geckoErrorPropsMismatch =
    typeof jsEngine.errorGeckoProps === "boolean" &&
    ((claimedBrowser === "chrome" && jsEngine.errorGeckoProps) ||
      (claimedBrowser === "firefox" && !jsEngine.errorGeckoProps));

  // Chrome — лише V8, Firefox — лише SpiderMonkey; будь-який інший рушій
  // (other) під заявою одного з них — підміна.
  const engineMismatch =
    toSourceMismatch ||
    stackLimitMismatch ||
    taintMismatch ||
    geckoErrorPropsMismatch ||
    (claimedBrowser === "chrome" &&
      (jsEngine.detectedEngine === "spidermonkey" || jsEngine.detectedEngine === "other")) ||
    (claimedBrowser === "firefox" &&
      (jsEngine.detectedEngine === "v8" || jsEngine.detectedEngine === "other"));

  if (engineMismatch) {
    checks.push(
      makeCheck(
        "js_engine_mismatch",
        "os_env_engine",
        "problem",
        "JS-рушій (Math / Error.stack / eval) не відповідає заявленому браузеру",
        `Заявлено ${claimedBrowser}, але сигнатури JS-рушія вказують на ${jsEngine.detectedEngine} (evalLen=${jsEngine.evalToStringLength}, stack=${jsEngine.errorStackStyle}).`,
        engineDetails,
      ),
    );
  } else if (jsEngine.detectedEngine === "unknown") {
    checks.push(
      makeCheck(
        "js_engine_unknown",
        "os_env_engine",
        "inaccuracy",
        "Не вдалося однозначно визначити JS-рушій",
        "Нетиповий формат Error.stack або довжина eval.toString().",
        engineDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "js_engine_ok",
        "os_env_engine",
        "ok",
        `JS-рушій (${jsEngine.detectedEngine}) відповідає браузеру`,
        `Math-константи (${jsEngine.mathHash}) та формат Error.stack узгоджуються з ${claimedBrowser}.`,
        engineDetails,
      ),
    );
  }

  const brokenMath =
    !Number.isFinite(jsEngine.mathSamples.acos) ||
    !Number.isFinite(jsEngine.mathSamples.expm1) ||
    Math.abs(jsEngine.mathSamples.expm1 - (Math.E - 1)) > 1e-6 ||
    jsEngine.cssTrigSin === 0 ||
    jsEngine.cssTrigTan === 0;
  if (brokenMath) {
    checks.push(
      makeCheck(
        "js_math_engine_mismatch",
        "os_env_engine",
        "problem",
        "Спотворені результати Math / CSS тригонометрії",
        "Обчислення Math або CSS trig (sin/tan) відхиляються від математичних еталонів — ознака шуму або перехоплення Math-прототипу.",
        engineDetails,
      ),
    );
  }

  // 5d. Hardware, MediaDevices & CSS Media Queries
  const hwDetails: NetworkCheckDetail[] = [
    {
      label: "CPU / RAM / Touch",
      value: `${hardware.hardwareConcurrency ?? "?"} cores • ${hardware.deviceMemory ?? "?"} GB • ${hardware.maxTouchPoints} touch`,
    },
    {
      label: "MediaDevices (in/cam/out)",
      value: mediaDevices.supported
        ? `${mediaDevices.audioInput} / ${mediaDevices.videoInput} / ${mediaDevices.audioOutput} (усього ${mediaDevices.total})`
        : (mediaDevices.error ?? "недоступно"),
    },
    {
      label: "CSS pointer / hover / gamut / range",
      value: `${cssMedia.pointer} / ${cssMedia.hover} / ${cssMedia.colorGamut}${cssMedia.dynamicRange ? ` / ${cssMedia.dynamicRange}` : ""}`,
    },
    ...(cssMedia.update || cssMedia.scripting
      ? [
          {
            label: "CSS update / scripting / contrast",
            value: `${cssMedia.update ?? "—"} / ${cssMedia.scripting ?? "—"} / ${cssMedia.prefersContrast ?? "—"}`,
          },
        ]
      : []),
    ...(hardware.hasGetBattery !== undefined || hardware.jsHeapSizeLimit != null
      ? [
          {
            label: "Battery / Heap / Quota (Usage)",
            value: `${String(hardware.hasGetBattery ?? "—")} / ${hardware.jsHeapSizeLimit != null ? `${Math.round(hardware.jsHeapSizeLimit / 1e6)}MB` : "—"} / ${hardware.storageQuotaBytes != null ? `${Math.round(hardware.storageQuotaBytes / 1e9)}GB` : "—"}${hardware.storageUsageBytes != null ? ` (${Math.round(hardware.storageUsageBytes / 1e6)}MB used)` : ""}`,
          },
        ]
      : []),
    ...(osEnv.cpuBenchmark?.supported
      ? [
          {
            label: "Worker CPU Bench",
            value: `claimed=${osEnv.cpuBenchmark.claimedCores}, eff≈${osEnv.cpuBenchmark.effectiveCores ?? "?"} (1w=${osEnv.cpuBenchmark.singleMs}ms, ${osEnv.cpuBenchmark.workersSpawned}w=${osEnv.cpuBenchmark.parallelMs}ms)`,
          },
        ]
      : []),
  ];

  const isMobileOs = claimedOs === "android" || claimedOs === "ios";
  const isDesktopOs =
    claimedOs === "windows" || claimedOs === "macos" || claimedOs === "linux";

  let hwAnyIssue = false;

  if (
    isMobileOs &&
    hardware.maxTouchPoints === 0 &&
    cssMedia.pointer === "fine" &&
    cssMedia.hover === "hover"
  ) {
    hwAnyIssue = true;
    checks.push(
      makeCheck(
        "input_mobile_desktop_mismatch",
        "os_env_engine",
        "problem",
        "Мобільна ОС із десктопним вводом (pointer: fine, 0 touch points)",
        `Профіль видає себе за ${claimedOs}, але має 0 точок дотику та мишачі CSS Media Queries (pointer: fine, hover: hover).`,
        hwDetails,
      ),
    );
  } else if (
    isDesktopOs &&
    cssMedia.pointer === "coarse" &&
    cssMedia.hover === "none"
  ) {
    hwAnyIssue = true;
    checks.push(
      makeCheck(
        "input_desktop_touch_mismatch",
        "os_env_engine",
        "inaccuracy",
        "Десктопна ОС із сенсорним primary pointer (coarse, hover: none)",
        `Для ${claimedOs} нетипова відсутність hover та coarse-покажчик (можливий планшет або емуляція в DevTools).`,
        hwDetails,
      ),
    );
  }

  if (
    isDesktopOs &&
    claimedBrowser === "chrome" &&
    mediaDevices.supported &&
    mediaDevices.total === 0
  ) {
    hwAnyIssue = true;
    checks.push(
      makeCheck(
        "media_devices_empty",
        "os_env_engine",
        "inaccuracy",
        "navigator.mediaDevices повернув 0 пристроїв",
        "Повна відсутність аудіо/відео пристроїв у десктопному Chromium часто буває у VM/Docker або при приховуванні медіа-пристроїв.",
        hwDetails,
      ),
    );
  }

  if (mediaDevices.duplicateGroupIdAcrossKinds) {
    hwAnyIssue = true;
    checks.push(
      makeCheck(
        "media_devices_mock_groupid",
        "os_env_engine",
        "inaccuracy",
        "Нетиповий groupId у navigator.mediaDevices.enumerateDevices()",
        "Один і той самий непустий groupId прив'язаний і до камери, і до аудіопристроїв — типова ознака синтетичного моку MediaDevices.",
        hwDetails,
      ),
    );
  }

  if (
    hardware.hardwareConcurrency !== null &&
    (hardware.hardwareConcurrency <= 1 || hardware.hardwareConcurrency > 128)
  ) {
    hwAnyIssue = true;
    checks.push(
      makeCheck(
        "hardware_cores_unusual",
        "os_env_engine",
        "inaccuracy",
        `Нетипова кількість CPU ядер (${hardware.hardwareConcurrency})`,
        "Значення hardwareConcurrency виходить за межі типових споживчих пристроїв.",
        hwDetails,
      ),
    );
  }

  if (!hwAnyIssue) {
    checks.push(
      makeCheck(
        "hardware_media_ok",
        "os_env_engine",
        "ok",
        "Апаратні метрики, MediaDevices та CSS Media узгоджені",
        `CPU/RAM, пристрої введення (${cssMedia.pointer}/${cssMedia.hover}) і MediaDevices (${mediaDevices.total}) відповідають профілю ${claimedOs}.`,
        hwDetails,
      ),
    );
  }

  if (
    hardware.deviceMemory !== null &&
    (claimedBrowser === "firefox" || !VALID_DEVICE_MEMORY.has(hardware.deviceMemory))
  ) {
    checks.push(
      makeCheck(
        "hardware_device_memory_invalid",
        "os_env_engine",
        "problem",
        claimedBrowser === "firefox"
          ? "Витік navigator.deviceMemory у профілі Firefox"
          : `Некоректне значення navigator.deviceMemory (${hardware.deviceMemory})`,
        claimedBrowser === "firefox"
          ? "Firefox не реалізує navigator.deviceMemory — ознака Chromium із підміненим User-Agent."
          : `Специфікація квантує deviceMemory степенями двійки (0.25..32), отримано ${hardware.deviceMemory}.`,
        hwDetails,
      ),
    );
  }

  if (
    claimedBrowser === "firefox" &&
    (hardware.hasGetBattery === true || (hardware.jsHeapSizeLimit ?? null) !== null)
  ) {
    checks.push(
      makeCheck(
        "runtime_env_browser_mismatch",
        "os_env_engine",
        "problem",
        "Chromium-ексклюзивні API середовища (getBattery / performance.memory) під UA Firefox",
        `Заявлено Firefox, але виявлено Chromium-API: ${[
          hardware.hasGetBattery ? "navigator.getBattery" : null,
          hardware.jsHeapSizeLimit != null ? "performance.memory" : null,
        ]
          .filter(Boolean)
          .join(", ")}.`,
        hwDetails,
      ),
    );
  }

  if (
    claimedBrowser === "chrome" &&
    typeof hardware.storageQuotaBytes === "number" &&
    hardware.storageQuotaBytes > 0 &&
    hardware.storageQuotaBytes < 256 * 1024 * 1024
  ) {
    checks.push(
      makeCheck(
        "storage_quota_low",
        "os_env_engine",
        "inaccuracy",
        `Низька квота сховища (${Math.round(hardware.storageQuotaBytes / (1024 * 1024))} МБ)`,
        "Мала квота navigator.storage.estimate() типова для режиму інкогніто або ефемерного контейнера.",
        hwDetails,
      ),
    );
  }

  if (
    osEnv.cpuBenchmark?.supported &&
    !resistance.timerPrecisionReduced &&
    osEnv.cpuBenchmark.claimedCores >= 16 &&
    osEnv.cpuBenchmark.effectiveCores !== null &&
    osEnv.cpuBenchmark.effectiveCores < Math.max(2, osEnv.cpuBenchmark.claimedCores * 0.15)
  ) {
    checks.push(
      makeCheck(
        "hardware_cores_bench_mismatch",
        "os_env_engine",
        "inaccuracy",
        `Паралельний тест Worker (~${osEnv.cpuBenchmark.effectiveCores} ядер) значно нижчий за ${osEnv.cpuBenchmark.claimedCores}`,
        "Заявлена велика кількість ядер не підтверджується паралельним обчисленням у Web Workers (можливий спуфінг hardwareConcurrency або слабкий VPS).",
        hwDetails,
      ),
    );
  }

  if (cssMedia.update === "none" || cssMedia.scripting === "none") {
    checks.push(
      makeCheck(
        "css_media_env_anomaly",
        "os_env_engine",
        "inaccuracy",
        "Аномальні CSS Media Queries середовища (update / scripting)",
        `Зафіксовано update=${cssMedia.update ?? "—"}, scripting=${cssMedia.scripting ?? "—"} у живому JS-середовищі.`,
        hwDetails,
      ),
    );
  }

  // 5e. Scrollbar width & MediaCapabilities
  if (
    claimedOs === "windows" &&
    typeof osEnv.scrollbarWidth === "number" &&
    osEnv.scrollbarWidth === 0
  ) {
    checks.push(
      makeCheck(
        "scrollbar_os_mismatch",
        "os_env_engine",
        "inaccuracy",
        "Нульовий скролбар (0 px) при заявленій Windows",
        "На Windows класичні смуги прокрутки мають товщину ~17 px, тоді як 0 px характерно для overlay-скролбарів macOS або мобільних ОС.",
        [{ label: "Scrollbar Width", value: `${osEnv.scrollbarWidth} px` }],
      ),
    );
  }

  const hasHardwareGpu =
    Boolean(webgl.unmaskedRenderer) &&
    !/swiftshader|llvmpipe|softpipe|microsoft basic|vmware|virtualbox/i.test(
      webgl.unmaskedRenderer ?? "",
    );
  if (
    isDesktopOs &&
    hasHardwareGpu &&
    osEnv.mediaCapabilities?.supported &&
    osEnv.mediaCapabilities.h264PowerEfficient === false &&
    osEnv.mediaCapabilities.vp9PowerEfficient === false
  ) {
    checks.push(
      makeCheck(
        "media_capabilities_software",
        "os_env_engine",
        "inaccuracy",
        "Відсутнє апаратне декодування H.264/VP9 при заявленому GPU",
        `MediaCapabilities.decodingInfo() повідомляє powerEfficient=false для H.264 і VP9 попри апаратний WebGL ("${webgl.unmaskedRenderer}"). Буває у VM, контейнерах або при підміні GPU.`,
        [
          { label: "H.264 powerEfficient", value: String(osEnv.mediaCapabilities.h264PowerEfficient) },
          { label: "VP9 powerEfficient", value: String(osEnv.mediaCapabilities.vp9PowerEfficient) },
          { label: "AV1 powerEfficient", value: String(osEnv.mediaCapabilities.av1PowerEfficient) },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 6. Platform Estimate & Browser Features Bitmask (CreepJS + fpscanner)
  // ---------------------------------------------------------------------------
  const platformDetails: NetworkCheckDetail[] = [
    {
      label: "Blink / SecureContext",
      value: `${platformEstimate.isBlink} / ${platformEstimate.isSecureContext}`,
    },
    {
      label: "Оцінена ОС / Score",
      value: platformEstimate.estimatedOs
        ? `${platformEstimate.estimatedOs} (${platformEstimate.highestScore ?? "?"})`
        : "не-Blink",
    },
    {
      label: "Заявлена ОС / Score",
      value: `${claimedOs} (${platformEstimate.scores[claimedOs] ?? "—"})`,
    },
    { label: `Features Bitmask (${platformEstimate.featuresBitmask.length}b)`, value: platformEstimate.featuresBitmask },
  ];

  if (platformEstimate.flags.windowBuffer) {
    checks.push(
      makeCheck(
        "features_node_buffer",
        "os_env_engine",
        "problem",
        "Виявлено window.Buffer (середовище Node / Electron)",
        "Глобальний об'єкт window.Buffer не існує в реальному браузері — прямий маркер модифікованого середовища або інжекту Node/Electron.",
        platformDetails,
      ),
    );
  } else if (
    claimedBrowser === "chrome" &&
    platformEstimate.flags.mozPrefixed
  ) {
    checks.push(
      makeCheck(
        "features_engine_conflict",
        "os_env_engine",
        "problem",
        "Конфлікт API рушія (Gecko-прапорці в Chrome)",
        "Заявлено Chrome, але виявлено ексклюзивну властивість Firefox (navigator.mozGetUserMedia).",
        platformDetails,
      ),
    );
  } else if (
    platformEstimate.isBlink &&
    platformEstimate.isSecureContext &&
    platformEstimate.estimatedOs &&
    platformEstimate.highestScore !== null
  ) {
    const claimedScore = platformEstimate.scores[claimedOs];
    if (
      claimedScore !== undefined &&
      platformEstimate.estimatedOs !== claimedOs &&
      platformEstimate.highestScore >= 0.9 &&
      platformEstimate.highestScore - claimedScore >= 0.08
    ) {
      checks.push(
        makeCheck(
          "platform_bitmask_os_mismatch",
          "os_env_engine",
          "problem",
          "Blink Feature Bitmask видає іншу операційну систему",
          `За набором Blink API (BarcodeDetector, EyeDropper, HID, Serial, downlinkMax, setAppBadge) браузер відповідає ОС ${platformEstimate.estimatedOs} (${platformEstimate.highestScore}), а заявлено ${claimedOs} (${claimedScore}).`,
          platformDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "platform_bitmask_ok",
          "os_env_engine",
          "ok",
          "Blink Feature Bitmask узгоджується із заявленою ОС",
          `Профіль нативних Blink API (${platformEstimate.estimatedOs ?? claimedOs}) відповідає заявленій платформі ${claimedOs}.`,
          platformDetails,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 7. Media Codecs (fpscanner)
  // ---------------------------------------------------------------------------
  const codecsDetails: NetworkCheckDetail[] = [
    {
      label: "H.264 / AAC / VP8",
      value: `${mediaCodecs.supportsH264} / ${mediaCodecs.supportsAac} / ${mediaCodecs.supportsVp8}`,
    },
    {
      label: "canPlayType (A/V)",
      value: `${mediaCodecs.audioCanPlayTypeHash ?? "—"} / ${mediaCodecs.videoCanPlayTypeHash ?? "—"}`,
    },
    {
      label: "MediaSource (A/V)",
      value: mediaCodecs.hasMediaSource
        ? `${mediaCodecs.audioMediaSourceHash ?? "—"} / ${mediaCodecs.videoMediaSourceHash ?? "—"}`
        : "недоступно",
    },
    {
      label: "RTC codecs (A/V)",
      value: `${mediaCodecs.rtcAudioCodecCount ?? "—"} (${mediaCodecs.rtcAudioCapabilitiesHash ?? "—"}) / ${mediaCodecs.rtcVideoCodecCount ?? "—"} (${mediaCodecs.rtcVideoCapabilitiesHash ?? "—"})`,
    },
    ...(mediaCodecs.rtcVideoMimeTypes && mediaCodecs.rtcVideoMimeTypes.length > 0
      ? [
          {
            label: "RTC Video Профілі",
            value: `${mediaCodecs.rtcVideoMimeTypes.join(", ")} (AV1=${mediaCodecs.rtcHasAv1 ?? false}, HEVC=${mediaCodecs.rtcHasHevc ?? false}, H264=${mediaCodecs.rtcH264Profiles?.slice(0, 4).join("/") || "—"})`,
          },
        ]
      : []),
    ...(mediaCodecs.webcodecs?.supported
      ? [
          {
            label: "WebCodecs HW Decode / Encode",
            value: `decHW(H264=${Boolean(mediaCodecs.webcodecs.decodeHw.h264)},VP9=${Boolean(mediaCodecs.webcodecs.decodeHw.vp9)},AV1=${Boolean(mediaCodecs.webcodecs.decodeHw.av1)},HEVC=${Boolean(mediaCodecs.webcodecs.decodeHw.hevc)}) | encHW(H264=${Boolean(mediaCodecs.webcodecs.encodeHw.h264)})`,
          },
        ]
      : []),
  ];

  if (
    !mediaCodecs.supportsH264 &&
    !mediaCodecs.supportsAac &&
    !mediaCodecs.supportsVp8
  ) {
    checks.push(
      makeCheck(
        "codecs_all_blocked",
        "os_env_engine",
        "problem",
        "Усі базові аудіо- та відеокодеки заблоковані",
        "Браузер не підтримує ані H.264, ані AAC, ані VP8 — ознака обрізаного headless-контейнера або жорсткої заглушки медіа-API.",
        codecsDetails,
      ),
    );
  } else if (
    claimedBrowser === "chrome" &&
    !mediaCodecs.supportsH264 &&
    !mediaCodecs.supportsAac &&
    mediaCodecs.supportsVp8
  ) {
    checks.push(
      makeCheck(
        "codecs_chromium_no_proprietary",
        "os_env_engine",
        "inaccuracy",
        "Відсутні пропрієтарні кодеки H.264/AAC у Chromium",
        "Підтримується лише відкритий VP8 без H.264 та AAC — типова відмінність голого Chromium (Playwright / Headless) від офіційного Google Chrome.",
        codecsDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "media_codecs_ok",
        "os_env_engine",
        "ok",
        "Медіакодеки (canPlayType / MediaSource / WebRTC) в нормі",
        "Підтримка відео- та аудіокодеків і WebRTC RTCRtpReceiver capabilities відповідає повноцінному браузеру.",
        codecsDetails,
      ),
    );
  }

  if (mediaCodecs.rtcVideoCodecCount === 0 || mediaCodecs.rtcAudioCodecCount === 0) {
    checks.push(
      makeCheck(
        "codecs_rtc_empty",
        "os_env_engine",
        "inaccuracy",
        "Порожні WebRTC RTCRtpReceiver capabilities",
        `Кількість WebRTC кодеків audio=${mediaCodecs.rtcAudioCodecCount}, video=${mediaCodecs.rtcVideoCodecCount} — підозра на урізаний headless/медіа-стек.`,
        codecsDetails,
      ),
    );
  }

  if (
    Array.isArray(mediaCodecs.rtcVideoMimeTypes) &&
    mediaCodecs.rtcVideoMimeTypes.length > 0 &&
    !mediaCodecs.rtcVideoMimeTypes.some((m) => m === "H264" || m === "VP8" || m === "VP9")
  ) {
    checks.push(
      makeCheck(
        "codecs_webrtc_profile_anomaly",
        "os_env_engine",
        "inaccuracy",
        "Аномальний профіль WebRTC відеокодеків",
        `RTCRtpReceiver не містить стандартних відеокодеків H264/VP8/VP9 (${mediaCodecs.rtcVideoMimeTypes.join(", ")}) — ознака обрізаного або підміненого медіастеку.`,
        codecsDetails,
      ),
    );
  }

  const wc = mediaCodecs.webcodecs;
  if (
    wc?.supported &&
    (claimedOs === "windows" || claimedOs === "macos") &&
    !/swiftshader|llvmpipe|softpipe|basic render/i.test(
      webgl.unmaskedRenderer ?? webgl.renderer ?? "",
    ) &&
    !wc.decodeHw.h264 &&
    !wc.decodeHw.vp9 &&
    !wc.decodeHw.av1 &&
    (wc.decodeSw.h264 || wc.decodeSw.vp9)
  ) {
    checks.push(
      makeCheck(
        "codecs_webcodecs_no_hw",
        "os_env_engine",
        "inaccuracy",
        "WebCodecs відмовляє в апаратному декодуванні на десктопному GPU",
        `Профіль заявляє десктопний GPU на ${claimedOs}, але VideoDecoder.isConfigSupported({ hardwareAcceleration: "prefer-hardware" }) повернув false для H.264/VP9/AV1 при працюючому програмному декодуванні.`,
        codecsDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 8. SVG Emoji Metrics & shift-svg (CreepJS)
  // ---------------------------------------------------------------------------
  const svgDetails: NetworkCheckDetail[] = [
    { label: "SVG Hash", value: svgMetrics.svgHash ?? "—" },
    {
      label: "bBox / extentOfChar",
      value: `${svgMetrics.bBoxSum ?? "—"} / ${svgMetrics.extentOfCharSum ?? "—"}`,
    },
    {
      label: "subString / textLen",
      value: `${svgMetrics.subStringLength ?? "—"} / ${svgMetrics.computedTextLength ?? "—"}`,
    },
    {
      label: "shift-svg / repeatDiff",
      value: `${String(svgMetrics.shiftSvgPassed)} / ${svgMetrics.repeatDiff}`,
    },
  ];

  if (!svgMetrics.supported) {
    checks.push(
      makeCheck(
        "svg_metrics_unsupported",
        "fonts_rects",
        "inaccuracy",
        "SVG-метрики емодзі недоступні",
        svgMetrics.error ?? "Не вдалося обчислити SVGRect/SVGTextContentElement метрики.",
        svgDetails,
      ),
    );
  } else if (svgMetrics.shiftSvgPassed === false || svgMetrics.repeatDiff > 0) {
    checks.push(
      makeCheck(
        "svg_metrics_tampered",
        "fonts_rects",
        "problem",
        "Виявлено шум або підміну SVG-метрик (shift-svg / getBBox)",
        `Непройдено тест масштабування shift-svg (${svgMetrics.shiftSvgPassed}) або повторний getBBox дав розбіжність (${svgMetrics.repeatDiff}). Ознака штучного спотворення геометрії тексту.`,
        svgDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "svg_metrics_ok",
        "fonts_rects",
        "ok",
        "SVG Emoji метрики та shift-svg стабільні",
        `Унікальних довжин емодзі: ${svgMetrics.uniqueLengthCount}; перевірка масштабування shift-svg та повторний getBBox без шуму.`,
        svgDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 9. CSS System Colors & System Fonts (CreepJS)
  // ---------------------------------------------------------------------------
  if (cssSystemStyles.supported) {
    const cssDetails: NetworkCheckDetail[] = [
      {
        label: "Colors Hash / Count",
        value: `${cssSystemStyles.colorsHash ?? "—"} (${cssSystemStyles.colorsCount})`,
      },
      { label: "Fonts Hash", value: cssSystemStyles.fontsHash ?? "—" },
      { label: "menu font", value: cssSystemStyles.systemFonts.menu ?? "—" },
      { label: "caption font", value: cssSystemStyles.systemFonts.caption ?? "—" },
      {
        label: "ОС за системним шрифтом",
        value: cssSystemStyles.inferredOsFromFonts,
      },
    ];

    if (
      cssSystemStyles.inferredOsFromFonts !== "unknown" &&
      (claimedOs === "windows" || claimedOs === "macos" || claimedOs === "linux") &&
      cssSystemStyles.inferredOsFromFonts !== claimedOs
    ) {
      checks.push(
        makeCheck(
          "css_system_font_os_mismatch",
          "fonts_rects",
          "problem",
          "Системні CSS-шрифти (menu/caption) видають іншу ОС",
          `Заявлено ${claimedOs}, але системні CSS-токени (menu="${cssSystemStyles.systemFonts.menu ?? "—"}") належать ОС ${cssSystemStyles.inferredOsFromFonts}.`,
          cssDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "css_system_styles_ok",
          "fonts_rects",
          "ok",
          "Системні CSS-кольори та шрифти узгоджені",
          `Отримано ${cssSystemStyles.colorsCount} системних кольорів та системні шрифти (${cssSystemStyles.systemFonts.menu ?? "—"}) без конфлікту з ${claimedOs}.`,
          cssDetails,
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 10. Keyboard Layout Map (fpscanner)
  // ---------------------------------------------------------------------------
  if (keyboardLayout.supported) {
    const kbDetails: NetworkCheckDetail[] = [
      { label: "Тип розкладки", value: keyboardLayout.layoutType ?? "—" },
      { label: "Кількість клавіш", value: String(keyboardLayout.layoutSize ?? 0) },
      { label: "Layout Hash", value: keyboardLayout.layoutHash ?? "—" },
    ];

    if (keyboardLayout.layoutSize === 0) {
      checks.push(
        makeCheck(
          "keyboard_layout_empty",
          "os_env_engine",
          "inaccuracy",
          "navigator.keyboard.getLayoutMap() повернув 0 клавіш",
          "Порожня карта розкладки клавіатури може свідчити про віртуалізоване оточення або нестандартний headless-драйвер.",
          kbDetails,
        ),
      );
    } else if ((keyboardLayout.layoutSize ?? 0) > 0) {
      checks.push(
        makeCheck(
          "keyboard_layout_ok",
          "os_env_engine",
          "ok",
          `Розкладка клавіатури визначена (${keyboardLayout.layoutType ?? "Layout"})`,
          `Keyboard Layout Map містить ${keyboardLayout.layoutSize} клавіш (хеш ${keyboardLayout.layoutHash}).`,
          kbDetails,
        ),
      );

      if (navigatorLanguages && navigatorLanguages.length > 0 && keyboardLayout.layoutType) {
        const baseLangs = new Set(
          navigatorLanguages.map((l) => l.trim().toLowerCase().split(/[-_]/)[0] ?? "").filter(Boolean),
        );
        const isCyrMismatch =
          keyboardLayout.layoutType === "Cyrillic" &&
          ![...baseLangs].some((l) => CYRILLIC_BASE_LANGS.has(l));
        const isAzertyMismatch =
          keyboardLayout.layoutType === "AZERTY" &&
          ![...baseLangs].some((l) => AZERTY_BASE_LANGS.has(l));
        if (isCyrMismatch || isAzertyMismatch) {
          checks.push(
            makeCheck(
              "keyboard_layout_lang_mismatch",
              "os_env_engine",
              "inaccuracy",
              `Розкладка ${keyboardLayout.layoutType} не відповідає мовам браузера`,
              `Системна розкладка клавіатури ${keyboardLayout.layoutType}, тоді як navigator.languages=[${navigatorLanguages.join(", ")}] — непряма ознака локального хоста з іншим мовним профілем.`,
              [
                ...kbDetails,
                { label: "navigator.languages", value: navigatorLanguages.join(", ") },
              ],
            ),
          );
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 11. Resistance (Timer Precision / Firefox RFP) & Browser Extensions
  // ---------------------------------------------------------------------------
  const resDetails: NetworkCheckDetail[] = [
    {
      label: "Крок performance.now()",
      value:
        resistance.timerResolutionMs != null
          ? `${resistance.timerResolutionMs} мс${resistance.timerPrecisionReduced ? " (знижена точність)" : ""}`
          : "не виміряно",
    },
    {
      label: "Режим приватності",
      value: resistance.privacyBrowser ?? "немає",
    },
    {
      label: "Розширення (DOM bitmask)",
      value: `${resistance.extensionsBitmask} (${resistance.detectedExtensions.join(", ") || "не виявлено"})`,
    },
  ];

  if (resistance.timerPrecisionReduced) {
    // Знижена точність — технічний параметр. Суперечністю вона є лише для
    // Chrome, де такого режиму немає; у Firefox це штатний RFP і
    // можливе пояснення інших розбіжностей.
    const isChromeClaim = claimedBrowser === "chrome";
    checks.push(
      makeCheck(
        "resistance_privacy_mode",
        "os_env_engine",
        isChromeClaim ? "inaccuracy" : "ok",
        isChromeClaim
          ? "Знижена точність таймера в Chromium"
          : "Знижена точність таймера (Firefox RFP)",
        `Мінімальний крок performance.now() ≈ ${resistance.timerResolutionMs} мс. ${isChromeClaim ? "Chromium не має штатного режиму з такою точністю — можливе втручання в таймери." : "Відповідає privacy.resistFingerprinting у Firefox; враховуйте як пояснення інших розбіжностей."}`,
        resDetails,
      ),
    );
  } else if (
    resistance.detectedExtensions.some((e) => e === "requestly" || e === "veepn")
  ) {
    checks.push(
      makeCheck(
        "extensions_proxy_detected",
        "os_env_engine",
        "inaccuracy",
        "Виявлено проксі/інтерсептор-розширення в DOM",
        `Знайдено сліди розширень для модифікації трафіку/VPN (${resistance.detectedExtensions.join(", ")}), які можуть впливати на мережеві та JS-сигнали.`,
        resDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "resistance_clean",
        "os_env_engine",
        "ok",
        "Анти-трекінг таймери та проксі-розширення не зафіксовані",
        `${resistance.timerResolutionMs != null ? `Мінімальний крок performance.now() — ${resistance.timerResolutionMs} мс (стандартна точність)` : "Крок таймера не виміряно"}, прихованих антидетект-режимів приватності не виявлено${resistance.detectedExtensions.length > 0 ? ` (звичайні розширення: ${resistance.detectedExtensions.join(", ")})` : ""}.`,
        resDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 12. Cross-Session Deterministic Noise Drift (повторні запуски в тому ж профілі)
  // ---------------------------------------------------------------------------
  const currentRenderer = webgl.unmaskedRenderer ?? webgl.renderer ?? null;
  if (
    previousFingerprints &&
    (!userAgent || !previousFingerprints.userAgent || previousFingerprints.userAgent === userAgent) &&
    previousFingerprints.webglRenderer === currentRenderer &&
    Math.abs(previousFingerprints.dpr - osEnv.screen.devicePixelRatio) < 0.01
  ) {
    const isFx = claimedBrowser === "firefox";
    if (
      previousFingerprints.canvasHash &&
      canvas.complexHash1 &&
      previousFingerprints.canvasHash !== canvas.complexHash1
    ) {
      checks.push(
        makeCheck(
          "canvas_cross_session_drift",
          "canvas_fp",
          isFx ? "inaccuracy" : "problem",
          "Відбиток Canvas змінився між запусками в тому самому браузері",
          `Попередній хеш ${previousFingerprints.canvasHash} ≠ поточний ${canvas.complexHash1} при незмінних UA/GPU/DPR — ознака сесійно-детермінованого шуму.`,
          [
            { label: "Попередній Canvas", value: previousFingerprints.canvasHash },
            { label: "Поточний Canvas", value: canvas.complexHash1 },
          ],
        ),
      );
    }
    if (
      previousFingerprints.audioHash &&
      audio.hash1 &&
      previousFingerprints.audioHash !== audio.hash1
    ) {
      checks.push(
        makeCheck(
          "audio_cross_session_drift",
          "audio_fp",
          isFx ? "inaccuracy" : "problem",
          "Відбиток AudioContext змінився між запусками в тому самому браузері",
          `Попередній хеш ${previousFingerprints.audioHash} ≠ поточний ${audio.hash1} при незмінному середовищі — ознака сесійної рандомізації аудіо.`,
          [
            { label: "Попередній Audio", value: previousFingerprints.audioHash },
            { label: "Поточний Audio", value: audio.hash1 },
          ],
        ),
      );
    }
    if (
      previousFingerprints.webglReadPixelsHash &&
      webgl.readPixelsProbe?.hash1 &&
      previousFingerprints.webglReadPixelsHash !== webgl.readPixelsProbe.hash1
    ) {
      checks.push(
        makeCheck(
          "webgl_cross_session_drift",
          "webgl_webgpu",
          isFx ? "inaccuracy" : "problem",
          "Відбиток WebGL readPixels() змінився між запусками",
          `Попередній хеш ${previousFingerprints.webglReadPixelsHash} ≠ поточний ${webgl.readPixelsProbe.hash1} при незмінному GPU.`,
          [
            { label: "Попередній WebGL", value: previousFingerprints.webglReadPixelsHash },
            { label: "Поточний WebGL", value: webgl.readPixelsProbe.hash1 },
          ],
        ),
      );
    }
    const currentRectsHash = fontsAndRects.clientRects.hash ?? null;
    if (
      previousFingerprints.clientRectsHash &&
      currentRectsHash &&
      previousFingerprints.clientRectsHash !== currentRectsHash
    ) {
      checks.push(
        makeCheck(
          "clientrects_cross_session_drift",
          "fonts_rects",
          isFx ? "inaccuracy" : "problem",
          "Геометрія DOMRect змінилася між запусками в тому самому браузері",
          `Попередній хеш ${previousFingerprints.clientRectsHash} ≠ поточний ${currentRectsHash} при незмінних UA/GPU/DPR — ознака сесійно-детермінованого шуму getBoundingClientRect/getClientRects.`,
          [
            { label: "Попередній DOMRect", value: previousFingerprints.clientRectsHash },
            { label: "Поточний DOMRect", value: currentRectsHash },
          ],
        ),
      );
    }
    const currentSvgHash = svgMetrics.svgHash ?? null;
    if (
      previousFingerprints.svgHash &&
      currentSvgHash &&
      previousFingerprints.svgHash !== currentSvgHash
    ) {
      checks.push(
        makeCheck(
          "svg_cross_session_drift",
          "fonts_rects",
          isFx ? "inaccuracy" : "problem",
          "Метрики SVG змінилися між запусками в тому самому браузері",
          `Попередній хеш ${previousFingerprints.svgHash} ≠ поточний ${currentSvgHash} при незмінних UA/GPU/DPR — ознака сесійного шуму getBBox/getComputedTextLength.`,
          [
            { label: "Попередній SVG", value: previousFingerprints.svgHash },
            { label: "Поточний SVG", value: currentSvgHash },
          ],
        ),
      );
    }
  }

  return checks;
}
