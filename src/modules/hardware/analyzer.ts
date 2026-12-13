import type { HardwareSubmission } from "@/modules/hardware/types";
import type {
  CheckSeverity,
  ClaimedBrowser,
  ClaimedOs,
  NetworkCategory,
  NetworkCheck,
  NetworkCheckDetail,
} from "@/modules/network/types";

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
}): NetworkCheck[] {
  const checks: NetworkCheck[] = [];
  const { claimedBrowser, claimedOs, submission } = input;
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
    ];
    const workerDiff =
      canvasCrossApi.workerHash !== null && canvasCrossApi.workerHash !== canvasCrossApi.mainHash;
    const roundtripDiff =
      canvasCrossApi.roundtripHash !== null &&
      canvasCrossApi.roundtripHash !== canvasCrossApi.mainHash;
    const firefoxNoise = claimedBrowser === "firefox" && canvas.solidColorNoisePixels > 0;

    if (workerDiff || roundtripDiff) {
      const paths = [
        workerDiff ? "OffscreenCanvas у Worker" : null,
        roundtripDiff ? "toDataURL → Image" : null,
      ]
        .filter(Boolean)
        .join(" і ");
      checks.push(
        makeCheck(
          "canvas_cross_api_mismatch",
          "canvas_fp",
          "inaccuracy",
          "Та сама сцена Canvas дає різні пікселі через різні API",
          `getImageData у головному потоці відрізняється від шляху ${paths}. ${firefoxNoise ? "У Firefox це пояснює Fingerprinting Protection (шум на заливці теж є)." : "Типово для підміни, вбудованої лише в частину API читання (детермінований шум антидетекту)."}`,
          crossDetails,
        ),
      );
    } else if (canvasCrossApi.workerHash === null && canvasCrossApi.roundtripHash === null) {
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
          `getImageData, ${canvasCrossApi.workerHash ? "OffscreenCanvas у Worker" : ""}${canvasCrossApi.workerHash && canvasCrossApi.roundtripHash ? " і " : ""}${canvasCrossApi.roundtripHash ? "toDataURL → Image" : ""} збігаються (${canvasCrossApi.mainHash}).`,
          crossDetails,
        ),
      );
    }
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
      label: "Ext / MAX_TEXTURE",
      value: `${webgl.extensionsCount} / ${webgl.maxTextureSize ?? "?"}`,
    },
    {
      label: "Shader HighFloat (V/F)",
      value: `${webgl.shaderPrecision.vertexHighFloat ?? "?"} | ${webgl.shaderPrecision.fragmentHighFloat ?? "?"}`,
    },
    {
      label: "WebGPU",
      value: webgl.webgpu.adapterAvailable
        ? `${webgl.webgpu.vendor ?? "?"} ${webgl.webgpu.device ?? webgl.webgpu.description ?? ""}`.trim()
        : webgl.webgpu.supported
          ? "адаптер не отримано"
          : "не підтримується",
    },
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

    const webglVendorNorm = detectMajorGpuVendor(
      webgl.unmaskedVendor ?? webgl.unmaskedRenderer,
    );
    const webgpuVendorNorm = detectMajorGpuVendor(
      `${webgl.webgpu.vendor ?? ""} ${webgl.webgpu.description ?? ""}`,
    );
    const vendorConflict =
      Boolean(webglVendorNorm && webgpuVendorNorm && webglVendorNorm !== webgpuVendorNorm);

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
    } else if (webgl.maxTextureSize !== null && webgl.maxTextureSize < 4096) {
      checks.push(
        makeCheck(
          "webgl_low_limits",
          "webgl_webgpu",
          "inaccuracy",
          "Підозріло низький MAX_TEXTURE_SIZE у WebGL",
          `MAX_TEXTURE_SIZE = ${webgl.maxTextureSize} (< 4096) — нетипово для сучасних відеокарт.`,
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
    void gpuLower;
  }

  // ---------------------------------------------------------------------------
  // 3. AudioContext + Stability/Noise Detection
  // ---------------------------------------------------------------------------
  const audioDetails: NetworkCheckDetail[] = [
    { label: "SampleRate / Channels", value: `${audio.sampleRate ?? "?"} Hz / ${audio.maxChannelCount ?? "?"}` },
    { label: "Hash #1 / #2", value: `${audio.hash1 ?? "—"} / ${audio.hash2 ?? "—"}` },
    { label: "Sum #1", value: audio.sum1 !== null ? audio.sum1.toFixed(6) : "—" },
    {
      label: "Відмінності семплів",
      value: `${audio.diffSamplesCount} (max Δ=${audio.maxSampleDiff})`,
    },
    {
      label: "copyFromChannel / Analyser",
      value: `${audio.copyFromChannelDiffCount} diff / silent=${audio.analyserSilentUniqueCount ?? "—"}`,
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
  ];

  if (
    claimedOs === "windows" &&
    winExclCount === 0 &&
    (macExclCount >= 2 || linExclCount >= 2)
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не Windows)",
        `Заявлено Windows, але не знайдено ексклюзивних Windows-шрифтів, натомість присутні ${macExclCount >= 2 ? "macOS" : "Linux"}-шрифти.`,
        fontDetails,
      ),
    );
  } else if (
    claimedOs === "macos" &&
    macExclCount === 0 &&
    (winExclCount >= 2 || linExclCount >= 2)
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не macOS)",
        `Заявлено macOS, але відсутні базові macOS-шрифти при наявності ${winExclCount >= 2 ? "Windows" : "Linux"}-шрифтів.`,
        fontDetails,
      ),
    );
  } else if (
    claimedOs === "linux" &&
    linExclCount === 0 &&
    (winExclCount >= 2 || macExclCount >= 2)
  ) {
    checks.push(
      makeCheck(
        "fonts_os_mismatch",
        "fonts_rects",
        "problem",
        "Системні шрифти видають іншу ОС (не Linux)",
        `Заявлено Linux, але відсутні типові Linux-шрифти при наявності ${winExclCount >= 2 ? "Windows" : "macOS"}-шрифтів.`,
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

  // ---------------------------------------------------------------------------
  // 5. OS & Browser Environment: Voices, Screen, Math/JS Engine, Hardware, Media
  // ---------------------------------------------------------------------------
  const { voices, screen, jsEngine, hardware, mediaDevices, cssMedia } = osEnv;

  // 5a. SpeechSynthesis Voices
  const voicesDetails: NetworkCheckDetail[] = [
    { label: "Усього голосів / local", value: `${voices.total} / ${voices.localCount}` },
    { label: "Microsoft / Apple / Linux", value: `${voices.windowsMatches.length} / ${voices.appleMatches.length} / ${voices.linuxMatches.length}` },
    {
      label: "Приклади",
      value: voices.sampleNames.length > 0 ? voices.sampleNames.join(", ") : "немає",
    },
  ];

  if (
    claimedOs === "windows" &&
    voices.windowsMatches.length === 0 &&
    (voices.appleMatches.length >= 2 || voices.linuxMatches.length >= 2)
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
    (claimedOs === "macos" || claimedOs === "ios") &&
    voices.appleMatches.length === 0 &&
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
  ];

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
    claimedOs === "windows" &&
    ((screen.availHeight === screen.height && screen.availWidth === screen.width) ||
      (!outerZero &&
        screen.outerWidth === screen.innerWidth &&
        screen.outerHeight === screen.innerHeight))
  ) {
    checks.push(
      makeCheck(
        "screen_headless_like",
        "os_env_engine",
        "inaccuracy",
        "Відсутні рамки вікна або панель задач на Windows (headless/fullscreen ознака)",
        screen.availHeight === screen.height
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
    {
      label: "nullPropertyError / toSource",
      value: `${jsEngine.nullPropertyError ?? "—"} (toSource=${jsEngine.hasToSource})`,
    },
  ];

  const nullErr = jsEngine.nullPropertyError ?? "";
  const isV8NullErr = /Cannot read properties of null/i.test(nullErr);
  const isGeckoNullErr = /is null|can't access property/i.test(nullErr);

  const toSourceMismatch =
    (jsEngine.hasToSource === true && claimedBrowser === "chrome") ||
    (isV8NullErr && claimedBrowser === "firefox") ||
    (isGeckoNullErr && claimedBrowser === "chrome");

  // Chrome — лише V8, Firefox — лише SpiderMonkey; будь-який інший рушій
  // (other) під заявою одного з них — підміна.
  const engineMismatch =
    toSourceMismatch ||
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
      label: "CSS pointer / hover / gamut",
      value: `${cssMedia.pointer} / ${cssMedia.hover} / ${cssMedia.colorGamut}`,
    },
  ];

  const isMobileOs = claimedOs === "android" || claimedOs === "ios";
  const isDesktopOs =
    claimedOs === "windows" || claimedOs === "macos" || claimedOs === "linux";

  if (
    isMobileOs &&
    hardware.maxTouchPoints === 0 &&
    cssMedia.pointer === "fine" &&
    cssMedia.hover === "hover"
  ) {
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
  } else if (
    isDesktopOs &&
    claimedBrowser === "chrome" &&
    mediaDevices.supported &&
    mediaDevices.total === 0
  ) {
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
  } else if (
    hardware.hardwareConcurrency !== null &&
    (hardware.hardwareConcurrency <= 1 || hardware.hardwareConcurrency > 128)
  ) {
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
  } else {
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
    { label: "Features Bitmask (29b)", value: platformEstimate.featuresBitmask },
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

  return checks;
}
