/**
 * Перевірка версії за фічами рушія: антидетекти часто беруть старіше ядро
 * Chromium/Gecko і пишуть у User-Agent новішу версію. Фічі, що з'явилися між
 * версією ядра і заявленою, тоді відсутні.
 *
 * Лише Chrome і Firefox. min — перша стабільна версія з фічею (null — не
 * перевіряється для цього браузера). Модуль без залежностей: тести й клієнт.
 */

export interface VersionFeature {
  id: string;
  label: string;
  chrome: number | null;
  firefox: number | null;
}

export const VERSION_FEATURES: VersionFeature[] = [
  { id: "array_findlast", label: "Array.prototype.findLast", chrome: 97, firefox: 104 },
  { id: "css_has", label: "CSS :has()", chrome: 105, firefox: 121 },
  { id: "array_tosorted", label: "Array.prototype.toSorted", chrome: 110, firefox: 115 },
  { id: "css_text_wrap_balance", label: "CSS text-wrap: balance", chrome: 114, firefox: 121 },
  { id: "object_groupby", label: "Object.groupBy", chrome: 117, firefox: 119 },
  { id: "promise_withresolvers", label: "Promise.withResolvers", chrome: 119, firefox: 121 },
  { id: "array_fromasync", label: "Array.fromAsync", chrome: 121, firefox: 115 },
  { id: "set_union", label: "Set.prototype.union", chrome: 122, firefox: 127 },
  { id: "iterator_helpers", label: "Iterator.prototype.map", chrome: 122, firefox: 131 },
  { id: "css_light_dark", label: "CSS light-dark()", chrome: 123, firefox: 120 },
  { id: "intl_segmenter", label: "Intl.Segmenter", chrome: 87, firefox: 125 },
  { id: "css_anchor", label: "CSS anchor-name", chrome: 125, firefox: 147 },
  { id: "promise_try", label: "Promise.try", chrome: 128, firefox: 134 },
  { id: "intl_durationformat", label: "Intl.DurationFormat", chrome: 129, firefox: 136 },
  { id: "float16array", label: "Float16Array", chrome: 135, firefox: 129 },
  { id: "regexp_escape", label: "RegExp.escape", chrome: 136, firefox: 134 },
  { id: "atomics_pause", label: "Atomics.pause", chrome: 133, firefox: 137 },
  { id: "error_iserror", label: "Error.isError", chrome: 134, firefox: 138 },
  { id: "css_reading_flow", label: "CSS reading-flow", chrome: 137, firefox: null },
  { id: "error_capture_stack", label: "Error.captureStackTrace", chrome: null, firefox: 138 },
  { id: "temporal_api", label: "Temporal", chrome: 144, firefox: 139 },
  { id: "cookie_store", label: "CookieStore", chrome: 87, firefox: 140 },
  { id: "uint8array_base64", label: "Uint8Array.prototype.toBase64", chrome: 140, firefox: 133 },
  { id: "css_caret_animation", label: "CSS caret-animation", chrome: 140, firefox: null },
  { id: "idb_getallrecords", label: "IDBObjectStore.prototype.getAllRecords", chrome: 141, firefox: 153 },
  { id: "url_pattern", label: "URLPattern", chrome: 95, firefox: 142 },
  { id: "math_sumprecise", label: "Math.sumPrecise", chrome: 147, firefox: 137 },
  { id: "elem_movebefore", label: "Element.prototype.moveBefore", chrome: 133, firefox: 144 },
  { id: "map_getorinsert", label: "Map.prototype.getOrInsert", chrome: 145, firefox: 144 },
  { id: "atomics_waitasync", label: "Atomics.waitAsync", chrome: 87, firefox: 145 },
  { id: "origin_api", label: "Origin API", chrome: 145, firefox: null },
  { id: "sanitizer_sethtml", label: "Sanitizer / setHTML", chrome: 146, firefox: null },
  { id: "css_contrast_color", label: "CSS contrast-color()", chrome: 147, firefox: 146 },
  { id: "css_revert_rule", label: "CSS revert-rule", chrome: 148, firefox: 150 },
  { id: "css_flex_wrap_balance", label: "CSS flex-wrap: balance", chrome: 150, firefox: null },
  { id: "ctx2d_lang", label: "CanvasRenderingContext2D.prototype.lang", chrome: 144, firefox: 151 },
  { id: "css_field_sizing", label: "CSS field-sizing", chrome: 123, firefox: 152 },
  { id: "iterator_zip", label: "Iterator.zip", chrome: 153, firefox: 148 },
  { id: "iterator_includes", label: "Iterator.prototype.includes", chrome: 154, firefox: 154 },
  { id: "css_text_decoration_inset", label: "CSS text-decoration-inset", chrome: 154, firefox: null },
  { id: "css_margin_trim", label: "CSS margin-trim", chrome: 155, firefox: null },
  { id: "css_progress", label: "CSS progress()", chrome: 138, firefox: 155 },
  { id: "css_random", label: "CSS random()", chrome: 156, firefox: 161 },
  { id: "loaf_style_duration", label: "LoAF styleDuration", chrome: 157, firefox: null },
  { id: "css_playing", label: "CSS :playing", chrome: 158, firefox: 150 },
  { id: "html_install_element", label: "HTMLInstallElement", chrome: 158, firefox: null },
  { id: "speech_recognition", label: "SpeechRecognition", chrome: null, firefox: 160 },
  { id: "webtransport_resp_headers", label: "WebTransport.responseHeaders", chrome: null, firefox: 160 },
];

/** Виконується в браузері: id → чи є фіча. */
export function detectVersionFeatures(): Record<string, boolean> {
  const g = globalThis as unknown as Record<string, unknown>;
  const css = (prop: string, value: string): boolean => {
    try {
      return typeof CSS !== "undefined" && CSS.supports(prop, value);
    } catch {
      return false;
    }
  };
  const has = (fn: () => boolean): boolean => {
    try {
      return fn();
    } catch {
      return false;
    }
  };
  return {
    array_findlast: has(() => typeof Array.prototype.findLast === "function"),
    css_has: has(() => typeof CSS !== "undefined" && CSS.supports("selector(:has(a))")),
    array_tosorted: has(() => typeof (Array.prototype as unknown as Record<string, unknown>).toSorted === "function"),
    css_text_wrap_balance: css("text-wrap", "balance"),
    object_groupby: has(() => typeof (Object as unknown as Record<string, unknown>).groupBy === "function"),
    promise_withresolvers: has(() => typeof (Promise as unknown as Record<string, unknown>).withResolvers === "function"),
    array_fromasync: has(() => typeof (Array as unknown as Record<string, unknown>).fromAsync === "function"),
    set_union: has(() => typeof (Set.prototype as unknown as Record<string, unknown>).union === "function"),
    iterator_helpers: has(() => {
      const it = g.Iterator as { prototype?: Record<string, unknown> } | undefined;
      return typeof it?.prototype?.map === "function";
    }),
    css_light_dark: css("color", "light-dark(#000, #fff)"),
    intl_segmenter: has(() => typeof (Intl as unknown as Record<string, unknown>).Segmenter === "function"),
    css_anchor: css("anchor-name", "--a"),
    promise_try: has(() => typeof (Promise as unknown as Record<string, unknown>).try === "function"),
    intl_durationformat: has(() => typeof (Intl as unknown as Record<string, unknown>).DurationFormat === "function"),
    float16array: has(() => typeof g.Float16Array === "function"),
    regexp_escape: has(() => typeof (RegExp as unknown as Record<string, unknown>).escape === "function"),
    atomics_pause: has(() => typeof (Atomics as unknown as Record<string, unknown>).pause === "function"),
    error_iserror: has(() => typeof (Error as unknown as Record<string, unknown>).isError === "function"),
    css_reading_flow: css("reading-flow", "flex-visual"),
    error_capture_stack: has(() => typeof (Error as unknown as Record<string, unknown>).captureStackTrace === "function"),
    temporal_api: has(() => typeof g.Temporal !== "undefined"),
    cookie_store: has(() => typeof g.CookieStore !== "undefined"),
    uint8array_base64: has(() => typeof (Uint8Array.prototype as unknown as Record<string, unknown>).toBase64 === "function"),
    css_caret_animation: css("caret-animation", "manual"),
    idb_getallrecords: has(() => {
      const ctor = g.IDBObjectStore as { prototype?: Record<string, unknown> } | undefined;
      return typeof ctor?.prototype?.getAllRecords === "function";
    }),
    url_pattern: has(() => typeof g.URLPattern === "function"),
    math_sumprecise: has(() => typeof (Math as unknown as Record<string, unknown>).sumPrecise === "function"),
    elem_movebefore: has(() => typeof Element !== "undefined" && typeof (Element.prototype as unknown as Record<string, unknown>).moveBefore === "function"),
    map_getorinsert: has(() => typeof (Map.prototype as unknown as Record<string, unknown>).getOrInsert === "function"),
    atomics_waitasync: has(() => typeof (Atomics as unknown as Record<string, unknown>).waitAsync === "function"),
    origin_api: has(() => typeof g.Origin === "function"),
    sanitizer_sethtml: has(() => typeof g.Sanitizer === "function" || (typeof Element !== "undefined" && typeof (Element.prototype as unknown as Record<string, unknown>).setHTML === "function")),
    css_contrast_color: css("color", "contrast-color(white)"),
    css_revert_rule: css("color", "revert-rule"),
    css_flex_wrap_balance: css("flex-wrap", "balance"),
    ctx2d_lang: has(() => typeof CanvasRenderingContext2D !== "undefined" && "lang" in CanvasRenderingContext2D.prototype),
    css_field_sizing: css("field-sizing", "content"),
    iterator_zip: has(() => {
      const it = g.Iterator as Record<string, unknown> | undefined;
      return typeof it?.zip === "function";
    }),
    iterator_includes: has(() => {
      const it = g.Iterator as { prototype?: Record<string, unknown> } | undefined;
      return typeof it?.prototype?.includes === "function";
    }),
    css_text_decoration_inset: css("text-decoration-inset", "1px"),
    css_margin_trim: css("margin-trim", "block"),
    css_progress: css("opacity", "progress(50%, 0%, 100%)"),
    css_random: css("width", "random(1px, 10px)"),
    loaf_style_duration: has(() => {
      const ctor = g.PerformanceLongAnimationFrameTiming as { prototype?: Record<string, unknown> } | undefined;
      return Boolean(ctor?.prototype && "styleDuration" in ctor.prototype);
    }),
    css_playing: has(() => typeof CSS !== "undefined" && CSS.supports("selector(:playing)")),
    html_install_element: has(() => typeof g.HTMLInstallElement === "function"),
    speech_recognition: has(() => typeof g.SpeechRecognition === "function"),
    webtransport_resp_headers: has(() => {
      const ctor = g.WebTransport as { prototype?: Record<string, unknown> } | undefined;
      return Boolean(ctor?.prototype && "responseHeaders" in ctor.prototype);
    }),
  };
}

/** Запас у версіях: фіча, що з'явилась у N, вимагається лише від N + MARGIN. */
export const VERSION_MARGIN = 2;

export interface VersionFeatureVerdict {
  /** Мають бути (заявлена версія ≥ min + запас), але відсутні. */
  missing: VersionFeature[];
  /** З'явилися пізніше заявленої версії (min > заявлена + запас), але є. */
  unexpected: VersionFeature[];
  /** Скільки фіч порівняно. */
  compared: number;
  /** Найстаріша версія, якій відповідає відсутня фіча (оцінка версії ядра). */
  impliedMaxVersion: number | null;
}

export function evaluateVersionFeatures(
  browser: "chrome" | "firefox",
  claimedVersion: number,
  detected: Record<string, boolean>,
): VersionFeatureVerdict {
  const missing: VersionFeature[] = [];
  const unexpected: VersionFeature[] = [];
  let compared = 0;
  for (const f of VERSION_FEATURES) {
    const min = f[browser];
    const present = detected[f.id];
    if (min === null || present === undefined) continue;
    compared += 1;
    if (claimedVersion >= min + VERSION_MARGIN && !present) missing.push(f);
    if (claimedVersion + VERSION_MARGIN < min && present) unexpected.push(f);
  }
  const impliedMaxVersion =
    missing.length > 0 ? Math.min(...missing.map((f) => (f[browser] as number) - 1)) : null;
  return { missing, unexpected, compared, impliedMaxVersion };
}
