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
  { id: "css_anchor", label: "CSS anchor-name", chrome: 125, firefox: null },
  { id: "promise_try", label: "Promise.try", chrome: 128, firefox: 134 },
  { id: "intl_durationformat", label: "Intl.DurationFormat", chrome: 129, firefox: 136 },
  { id: "float16array", label: "Float16Array", chrome: 135, firefox: 129 },
  { id: "regexp_escape", label: "RegExp.escape", chrome: 136, firefox: 134 },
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
