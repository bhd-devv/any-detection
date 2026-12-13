import type {
  ApiIntegrityEntry,
  LieDetectionSubmission,
  RealmSnapshot,
} from "@/modules/lieDetection/types";
import { parsePlatformHint, parseUserAgentSummary } from "@/modules/network/normalize";
import {
  evaluateVersionFeatures,
  VERSION_MARGIN,
} from "@/modules/lieDetection/versionFeatures";
import type {
  CheckSeverity,
  NetworkCategory,
  NetworkCheck,
  NetworkCheckDetail,
} from "@/modules/network/types";

const CATEGORY_LABELS: Record<
  Extract<
    NetworkCategory,
    "realm_consistency" | "prototype_tamper" | "headers_js_api"
  >,
  string
> = {
  realm_consistency: "Main vs Iframe / Workers",
  prototype_tamper: "Прототипи та Proxy",
  headers_js_api: "HTTP Headers vs JS API",
};

const TIMEZONE_ALIASES: Record<string, string> = {
  "europe/kiev": "Europe/Kyiv",
  "asia/calcutta": "Asia/Kolkata",
  "asia/saigon": "Asia/Ho_Chi_Minh",
  "america/buenos_aires": "America/Argentina/Buenos_Aires",
};

const REAL_BRAND_REGEX = /google chrome|chromium/i;

function makeCheck(
  id: string,
  category: Extract<
    NetworkCategory,
    "realm_consistency" | "prototype_tamper" | "headers_js_api"
  >,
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

function canonicalTz(tz: string | null | undefined): string {
  if (!tz) return "";
  const trimmed = tz.trim();
  return TIMEZONE_ALIASES[trimmed.toLowerCase()] ?? trimmed;
}

function stripQuotes(val: string | null): string | null {
  if (!val) return null;
  const cleaned = val.trim().replace(/^"+|"+$/g, "").trim();
  return cleaned || null;
}

function parseAcceptLanguage(header: string | null): string[] {
  if (!header) return [];
  return header
    .split(",")
    .map((part) => part.split(";")[0]?.trim())
    .filter((lang): lang is string => Boolean(lang && lang !== "*"));
}

function baseLang(tag: string | null | undefined): string {
  if (!tag) return "";
  return tag.trim().toLowerCase().split(/[-_]/)[0] ?? "";
}

function extractSecChMajorVersion(
  brandsStr: string | null,
  brandsArr: Array<{ brand: string; version: string }>,
): number | null {
  const fromArr = brandsArr.find((b) =>
    /google chrome|chromium/i.test(b.brand),
  );
  if (fromArr) {
    const major = Number(fromArr.version.split(".")[0]);
    if (Number.isFinite(major) && major > 0) return major;
  }

  if (brandsStr) {
    const matches = brandsStr.matchAll(/"([^"]+)";v="([^"]+)"/g);
    for (const m of matches) {
      if (/google chrome|chromium/i.test(m[1] ?? "")) {
        const major = Number((m[2] ?? "").split(".")[0]);
        if (Number.isFinite(major) && major > 0) return major;
      }
    }
  }
  return null;
}

function extractRealBrandSet(
  brands: Array<{ brand: string; version: string }>,
): string[] {
  return Array.from(
    new Set(
      brands
        .map((b) => b.brand.trim())
        .filter((name) => REAL_BRAND_REGEX.test(name)),
    ),
  ).sort();
}

function realBrandVersionMap(
  brands: Array<{ brand: string; version: string }>,
): Map<string, string> {
  const map = new Map<string, string>();
  for (const b of brands) {
    const name = b.brand.trim();
    if (REAL_BRAND_REGEX.test(name) && b.version) map.set(name, b.version);
  }
  return map;
}

function parseSecChBrandList(
  header: string | null,
): Array<{ brand: string; version: string }> {
  if (!header) return [];
  return Array.from(header.matchAll(/"([^"]+)"\s*;\s*v="([^"]+)"/g)).map(
    (m) => ({ brand: m[1] ?? "", version: m[2] ?? "" }),
  );
}

function compareRealmPair(
  main: RealmSnapshot,
  otherName: string,
  other: RealmSnapshot,
  soft: string[],
): string[] {
  const diffs: string[] = [];
  if (!main.supported || !other.supported) return diffs;

  if (other.webdriver === true && main.webdriver !== true) {
    diffs.push(
      `webdriver: Main ${String(main.webdriver)} vs ${otherName} true (витік webdriver у ${otherName})`,
    );
  }
  if (main.userAgent && other.userAgent && main.userAgent !== other.userAgent) {
    diffs.push(`userAgent (Main ≠ ${otherName})`);
  }
  if (main.platform && other.platform && main.platform !== other.platform) {
    diffs.push(
      `platform: Main "${main.platform}" vs ${otherName} "${other.platform}"`,
    );
  }
  if (
    main.hardwareConcurrency !== null &&
    other.hardwareConcurrency !== null &&
    main.hardwareConcurrency !== other.hardwareConcurrency
  ) {
    diffs.push(
      `hardwareConcurrency: Main ${main.hardwareConcurrency} vs ${otherName} ${other.hardwareConcurrency}`,
    );
  }
  if (
    main.deviceMemory !== null &&
    other.deviceMemory !== null &&
    main.deviceMemory !== other.deviceMemory
  ) {
    diffs.push(
      `deviceMemory: Main ${main.deviceMemory} vs ${otherName} ${other.deviceMemory}`,
    );
  }
  // Мови: основна мова — жорсткий сигнал (як і в перевірці Accept-Language);
  // різниця лише в решті списку — м'який: вбудовані браузери (Electron) і
  // скорочення списку мов дають її без жодної підміни.
  if (main.languages.length > 0 && other.languages.length > 0) {
    const text = `languages: Main [${main.languages.join(",")}] vs ${otherName} [${other.languages.join(",")}]`;
    if ((main.languages[0] ?? "").toLowerCase() !== (other.languages[0] ?? "").toLowerCase()) {
      diffs.push(text);
    } else if (main.languages.join(",") !== other.languages.join(",")) {
      soft.push(text);
    }
  }

  const tzMain = canonicalTz(main.timezone);
  const tzOther = canonicalTz(other.timezone);
  if (tzMain && tzOther && tzMain !== tzOther) {
    diffs.push(`timezone: Main "${tzMain}" vs ${otherName} "${tzOther}"`);
  }
  if (
    main.timezoneOffsetMinutes !== null &&
    other.timezoneOffsetMinutes !== null &&
    main.timezoneOffsetMinutes !== other.timezoneOffsetMinutes
  ) {
    diffs.push(
      `tzOffset: Main ${main.timezoneOffsetMinutes} vs ${otherName} ${other.timezoneOffsetMinutes}`,
    );
  }

  const mainGpu = main.webgl?.unmaskedRenderer ?? main.webgl?.renderer ?? null;
  const otherGpu =
    other.webgl?.unmaskedRenderer ?? other.webgl?.renderer ?? null;
  if (mainGpu && otherGpu && mainGpu !== otherGpu) {
    diffs.push(`WebGL Renderer: Main "${mainGpu}" vs ${otherName} "${otherGpu}"`);
  }

  const mainVendor = main.webgl?.unmaskedVendor ?? main.webgl?.vendor ?? null;
  const otherVendor =
    other.webgl?.unmaskedVendor ?? other.webgl?.vendor ?? null;
  if (mainVendor && otherVendor && mainVendor !== otherVendor) {
    diffs.push(
      `WebGL Vendor: Main "${mainVendor}" vs ${otherName} "${otherVendor}"`,
    );
  }

  return diffs;
}

function hasHardTamper(entry: ApiIntegrityEntry): boolean {
  if (entry.hasValueDescriptor || entry.shadowedOnInstance) {
    return true;
  }
  if (!entry.exists) {
    return false;
  }
  return (
    !entry.toStringNative ||
    entry.iframeToStringNative === false ||
    entry.hasOwnToString ||
    entry.hasOwnPrototype ||
    entry.illegalReceiverThrowsTypeError === false ||
    entry.cyclicProtoCaught === false ||
    entry.objectCreateToStringThrows === false ||
    entry.objectCreateToStringV8FrameOk === false ||
    entry.reflectOwnKeysValid === false ||
    Boolean(entry.automationStackFrame)
  );
}

function hasSoftTamper(entry: ApiIntegrityEntry): boolean {
  if (!entry.exists || hasHardTamper(entry)) return false;
  return !entry.nameValid || !entry.lengthValid;
}

export function analyzeLieDetectionSignals(input: {
  httpHeaders: Headers;
  submission: LieDetectionSubmission;
}): NetworkCheck[] {
  const checks: NetworkCheck[] = [];
  const { httpHeaders, submission } = input;
  const { realms, prototypes, userAgentData, intl } = submission;

  // ---------------------------------------------------------------------------
  // 1. Main Thread vs Iframe vs BehemothIframe vs Web Worker / SharedWorker
  // ---------------------------------------------------------------------------
  const softRealmDiffs: string[] = [];
  const allRealmDiffs: string[] = [
    ...compareRealmPair(realms.main, "Iframe", realms.iframe, softRealmDiffs),
    ...(realms.behemothIframe
      ? compareRealmPair(realms.main, "BehemothIframe", realms.behemothIframe, softRealmDiffs)
      : []),
    ...compareRealmPair(realms.main, "WebWorker", realms.worker, softRealmDiffs),
    ...compareRealmPair(realms.main, "SharedWorker", realms.sharedWorker, softRealmDiffs),
  ];

  // Cross-check userAgentData Main vs Worker / SharedWorker
  const workerUaRealms: Array<[string, RealmSnapshot]> = [
    ["Worker", realms.worker],
    ["SharedWorker", realms.sharedWorker],
  ];
  for (const [realmName, realm] of workerUaRealms) {
    const workerUa = realm.userAgentData;
    if (!userAgentData.supported || !workerUa?.supported) continue;
    const strFields = [
      "platform",
      "architecture",
      "bitness",
      "platformVersion",
    ] as const;
    for (const field of strFields) {
      const a = userAgentData[field];
      const b = workerUa[field];
      if (a && b && a !== b) {
        allRealmDiffs.push(
          `userAgentData.${field}: Main "${a}" vs ${realmName} "${b}"`,
        );
      }
    }
    if (
      userAgentData.mobile !== null &&
      workerUa.mobile !== null &&
      userAgentData.mobile !== workerUa.mobile
    ) {
      allRealmDiffs.push(
        `userAgentData.mobile: Main ${userAgentData.mobile} vs ${realmName} ${workerUa.mobile}`,
      );
    }

    // Повні версії порівнюємо за fullVersionList (uaFullVersion застарілий).
    const mainFull = realBrandVersionMap(userAgentData.fullVersionList);
    const workerFull = realBrandVersionMap(workerUa.fullVersionList);
    for (const [brand, version] of mainFull) {
      const other = workerFull.get(brand);
      if (other && other !== version) {
        allRealmDiffs.push(
          `fullVersionList[${brand}]: Main "${version}" vs ${realmName} "${other}"`,
        );
      }
    }

    const mainBrandSet = extractRealBrandSet(
      userAgentData.fullVersionList.length > 0
        ? userAgentData.fullVersionList
        : userAgentData.brands,
    );
    const workerBrandSet = extractRealBrandSet(
      workerUa.fullVersionList.length > 0
        ? workerUa.fullVersionList
        : workerUa.brands,
    );
    if (
      mainBrandSet.length > 0 &&
      workerBrandSet.length > 0 &&
      mainBrandSet.join(",") !== workerBrandSet.join(",")
    ) {
      allRealmDiffs.push(
        `userAgentData.brands: Main [${mainBrandSet.join(", ")}] vs ${realmName} [${workerBrandSet.join(", ")}]`,
      );
    }

    const mainHasNonEmptyHighEntropy = Boolean(
      userAgentData.architecture ||
        userAgentData.model ||
        userAgentData.platformVersion ||
        userAgentData.fullVersionList.length > 0 ||
        userAgentData.bitness,
    );
    if (
      workerUa.allHighEntropyEmpty &&
      (mainHasNonEmptyHighEntropy || userAgentData.brands.length === 0)
    ) {
      allRealmDiffs.push(
        `${realmName} userAgentData.getHighEntropyValues повернув порожні поля (UA_Override)`,
      );
    }
  }

  const supportedRealms = [
    realms.main.supported ? "Main" : null,
    realms.iframe.supported ? "Iframe" : null,
    realms.behemothIframe?.supported ? "BehemothIframe" : null,
    realms.worker.supported ? "WebWorker" : null,
    realms.sharedWorker.supported ? "SharedWorker" : null,
  ].filter(Boolean);
  const missingRealms: string[] = [
    !realms.iframe.supported ? `Iframe (${realms.iframe.error ?? "недоступно"})` : null,
    realms.behemothIframe && !realms.behemothIframe.supported
      ? `BehemothIframe (${realms.behemothIframe.error ?? "недоступно"})`
      : null,
    !realms.worker.supported ? `WebWorker (${realms.worker.error ?? "недоступно"})` : null,
    !realms.sharedWorker.supported
      ? `SharedWorker (${realms.sharedWorker.error ?? "недоступно"})`
      : null,
  ].filter((x): x is string => Boolean(x));

  const realmDetails: NetworkCheckDetail[] = [
    { label: "Перевірені контексти", value: supportedRealms.join(", ") || "немає" },
    { label: "Platform (Main)", value: realms.main.platform ?? "—" },
    {
      label: "Platform (Worker)",
      value: realms.worker.supported
        ? (realms.worker.platform ?? "—")
        : (realms.worker.error ?? "недоступно"),
    },
    {
      label: "WebDriver (Main / Worker)",
      value: `${String(realms.main.webdriver)} / ${String(realms.worker.webdriver)}`,
    },
    {
      label: "Cores (Main / Worker)",
      value: `${realms.main.hardwareConcurrency ?? "?"} / ${realms.worker.hardwareConcurrency ?? "?"}`,
    },
    {
      label: "WebGL (Main)",
      value: realms.main.webgl?.unmaskedRenderer ?? realms.main.webgl?.renderer ?? "—",
    },
    {
      label: "WebGL (Worker Offscreen)",
      value:
        realms.worker.webgl?.unmaskedRenderer ??
        realms.worker.webgl?.renderer ??
        "—",
    },
  ];

  if (allRealmDiffs.length > 0) {
    checks.push(
      makeCheck(
        "realm_cross_leak",
        "realm_consistency",
        "problem",
        "Протікання параметрів між Main Thread / Iframe / Workers",
        `Виявлено розбіжності між ізольованими контекстами: ${allRealmDiffs.join("; ")}. Типовий слід антидетекту або розширення, що підміняє лише головне вікно.${softRealmDiffs.length > 0 ? ` Додатково (не впливає на ступінь): ${softRealmDiffs.join("; ")}.` : ""}`,
        realmDetails,
      ),
    );
  } else if (softRealmDiffs.length > 0) {
    checks.push(
      makeCheck(
        "realm_languages_tail_diff",
        "realm_consistency",
        "inaccuracy",
        "Списки мов у контекстах відрізняються (основна мова однакова)",
        `${softRealmDiffs.join("; ")}. Основна мова збігається; різниця лише в додаткових мовах. Таке буває у вбудованих браузерах (Electron) і без підміни — сам по собі це не доказ.`,
        realmDetails,
      ),
    );
  } else if (!realms.main.supported || supportedRealms.length < 2) {
    checks.push(
      makeCheck(
        "realm_insufficient_data",
        "realm_consistency",
        "inaccuracy",
        "Бракує контекстів для крос-перевірки",
        `Порівняння неможливе: доступні лише ${supportedRealms.join(", ") || "жодного"}. Відсутні: ${missingRealms.join("; ") || "—"}.`,
        realmDetails,
      ),
    );
  } else if (!realms.worker.supported) {
    checks.push(
      makeCheck(
        "realm_worker_unavailable",
        "realm_consistency",
        "inaccuracy",
        "Web Worker недоступний для крос-перевірки",
        `${realms.worker.error ?? "Не вдалося запустити Web Worker."} Порівняно лише: ${supportedRealms.join(", ")}.`,
        realmDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "realm_consistency_ok",
        "realm_consistency",
        "ok",
        "Порівняні контексти узгоджені",
        `Main порівняно з: ${supportedRealms.filter((r) => r !== "Main").join(", ")}. Navigator, WebDriver, Timezone, Languages, userAgentData та WebGL збігаються.${missingRealms.length > 0 ? ` Не перевірено: ${missingRealms.join("; ")}.` : ""}`,
        realmDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 2. Prototype & Proxy Tampering
  // ---------------------------------------------------------------------------
  let protoIssuesCount = 0;

  if (
    !prototypes.fnToStringHealthy ||
    prototypes.fnToStringCrossRealmMatch === false ||
    prototypes.behemothToStringMatch === false
  ) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_fn_tostring_tamper",
        "prototype_tamper",
        "problem",
        "Підміна Function.prototype.toString",
        "Базова функція серіалізації функцій була перевизначена або не збігається з чистим Iframe / Behemoth Iframe — класична ознака маскування Proxy-обгорток.",
        [
          {
            label: "Main toString healthy",
            value: String(prototypes.fnToStringHealthy),
          },
          {
            label: "Iframe cross-realm match",
            value:
              prototypes.fnToStringCrossRealmMatch === null
                ? "немає"
                : String(prototypes.fnToStringCrossRealmMatch),
          },
          {
            label: "Behemoth Iframe match",
            value:
              prototypes.behemothToStringMatch === null
                ? "немає"
                : String(prototypes.behemothToStringMatch),
          },
        ],
      ),
    );
  }

  if (prototypes.srcdocSharesRealm === true) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_srcdoc_realm_leak",
        "prototype_tamper",
        "problem",
        "Підміна srcdoc iframe.contentWindow — повертає батьківський realm",
        "Перевірка <iframe srcdoc> показала iframe.contentWindow.Navigator === window.Navigator. Типова еврістика стелс-плагіна (puppeteer-extra-plugin-stealth).",
        [
          { label: "srcdoc shares parent realm", value: "true" },
        ],
      ),
    );
  }

  const stackFrameEntries = prototypes.entries.filter((e) =>
    Boolean(e.automationStackFrame),
  );
  if (stackFrameEntries.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_automation_stack_frames",
        "prototype_tamper",
        "problem",
        "Стек помилок містить фрейми інжектованої автоматизації",
        `Виклик ${stackFrameEntries.length} нативних API проходить через код автоматизації (pptr:, UtilityScript., newHandler.<computed>).`,
        stackFrameEntries.slice(0, 6).map((e) => ({
          label: e.target,
          value: e.automationStackFrame ?? "—",
        })),
      ),
    );
  }

  if (prototypes.navigatorOwnProps.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_navigator_own_props",
        "prototype_tamper",
        "problem",
        "Власні властивості на екземплярі navigator",
        `У нормі Object.getOwnPropertyNames(navigator) порожній, але виявлено власні властивості: ${prototypes.navigatorOwnProps.join(", ")}.`,
        [
          {
            label: "Object.getOwnPropertyNames(navigator)",
            value: prototypes.navigatorOwnProps.join(", "),
          },
        ],
      ),
    );
  }

  const getterEntries = prototypes.entries.filter((e) => e.kind === "getter");
  const methodEntries = prototypes.entries.filter((e) => e.kind === "method");

  const hardTamperedGetters = getterEntries.filter(hasHardTamper);
  const softTamperedGetters = getterEntries.filter(hasSoftTamper);

  if (hardTamperedGetters.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_getters_tampered",
        "prototype_tamper",
        "problem",
        "Перевизначено нативні геттери Navigator / Screen / DOM",
        `Виявлено підміну на ${hardTamperedGetters.length} геттер(ах): ${hardTamperedGetters
          .map((e) => `${e.target} (${e.issues.join(", ")})`)
          .slice(0, 4)
          .join("; ")}.`,
        hardTamperedGetters.slice(0, 6).map((e) => ({
          label: e.target,
          value: e.issues.join(" • "),
        })),
      ),
    );
  } else if (softTamperedGetters.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_getters_soft",
        "prototype_tamper",
        "inaccuracy",
        "Нетипові дескриптори геттерів Navigator / Screen / DOM",
        `Деякі геттери мають нестандартні name/length: ${softTamperedGetters.map((e) => e.target).join(", ")}.`,
        softTamperedGetters.slice(0, 6).map((e) => ({
          label: e.target,
          value: e.issues.join(" • "),
        })),
      ),
    );
  }

  const hardTamperedMethods = methodEntries.filter(hasHardTamper);
  const softTamperedMethods = methodEntries.filter(hasSoftTamper);

  if (hardTamperedMethods.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_methods_tampered",
        "prototype_tamper",
        "problem",
        "Перевизначено методи Canvas / WebGL / DOM / Audio / Intl",
        `Виявлено підміну або Proxy на ${hardTamperedMethods.length} метод(ах): ${hardTamperedMethods
          .map((e) => `${e.target} (${e.issues.join(", ")})`)
          .slice(0, 4)
          .join("; ")}.`,
        hardTamperedMethods.slice(0, 6).map((e) => ({
          label: e.target,
          value: e.issues.join(" • "),
        })),
      ),
    );
  } else if (softTamperedMethods.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_methods_soft",
        "prototype_tamper",
        "inaccuracy",
        "Нетипові дескриптори методів Canvas / WebGL / DOM / Intl",
        `Виявлено невідповідність name/length у методах: ${softTamperedMethods.map((e) => e.target).join(", ")}.`,
        softTamperedMethods.slice(0, 6).map((e) => ({
          label: e.target,
          value: e.issues.join(" • "),
        })),
      ),
    );
  }

  if (protoIssuesCount === 0) {
    const existingCount = prototypes.entries.filter((e) => e.exists).length;
    checks.push(
      makeCheck(
        "proto_integrity_ok",
        "prototype_tamper",
        "ok",
        "Прототипи та нативні геттери без ознак Proxy-підміни",
        `Перевірено ${existingCount} нативних геттерів і методів (Navigator, Screen, Canvas, OffscreenCanvas, WebGL, DOM, Audio, Date, Intl, Permissions, Math) через toString, Behemoth/srcdoc Iframe, циклічний __proto__, Object.create(fn).toString() та Reflect.ownKeys.`,
        [
          { label: "Function.toString", value: "native + cross-realm OK" },
          {
            label: "srcdoc iframe isolation",
            value:
              prototypes.srcdocSharesRealm === null
                ? "не перевірено"
                : "ізольовано",
          },
          { label: "Перевірено API", value: String(existingCount) },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 3. HTTP Headers vs JS API (User-Agent + Sec-CH-UA* + Accept-Language + Intl)
  // ---------------------------------------------------------------------------
  const httpUa = (httpHeaders.get("user-agent") ?? "").trim();
  const jsUa = submission.navigatorUserAgent.trim();
  const httpChPlatform = stripQuotes(httpHeaders.get("sec-ch-ua-platform"));
  const httpChMobile = stripQuotes(httpHeaders.get("sec-ch-ua-mobile"));
  const httpChUa = httpHeaders.get("sec-ch-ua");
  const httpChPlatVer = stripQuotes(httpHeaders.get("sec-ch-ua-platform-version"));
  const httpChArch = stripQuotes(httpHeaders.get("sec-ch-ua-arch"));
  const httpChModel = stripQuotes(httpHeaders.get("sec-ch-ua-model"));
  const httpChBitness = stripQuotes(httpHeaders.get("sec-ch-ua-bitness"));

  const uaSummary = parseUserAgentSummary(
    jsUa || httpUa,
    userAgentData.platform ?? httpChPlatform,
  );
  const uaMismatches: string[] = [];

  if (httpUa && jsUa && httpUa !== jsUa) {
    uaMismatches.push("HTTP User-Agent ≠ navigator.userAgent");
  }

  if (userAgentData.supported && userAgentData.brands.length === 0) {
    uaMismatches.push(
      "navigator.userAgentData.brands порожній (перевизначення UA без userAgentMetadata)",
    );
  }

  if (
    httpChPlatform &&
    userAgentData.platform &&
    httpChPlatform.toLowerCase() !== userAgentData.platform.toLowerCase()
  ) {
    uaMismatches.push(
      `Sec-CH-UA-Platform ("${httpChPlatform}") ≠ userAgentData.platform ("${userAgentData.platform}")`,
    );
  }

  const chOs = parsePlatformHint(httpChPlatform ?? userAgentData.platform);
  if (chOs !== "other" && uaSummary.os !== "other" && chOs !== uaSummary.os) {
    uaMismatches.push(
      `Платформа Client Hints (${chOs}) суперечить ОС з UA (${uaSummary.os})`,
    );
  }

  if (httpChMobile !== null && userAgentData.mobile !== null) {
    const httpMobileBool = httpChMobile === "?1";
    if (httpMobileBool !== userAgentData.mobile) {
      uaMismatches.push(
        `Sec-CH-UA-Mobile (${httpChMobile}) ≠ userAgentData.mobile (${userAgentData.mobile})`,
      );
    }
  }

  const httpMajor = extractSecChMajorVersion(httpChUa, []);
  const jsMajor = extractSecChMajorVersion(
    null,
    userAgentData.fullVersionList.length > 0
      ? userAgentData.fullVersionList
      : userAgentData.brands,
  );
  if (
    uaSummary.browserVersion &&
    httpMajor &&
    uaSummary.browserVersion !== httpMajor
  ) {
    uaMismatches.push(
      `Версія браузера в UA (${uaSummary.browserVersion}) ≠ Sec-CH-UA (${httpMajor})`,
    );
  }
  if (
    uaSummary.browserVersion &&
    jsMajor &&
    uaSummary.browserVersion !== jsMajor
  ) {
    uaMismatches.push(
      `Версія браузера в UA (${uaSummary.browserVersion}) ≠ userAgentData (${jsMajor})`,
    );
  }

  const httpFullList = realBrandVersionMap(
    parseSecChBrandList(httpHeaders.get("sec-ch-ua-full-version-list")),
  );
  const jsFullList = realBrandVersionMap(userAgentData.fullVersionList);
  for (const [brand, version] of httpFullList) {
    const js = jsFullList.get(brand);
    if (js && js !== version) {
      uaMismatches.push(
        `Sec-CH-UA-Full-Version-List[${brand}] ("${version}") ≠ fullVersionList ("${js}")`,
      );
    }
  }
  if (
    httpFullList.size > 0 &&
    userAgentData.fullVersionList.length > 0 &&
    jsFullList.size > 0 &&
    !Array.from(httpFullList.keys()).some((b) => jsFullList.has(b))
  ) {
    uaMismatches.push(
      "Набори брендів у Sec-CH-UA-Full-Version-List і fullVersionList не перетинаються",
    );
  }

  if (
    httpChPlatVer &&
    userAgentData.platformVersion &&
    httpChPlatVer !== userAgentData.platformVersion
  ) {
    uaMismatches.push(
      `Platform-Version HTTP ("${httpChPlatVer}") ≠ JS ("${userAgentData.platformVersion}")`,
    );
  }
  if (
    httpChArch &&
    userAgentData.architecture &&
    httpChArch.toLowerCase() !== userAgentData.architecture.toLowerCase()
  ) {
    uaMismatches.push(
      `Arch HTTP ("${httpChArch}") ≠ JS ("${userAgentData.architecture}")`,
    );
  }
  if (
    httpChBitness &&
    userAgentData.bitness &&
    httpChBitness !== userAgentData.bitness
  ) {
    uaMismatches.push(
      `Bitness HTTP ("${httpChBitness}") ≠ JS ("${userAgentData.bitness}")`,
    );
  }
  if (
    httpChModel !== null &&
    userAgentData.model !== null &&
    httpChModel !== userAgentData.model
  ) {
    uaMismatches.push(
      `Model HTTP ("${httpChModel}") ≠ JS ("${userAgentData.model}")`,
    );
  }

  const uaDetails: NetworkCheckDetail[] = [
    { label: "HTTP UA", value: httpUa || "—" },
    { label: "JS UA", value: jsUa || "—" },
    { label: "Sec-CH-UA-Platform", value: httpChPlatform ?? "не надіслано" },
    {
      label: "userAgentData (HE)",
      value: userAgentData.supported
        ? [
            userAgentData.platform,
            userAgentData.platformVersion,
            userAgentData.architecture,
            userAgentData.bitness ? `${userAgentData.bitness}-bit` : null,
            Array.from(jsFullList.values())[0] ?? null,
          ]
            .filter(Boolean)
            .join(" • ") || "підтримується (brands порожній)"
        : "не підтримується",
    },
  ];

  const isModernChromium =
    uaSummary.browser === "chrome" &&
    (uaSummary.browserVersion ?? 0) >= 95;

  if (uaMismatches.length > 0) {
    checks.push(
      makeCheck(
        "headers_ua_ch_mismatch",
        "headers_js_api",
        "problem",
        "Розбіжність User-Agent / Sec-CH-UA* та navigator.userAgentData",
        uaMismatches.join("; "),
        uaDetails,
      ),
    );
  } else if (isModernChromium && !userAgentData.supported) {
    checks.push(
      makeCheck(
        "headers_uadata_missing",
        "headers_js_api",
        "inaccuracy",
        "Відсутній navigator.userAgentData у сучасному Chromium",
        `Заявлено ${uaSummary.browser} ${uaSummary.browserVersion}, але API navigator.userAgentData недоступне (можлива підміна UA під Chrome з іншого рушія).`,
        uaDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "headers_ua_ch_ok",
        "headers_js_api",
        "ok",
        "User-Agent і Client Hints узгоджені з JS API",
        "Заголовки User-Agent / Sec-CH-UA* та navigator.userAgentData.getHighEntropyValues() не мають конфліктів.",
        uaDetails,
      ),
    );
  }

  // Accept-Language vs navigator.languages vs Intl.DateTimeFormat().resolvedOptions()
  const acceptHeader = httpHeaders.get("accept-language");
  const acceptList = parseAcceptLanguage(acceptHeader);
  const jsLangs = submission.navigatorLanguages;
  const intlLocale = intl.locale;

  const acceptPrimaryBase = baseLang(acceptList[0]);
  const jsPrimaryBase = baseLang(jsLangs[0]);
  const intlBase = baseLang(intlLocale);
  const jsBaseSet = new Set(jsLangs.map(baseLang).filter(Boolean));
  const acceptBaseSet = new Set(acceptList.map(baseLang).filter(Boolean));
  // Chrome скорочує Accept-Language до однієї мови, тож решту списку можна
  // порівнювати лише тоді, коли заголовок містить кілька мов.
  const acceptListComparable = acceptList.length > 1 && jsBaseSet.size > 0;
  const langListDiff =
    acceptListComparable &&
    (acceptBaseSet.size !== jsBaseSet.size ||
      [...acceptBaseSet].some((l) => !jsBaseSet.has(l)));

  const langDetails: NetworkCheckDetail[] = [
    { label: "Accept-Language", value: acceptHeader ?? "не надіслано" },
    {
      label: "navigator.languages",
      value: jsLangs.length > 0 ? jsLangs.join(", ") : "порожньо",
    },
    { label: "Intl.locale", value: intlLocale ?? "невідомо" },
    { label: "Intl.timeZone", value: intl.timeZone ?? "невідомо" },
  ];

  if (acceptPrimaryBase && jsPrimaryBase && acceptPrimaryBase !== jsPrimaryBase) {
    checks.push(
      makeCheck(
        "headers_lang_primary_mismatch",
        "headers_js_api",
        "problem",
        "Основна мова Accept-Language не збігається з navigator.languages",
        `HTTP Accept-Language починається з "${acceptList[0]}", тоді як navigator.languages[0] — "${jsLangs[0]}".`,
        langDetails,
      ),
    );
  } else if (
    intlBase &&
    jsBaseSet.size > 0 &&
    !jsBaseSet.has(intlBase) &&
    (!acceptPrimaryBase || intlBase !== acceptPrimaryBase)
  ) {
    checks.push(
      makeCheck(
        "headers_lang_intl_mismatch",
        "headers_js_api",
        "problem",
        "Intl.DateTimeFormat locale суперечить мовам браузера",
        `Локаль Intl ("${intlLocale}") відсутня у navigator.languages (${jsLangs.join(", ")}) та не відповідає Accept-Language.`,
        langDetails,
      ),
    );
  } else if (
    (intlBase && jsPrimaryBase && intlBase !== jsPrimaryBase) ||
    (acceptList[0] &&
      jsLangs[0] &&
      acceptList[0].toLowerCase() !== jsLangs[0].toLowerCase()) ||
    langListDiff
  ) {
    checks.push(
      makeCheck(
        "headers_lang_soft_diff",
        "headers_js_api",
        "inaccuracy",
        "Часткова відмінність локалей (регіон або друга мова)",
        langListDiff
          ? `Основна мова збігається, але набір мов Accept-Language [${acceptList.join(", ")}] відрізняється від navigator.languages [${jsLangs.join(", ")}].`
          : `Базові мови сумісні, але локаль Intl ("${intlLocale ?? "—"}") або регіон Accept-Language ("${acceptList[0] ?? "—"}") відрізняються від "${jsLangs[0] ?? "—"}".`,
        langDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "headers_lang_ok",
        "headers_js_api",
        "ok",
        "Accept-Language, navigator.languages та Intl узгоджені",
        `Мовний профіль (${jsLangs[0] ?? acceptList[0] ?? intlLocale ?? "—"}) збігається між HTTP-заголовками, Navigator та Intl.${!acceptListComparable && jsLangs.length > 1 ? " Accept-Language містить одну мову (Chrome скорочує заголовок), тому порівнено лише основну." : ""}`,
        langDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // Версія ядра за фічами рушія (Chrome / Firefox)
  // ---------------------------------------------------------------------------
  const versionBrowser =
    uaSummary.browser === "chrome" || uaSummary.browser === "firefox" ? uaSummary.browser : null;
  if (versionBrowser && uaSummary.browserVersion && submission.versionFeatures) {
    const verdict = evaluateVersionFeatures(
      versionBrowser,
      uaSummary.browserVersion,
      submission.versionFeatures,
    );
    const name = versionBrowser === "chrome" ? "Chrome" : "Firefox";
    const versionDetails: NetworkCheckDetail[] = [
      { label: "Заявлена версія", value: `${name} ${uaSummary.browserVersion}` },
      { label: "Порівняно фіч", value: String(verdict.compared) },
      {
        label: "Відсутні",
        value:
          verdict.missing.map((f) => `${f.label} (${name} ${f[versionBrowser]})`).join(", ") || "немає",
      },
      {
        label: "Новіші за заявлену",
        value:
          verdict.unexpected.map((f) => `${f.label} (${name} ${f[versionBrowser]})`).join(", ") ||
          "немає",
      },
    ];
    if (verdict.missing.length > 0) {
      checks.push(
        makeCheck(
          "version_features_missing",
          "headers_js_api",
          verdict.missing.length >= 2 ? "problem" : "inaccuracy",
          `Ядро старіше за заявлену версію ${name}`,
          `Заявлено ${name} ${uaSummary.browserVersion}, але немає ${verdict.missing.length} фіч, доступних з ранніших версій (${verdict.missing.map((f) => f.label).join(", ")}). Ядро ймовірно не новіше за ${name} ${verdict.impliedMaxVersion}. Типово для антидетекту зі старим ядром під новим User-Agent.`,
          versionDetails,
        ),
      );
    } else if (verdict.unexpected.length >= 2) {
      checks.push(
        makeCheck(
          "version_features_newer",
          "headers_js_api",
          "inaccuracy",
          `Ядро новіше за заявлену версію ${name}`,
          `Заявлено ${name} ${uaSummary.browserVersion}, але є фічі пізніших версій: ${verdict.unexpected.map((f) => f.label).join(", ")}. User-Agent занижено.`,
          versionDetails,
        ),
      );
    } else {
      checks.push(
        makeCheck(
          "version_features_ok",
          "headers_js_api",
          "ok",
          `Фічі рушія відповідають ${name} ${uaSummary.browserVersion}`,
          `Порівняно ${verdict.compared} фіч JS/CSS/Intl із версіями їх появи (запас ${VERSION_MARGIN} версії).`,
          versionDetails,
        ),
      );
    }
  }

  return checks;
}
