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
  "asia/katmandu": "Asia/Kathmandu",
  "asia/rangoon": "Asia/Yangon",
  "america/godthab": "America/Nuuk",
};

function parseFormFactorsHeader(header: string | null): string[] {
  if (!header) return [];
  return Array.from(header.matchAll(/"([^"]+)"/g))
    .map((m) => (m[1] ?? "").trim().toLowerCase())
    .filter(Boolean)
    .sort();
}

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
  if (main.oscpu && other.oscpu && main.oscpu !== other.oscpu) {
    diffs.push(
      `oscpu: Main "${main.oscpu}" vs ${otherName} "${other.oscpu}"`,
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

  const tTzMain = canonicalTz(main.temporalTimeZone);
  const tTzOther = canonicalTz(other.temporalTimeZone);
  if (tTzMain && tTzOther && tTzMain !== tTzOther) {
    diffs.push(`Temporal TZ: Main "${tTzMain}" vs ${otherName} "${tTzOther}"`);
  }
  if (
    main.temporalOffsetMinutes !== undefined &&
    main.temporalOffsetMinutes !== null &&
    other.temporalOffsetMinutes !== undefined &&
    other.temporalOffsetMinutes !== null &&
    main.temporalOffsetMinutes !== other.temporalOffsetMinutes
  ) {
    diffs.push(
      `Temporal offset: Main ${main.temporalOffsetMinutes} vs ${otherName} ${other.temporalOffsetMinutes}`,
    );
  }

  if (main.screen && other.screen) {
    const sA = main.screen;
    const sB = other.screen;
    if (
      sA.width !== sB.width ||
      sA.height !== sB.height ||
      sA.availWidth !== sB.availWidth ||
      sA.availHeight !== sB.availHeight ||
      sA.colorDepth !== sB.colorDepth ||
      Math.abs(sA.devicePixelRatio - sB.devicePixelRatio) > 0.01
    ) {
      diffs.push(
        `screen/DPR: Main ${sA.width}×${sA.height} (avail ${sA.availWidth}×${sA.availHeight}, ${sA.colorDepth}b, DPR=${sA.devicePixelRatio}) vs ${otherName} ${sB.width}×${sB.height} (avail ${sB.availWidth}×${sB.availHeight}, ${sB.colorDepth}b, DPR=${sB.devicePixelRatio})`,
      );
    }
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
    entry.newInstanceThrowsTypeError === false ||
    entry.classExtendsThrowsTypeError === false ||
    entry.nullProtoToStringThrows === false ||
    entry.strictArgsCallerThrows === false ||
    Boolean(entry.automationStackFrame)
  );
}

function hasSoftTamper(entry: ApiIntegrityEntry): boolean {
  if (!entry.exists || hasHardTamper(entry)) return false;
  return (
    !entry.nameValid ||
    !entry.lengthValid ||
    entry.nameDescriptorValid === false ||
    entry.lengthDescriptorValid === false
  );
}

export function analyzeLieDetectionSignals(input: {
  httpHeaders: Headers;
  submission: LieDetectionSubmission;
}): NetworkCheck[] {
  const checks: NetworkCheck[] = [];
  const { httpHeaders, submission } = input;
  const { realms, prototypes, userAgentData, intl } = submission;
  const httpUa = (httpHeaders.get("user-agent") ?? "").trim();
  const jsUa = submission.navigatorUserAgent.trim();
  const httpChPlatform = stripQuotes(httpHeaders.get("sec-ch-ua-platform"));
  const uaSummary = parseUserAgentSummary(
    jsUa || httpUa,
    userAgentData.platform ?? httpChPlatform,
  );

  // ---------------------------------------------------------------------------
  // 1. Main Thread vs Iframe vs BehemothIframe vs Web Worker / SharedWorker / ServiceWorker
  // ---------------------------------------------------------------------------
  const softRealmDiffs: string[] = [];
  const allRealmDiffs: string[] = [
    ...compareRealmPair(realms.main, "Iframe", realms.iframe, softRealmDiffs),
    ...(realms.behemothIframe
      ? compareRealmPair(realms.main, "BehemothIframe", realms.behemothIframe, softRealmDiffs)
      : []),
    ...(realms.srcdocIframe
      ? compareRealmPair(realms.main, "SrcdocIframe", realms.srcdocIframe, softRealmDiffs)
      : []),
    ...compareRealmPair(realms.main, "WebWorker", realms.worker, softRealmDiffs),
    ...(realms.nestedWorker
      ? compareRealmPair(realms.main, "NestedWorker", realms.nestedWorker, softRealmDiffs)
      : []),
    ...(realms.moduleWorker
      ? compareRealmPair(realms.main, "ModuleWorker", realms.moduleWorker, softRealmDiffs)
      : []),
    ...compareRealmPair(realms.main, "SharedWorker", realms.sharedWorker, softRealmDiffs),
    ...(realms.serviceWorker
      ? compareRealmPair(realms.main, "ServiceWorker", realms.serviceWorker, softRealmDiffs)
      : []),
  ];

  // Cross-check userAgentData Main vs Iframe / BehemothIframe / Srcdoc / Workers / ServiceWorker
  const uaRealms: Array<[string, RealmSnapshot]> = [
    ["Iframe", realms.iframe],
    ...(realms.behemothIframe
      ? ([["BehemothIframe", realms.behemothIframe]] as Array<[string, RealmSnapshot]>)
      : []),
    ...(realms.srcdocIframe
      ? ([["SrcdocIframe", realms.srcdocIframe]] as Array<[string, RealmSnapshot]>)
      : []),
    ["Worker", realms.worker],
    ...(realms.nestedWorker
      ? ([["NestedWorker", realms.nestedWorker]] as Array<[string, RealmSnapshot]>)
      : []),
    ...(realms.moduleWorker
      ? ([["ModuleWorker", realms.moduleWorker]] as Array<[string, RealmSnapshot]>)
      : []),
    ["SharedWorker", realms.sharedWorker],
    ...(realms.serviceWorker
      ? ([["ServiceWorker", realms.serviceWorker]] as Array<[string, RealmSnapshot]>)
      : []),
  ];
  for (const [realmName, realm] of uaRealms) {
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
    if (
      userAgentData.wow64 !== undefined &&
      userAgentData.wow64 !== null &&
      workerUa.wow64 !== undefined &&
      workerUa.wow64 !== null &&
      userAgentData.wow64 !== workerUa.wow64
    ) {
      allRealmDiffs.push(
        `userAgentData.wow64: Main ${userAgentData.wow64} vs ${realmName} ${workerUa.wow64}`,
      );
    }
    const mainFfRealm = Array.isArray(userAgentData.formFactors)
      ? userAgentData.formFactors.map((s) => s.trim().toLowerCase()).filter(Boolean).sort()
      : [];
    const workerFfRealm = Array.isArray(workerUa.formFactors)
      ? workerUa.formFactors.map((s) => s.trim().toLowerCase()).filter(Boolean).sort()
      : [];
    if (
      mainFfRealm.length > 0 &&
      workerFfRealm.length > 0 &&
      mainFfRealm.join(",") !== workerFfRealm.join(",")
    ) {
      allRealmDiffs.push(
        `userAgentData.formFactors: Main [${mainFfRealm.join(",")}] vs ${realmName} [${workerFfRealm.join(",")}]`,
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
    realms.srcdocIframe?.supported ? "SrcdocIframe" : null,
    realms.worker.supported ? "WebWorker" : null,
    realms.nestedWorker?.supported ? "NestedWorker" : null,
    realms.moduleWorker?.supported ? "ModuleWorker" : null,
    realms.sharedWorker.supported ? "SharedWorker" : null,
    realms.serviceWorker?.supported ? "ServiceWorker" : null,
  ].filter(Boolean);
  const missingRealms: string[] = [
    !realms.iframe.supported ? `Iframe (${realms.iframe.error ?? "недоступно"})` : null,
    realms.behemothIframe && !realms.behemothIframe.supported
      ? `BehemothIframe (${realms.behemothIframe.error ?? "недоступно"})`
      : null,
    realms.srcdocIframe && !realms.srcdocIframe.supported
      ? `SrcdocIframe (${realms.srcdocIframe.error ?? "недоступно"})`
      : null,
    !realms.worker.supported ? `WebWorker (${realms.worker.error ?? "недоступно"})` : null,
    realms.nestedWorker && !realms.nestedWorker.supported
      ? `NestedWorker (${realms.nestedWorker.error ?? "недоступно"})`
      : null,
    realms.moduleWorker && !realms.moduleWorker.supported
      ? `ModuleWorker (${realms.moduleWorker.error ?? "недоступно"})`
      : null,
    !realms.sharedWorker.supported
      ? `SharedWorker (${realms.sharedWorker.error ?? "недоступно"})`
      : null,
    realms.serviceWorker && !realms.serviceWorker.supported
      ? `ServiceWorker (${realms.serviceWorker.error ?? "недоступно"})`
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
    ...(realms.main.temporalTimeZone || intl.temporalTimeZone
      ? [
          {
            label: "Temporal TZ (Main / SW)",
            value: `${intl.temporalTimeZone ?? realms.main.temporalTimeZone ?? "—"} / ${realms.serviceWorker?.temporalTimeZone ?? "—"}`,
          },
        ]
      : []),
  ];

  // Перевірка Temporal.Now.timeZoneId() проти Intl/Date у всіх 6 контекстах.
  const temporalMismatches: string[] = [];
  const namedRealms: Array<[string, RealmSnapshot | undefined]> = [
    ["Main", realms.main],
    ["Iframe", realms.iframe],
    ["BehemothIframe", realms.behemothIframe],
    ["SrcdocIframe", realms.srcdocIframe],
    ["WebWorker", realms.worker],
    ["NestedWorker", realms.nestedWorker],
    ["ModuleWorker", realms.moduleWorker],
    ["SharedWorker", realms.sharedWorker],
    ["ServiceWorker", realms.serviceWorker],
  ];
  for (const [rName, r] of namedRealms) {
    if (!r?.supported) continue;
    const tTz = canonicalTz(r.temporalTimeZone);
    const iTz = canonicalTz(r.timezone ?? (rName === "Main" ? intl.timeZone : null));
    if (tTz && iTz && tTz !== iTz) {
      temporalMismatches.push(`${rName}: Temporal "${tTz}" ≠ Intl "${iTz}"`);
    }
    if (
      r.temporalOffsetMinutes !== undefined &&
      r.temporalOffsetMinutes !== null &&
      r.timezoneOffsetMinutes !== null &&
      r.temporalOffsetMinutes !== r.timezoneOffsetMinutes
    ) {
      temporalMismatches.push(
        `${rName}: Temporal offset ${r.temporalOffsetMinutes} ≠ Date offset ${r.timezoneOffsetMinutes}`,
      );
    }
  }
  if (intl.temporalTimeZone && intl.timeZone) {
    const tTz = canonicalTz(intl.temporalTimeZone);
    const iTz = canonicalTz(intl.timeZone);
    if (tTz && iTz && tTz !== iTz && temporalMismatches.length === 0) {
      temporalMismatches.push(`Main: Temporal "${tTz}" ≠ Intl "${iTz}"`);
    }
  }
  if (temporalMismatches.length > 0) {
    checks.push(
      makeCheck(
        "temporal_timezone_mismatch",
        "headers_js_api",
        "problem",
        "Витік часового поясу через Temporal.Now.timeZoneId()",
        `Розбіжність між Temporal.Now та Intl/Date: ${temporalMismatches.join("; ")}. Типово для антидетекту або розширення, що підміняє лише Intl/Date, але забуває новий Temporal API.`,
        [
          { label: "Temporal TZ (Main)", value: intl.temporalTimeZone ?? realms.main.temporalTimeZone ?? "—" },
          { label: "Intl timeZone", value: intl.timeZone ?? realms.main.timezone ?? "—" },
          { label: "Конфлікти", value: temporalMismatches.join(" | ") },
        ],
      ),
    );
  }

  // Worker & ServiceWorker HTTP Header Leak Probe (/api/network/worker-echo)
  const echoMismatches: string[] = [];
  const workerRealms: Array<[string, RealmSnapshot]> = [
    ["WebWorker", realms.worker],
    ...(realms.nestedWorker
      ? ([["NestedWorker", realms.nestedWorker]] as Array<[string, RealmSnapshot]>)
      : []),
    ...(realms.moduleWorker
      ? ([["ModuleWorker", realms.moduleWorker]] as Array<[string, RealmSnapshot]>)
      : []),
    ["SharedWorker", realms.sharedWorker],
    ...(realms.serviceWorker
      ? ([["ServiceWorker", realms.serviceWorker]] as Array<[string, RealmSnapshot]>)
      : []),
  ];
  const mainEcho = realms.main.httpEcho;
  if (uaSummary.browser === "firefox") {
    for (const [rName, r] of [["Main", realms.main] as const, ...workerRealms]) {
      const he = r.httpEcho;
      if (
        he?.ok &&
        (he.secChUa ||
          he.secChPlatform ||
          he.secChArch ||
          he.secChPlatformVersion ||
          he.secChFullVersionList ||
          he.secChBitness ||
          he.secChWow64 ||
          he.secChFormFactors)
      ) {
        echoMismatches.push(`${rName} HTTP fetch надіслав Sec-CH-UA* під Firefox`);
      }
    }
  }
  for (const [rName, r] of workerRealms) {
    const wEcho = r.supported ? r.httpEcho : null;
    if (!wEcho?.ok) continue;
    if (mainEcho?.ok) {
      if (mainEcho.ua && wEcho.ua && mainEcho.ua !== wEcho.ua) {
        echoMismatches.push(`${rName} HTTP User-Agent ≠ Main`);
      }
      const mLang = baseLang(parseAcceptLanguage(mainEcho.acceptLanguage)[0]);
      const wLang = baseLang(parseAcceptLanguage(wEcho.acceptLanguage)[0]);
      if (mLang && wLang && mLang !== wLang) {
        echoMismatches.push(`${rName} Accept-Language ("${wLang}") ≠ Main ("${mLang}")`);
      }
      if (mainEcho.secChUa && wEcho.secChUa) {
        const mMaj = extractSecChMajorVersion(mainEcho.secChUa, []);
        const wMaj = extractSecChMajorVersion(wEcho.secChUa, []);
        if (mMaj !== null && wMaj !== null && mMaj !== wMaj) {
          echoMismatches.push(`${rName} Sec-CH-UA major ${wMaj} ≠ Main ${mMaj}`);
        }
      }
      if (
        mainEcho.secChPlatform &&
        wEcho.secChPlatform &&
        stripQuotes(mainEcho.secChPlatform)?.toLowerCase() !==
          stripQuotes(wEcho.secChPlatform)?.toLowerCase()
      ) {
        echoMismatches.push(
          `${rName} Sec-CH-UA-Platform (${wEcho.secChPlatform}) ≠ Main (${mainEcho.secChPlatform})`,
        );
      }
      if (mainEcho.secChMobile && wEcho.secChMobile && mainEcho.secChMobile !== wEcho.secChMobile) {
        echoMismatches.push(`${rName} Sec-CH-UA-Mobile (${wEcho.secChMobile}) ≠ Main (${mainEcho.secChMobile})`);
      }
      const mArch = stripQuotes(mainEcho.secChArch ?? null)?.toLowerCase();
      const wArch = stripQuotes(wEcho.secChArch ?? null)?.toLowerCase();
      if (mArch && wArch && mArch !== wArch) {
        echoMismatches.push(`${rName} Sec-CH-UA-Arch ("${wArch}") ≠ Main ("${mArch}")`);
      }
      const mPlatVer = stripQuotes(mainEcho.secChPlatformVersion ?? null);
      const wPlatVer = stripQuotes(wEcho.secChPlatformVersion ?? null);
      if (mPlatVer && wPlatVer && mPlatVer !== wPlatVer) {
        echoMismatches.push(`${rName} Platform-Version ("${wPlatVer}") ≠ Main ("${mPlatVer}")`);
      }
      const mBit = stripQuotes(mainEcho.secChBitness ?? null);
      const wBit = stripQuotes(wEcho.secChBitness ?? null);
      if (mBit && wBit && mBit !== wBit) {
        echoMismatches.push(`${rName} Bitness ("${wBit}") ≠ Main ("${mBit}")`);
      }
      const mWow = stripQuotes(mainEcho.secChWow64 ?? null);
      const wWow = stripQuotes(wEcho.secChWow64 ?? null);
      if (mWow && wWow && mWow !== wWow) {
        echoMismatches.push(`${rName} WoW64 ("${wWow}") ≠ Main ("${mWow}")`);
      }
      const mFf = parseFormFactorsHeader(mainEcho.secChFormFactors ?? null);
      const wFf = parseFormFactorsHeader(wEcho.secChFormFactors ?? null);
      if (mFf.length > 0 && wFf.length > 0 && mFf.join(",") !== wFf.join(",")) {
        echoMismatches.push(`${rName} Form-Factors [${wFf.join(",")}] ≠ Main [${mFf.join(",")}]`);
      }
      const mFull = realBrandVersionMap(parseSecChBrandList(mainEcho.secChFullVersionList ?? null));
      const wFull = realBrandVersionMap(parseSecChBrandList(wEcho.secChFullVersionList ?? null));
      for (const [brand, mVer] of mFull) {
        const wVer = wFull.get(brand);
        if (wVer && wVer !== mVer) {
          echoMismatches.push(`${rName} Full-Version[${brand}] ("${wVer}") ≠ Main ("${mVer}")`);
        }
      }
      if (wEcho.secFetchDest && wEcho.secFetchDest !== "empty") {
        echoMismatches.push(`${rName} Sec-Fetch-Dest="${wEcho.secFetchDest}" (для Worker очікується empty)`);
      }
    } else if (jsUa && wEcho.ua && wEcho.ua !== jsUa) {
      echoMismatches.push(`${rName} HTTP User-Agent ≠ navigator.userAgent`);
    }
  }
  if (echoMismatches.length > 0) {
    checks.push(
      makeCheck(
        "worker_http_header_mismatch",
        "realm_consistency",
        "problem",
        "Витік реальних HTTP-заголовків у fetch() з Worker / ServiceWorker",
        `${echoMismatches.join("; ")}. Типовий слід CDP setUserAgentOverride або розширення, що не оновлює мережеві заголовки воркерів.`,
        [
          { label: "Main HTTP UA", value: mainEcho?.ua ?? httpUa ?? "—" },
          { label: "Worker HTTP UA", value: realms.worker.httpEcho?.ua ?? "—" },
          { label: "SW HTTP UA", value: realms.serviceWorker?.httpEcho?.ua ?? "—" },
          { label: "Розбіжності", value: echoMismatches.join(" | ") },
        ],
      ),
    );
  }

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

  const navSymbolsCount = prototypes.navigatorOwnSymbolsCount ?? 0;
  if (prototypes.navigatorOwnProps.length > 0 || navSymbolsCount > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "proto_navigator_own_props",
        "prototype_tamper",
        "problem",
        "Власні властивості або символи на екземплярі navigator",
        `У нормі Object.getOwnPropertyNames(navigator) і Symbol-ключі порожні, але виявлено: props=[${prototypes.navigatorOwnProps.join(", ") || "—"}], symbols=${navSymbolsCount}.`,
        [
          {
            label: "Object.getOwnPropertyNames(navigator)",
            value: prototypes.navigatorOwnProps.join(", ") || "порожньо",
          },
          {
            label: "Own Symbols count",
            value: String(navSymbolsCount),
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

  // Worker-scope Prototype & JS-Engine Integrity
  const workerProtoIssues: string[] = [];
  for (const [rName, r] of workerRealms) {
    const wi = r.supported ? r.workerIntegrity : null;
    if (!wi) continue;
    if (wi.fnToStringNative === false) {
      workerProtoIssues.push(`${rName}: Function.prototype.toString не нативна`);
    }
    if (wi.navigatorUaGetterNative === false) {
      workerProtoIssues.push(`${rName}: WorkerNavigator.userAgent геттер підмінено`);
    }
    if (wi.navigatorOwnProps.length > 0) {
      workerProtoIssues.push(
        `${rName}: власні властивості navigator [${wi.navigatorOwnProps.join(", ")}]`,
      );
    }
    if (
      uaSummary.browser === "chrome" &&
      ((wi.evalToStringLength !== null && wi.evalToStringLength !== 33) ||
        wi.errorStackStyle !== "v8")
    ) {
      workerProtoIssues.push(
        `${rName}: рушій JS (evalLen=${wi.evalToStringLength}, stack=${wi.errorStackStyle}) ≠ V8`,
      );
    } else if (
      uaSummary.browser === "firefox" &&
      ((wi.evalToStringLength !== null && wi.evalToStringLength !== 37) ||
        wi.errorStackStyle !== "at_symbol")
    ) {
      workerProtoIssues.push(
        `${rName}: рушій JS (evalLen=${wi.evalToStringLength}, stack=${wi.errorStackStyle}) ≠ SpiderMonkey`,
      );
    }
  }
  if (workerProtoIssues.length > 0) {
    protoIssuesCount += 1;
    checks.push(
      makeCheck(
        "worker_prototype_tamper",
        "prototype_tamper",
        "problem",
        "Підміна прототипів або конфлікт рушія в WebWorker / ServiceWorker",
        workerProtoIssues.join("; "),
        workerProtoIssues.slice(0, 6).map((msg, idx) => ({
          label: `Аномалія ${idx + 1}`,
          value: msg,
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
  const httpChMobile = stripQuotes(httpHeaders.get("sec-ch-ua-mobile"));
  const httpChUa = httpHeaders.get("sec-ch-ua");
  const httpChPlatVer = stripQuotes(httpHeaders.get("sec-ch-ua-platform-version"));
  const httpChArch = stripQuotes(httpHeaders.get("sec-ch-ua-arch"));
  const httpChModel = stripQuotes(httpHeaders.get("sec-ch-ua-model"));
  const httpChBitness = stripQuotes(httpHeaders.get("sec-ch-ua-bitness"));
  const httpChWow64Raw = stripQuotes(httpHeaders.get("sec-ch-ua-wow64"));
  const httpChWow64 =
    httpChWow64Raw === "?1" ? true : httpChWow64Raw === "?0" ? false : null;
  const httpChFormFactors = parseFormFactorsHeader(
    httpHeaders.get("sec-ch-ua-form-factors"),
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
  if (
    httpChWow64 !== null &&
    userAgentData.wow64 !== undefined &&
    userAgentData.wow64 !== null &&
    httpChWow64 !== userAgentData.wow64
  ) {
    uaMismatches.push(
      `WoW64 HTTP (${String(httpChWow64)}) ≠ JS (${String(userAgentData.wow64)})`,
    );
  }
  if (
    userAgentData.wow64 === true &&
    (uaSummary.os === "macos" || uaSummary.os === "linux" || uaSummary.os === "android")
  ) {
    uaMismatches.push(
      `userAgentData.wow64=true неможливий на ОС ${uaSummary.os}`,
    );
  }
  const jsFormFactors = Array.isArray(userAgentData.formFactors)
    ? userAgentData.formFactors.map((s) => s.trim().toLowerCase()).filter(Boolean).sort()
    : [];
  if (
    httpChFormFactors.length > 0 &&
    jsFormFactors.length > 0 &&
    httpChFormFactors.join(",") !== jsFormFactors.join(",")
  ) {
    uaMismatches.push(
      `Form-Factors HTTP [${httpChFormFactors.join(", ")}] ≠ JS [${jsFormFactors.join(", ")}]`,
    );
  }
  if (
    jsFormFactors.length > 0 &&
    uaSummary.os === "android" &&
    userAgentData.mobile === true &&
    jsFormFactors.includes("desktop") &&
    !jsFormFactors.includes("mobile")
  ) {
    uaMismatches.push(
      `formFactors=["Desktop"] суперечить Android/mobile=true`,
    );
  } else if (
    jsFormFactors.length > 0 &&
    (uaSummary.os === "windows" || uaSummary.os === "macos" || uaSummary.os === "linux") &&
    userAgentData.mobile === false &&
    jsFormFactors.includes("mobile") &&
    !jsFormFactors.includes("desktop")
  ) {
    uaMismatches.push(
      `formFactors=["Mobile"] суперечить десктопній ОС ${uaSummary.os}`,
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

  if (uaSummary.browser === "firefox" && (userAgentData.supported || Boolean(httpChUa) || Boolean(httpChPlatform))) {
    checks.push(
      makeCheck(
        "headers_firefox_ch_leak",
        "headers_js_api",
        "problem",
        "Витік Client Hints (Sec-CH-UA / userAgentData) у профілі Firefox",
        `Заявлено Firefox, який не підтримує User-Agent Client Hints, але виявлено ${[
          userAgentData.supported ? "navigator.userAgentData" : null,
          httpChUa ? "Sec-CH-UA" : null,
          httpChPlatform ? "Sec-CH-UA-Platform" : null,
        ]
          .filter(Boolean)
          .join(", ")}. Ознака Chromium з підміненим User-Agent.`,
        uaDetails,
      ),
    );
  } else if (uaMismatches.length > 0) {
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
    {
      label: "Intl.calendar / numbering",
      value: `${intl.calendar ?? "—"} / ${intl.numberingSystem ?? "—"}`,
    },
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

  // Navigator identity matrix (platform / vendor / productSub / oscpu / buildID)
  if (submission.navigatorIdentity && (uaSummary.browser === "chrome" || uaSummary.browser === "firefox")) {
    const id = submission.navigatorIdentity;
    const idMismatches: string[] = [];

    if (uaSummary.os === "windows" && id.platform !== "Win32") {
      idMismatches.push(`platform="${id.platform}" (для Windows очікується "Win32")`);
    } else if (uaSummary.os === "macos" && id.platform !== "MacIntel") {
      idMismatches.push(`platform="${id.platform}" (для macOS очікується "MacIntel")`);
    } else if (
      (uaSummary.os === "linux" || uaSummary.os === "android") &&
      !/^Linux/i.test(id.platform)
    ) {
      idMismatches.push(`platform="${id.platform}" (для ${uaSummary.os} очікується Linux*)`);
    }

    if (uaSummary.browser === "chrome") {
      if (id.vendor !== "Google Inc.") {
        idMismatches.push(`vendor="${id.vendor}" (у Chrome очікується "Google Inc.")`);
      }
      if (id.productSub !== "20030107") {
        idMismatches.push(`productSub="${id.productSub}" (у Chrome очікується "20030107")`);
      }
      if (id.oscpu !== null) {
        idMismatches.push(`oscpu="${id.oscpu}" (у Chrome відсутній)`);
      }
      if (id.buildID !== null) {
        idMismatches.push(`buildID="${id.buildID}" (у Chrome відсутній)`);
      }
    } else if (uaSummary.browser === "firefox") {
      if (id.vendor !== "") {
        idMismatches.push(`vendor="${id.vendor}" (у Firefox очікується порожній рядок)`);
      }
      if (id.productSub !== "20100101") {
        idMismatches.push(`productSub="${id.productSub}" (у Firefox очікується "20100101")`);
      }
      if (id.oscpu === null) {
        idMismatches.push("відсутній navigator.oscpu (у Firefox завжди є)");
      } else {
        if (uaSummary.os === "windows" && !/Windows/i.test(id.oscpu)) {
          idMismatches.push(`oscpu="${id.oscpu}" суперечить Windows`);
        } else if (uaSummary.os === "macos" && !/Mac OS X/i.test(id.oscpu)) {
          idMismatches.push(`oscpu="${id.oscpu}" суперечить macOS`);
        } else if (
          (uaSummary.os === "linux" || uaSummary.os === "android") &&
          !/Linux|Android/i.test(id.oscpu)
        ) {
          idMismatches.push(`oscpu="${id.oscpu}" суперечить ${uaSummary.os}`);
        }
      }
      if (id.buildID === null) {
        idMismatches.push("відсутній navigator.buildID (у Firefox завжди є)");
      } else if (id.buildID !== "20181001000000") {
        idMismatches.push(
          `navigator.buildID="${id.buildID}" (у справжньому Firefox заморожено на "20181001000000")`,
        );
      }
      if (
        id.appVersion &&
        (!id.appVersion.startsWith("5.0 (") ||
          /Chrome\/|AppleWebKit\//i.test(id.appVersion))
      ) {
        idMismatches.push(
          `appVersion="${id.appVersion}" (у Firefox очікується короткий "5.0 (...)")`,
        );
      }
    }

    if (
      uaSummary.browser === "chrome" &&
      id.appVersion &&
      jsUa.startsWith("Mozilla/") &&
      id.appVersion !== jsUa.slice("Mozilla/".length)
    ) {
      idMismatches.push("navigator.appVersion не збігається з navigator.userAgent");
    }

    if (idMismatches.length > 0) {
      checks.push(
        makeCheck(
          "navigator_platform_mismatch",
          "headers_js_api",
          "problem",
          "Матриця navigator.platform / vendor / oscpu суперечить браузеру або ОС",
          idMismatches.join("; "),
          [
            { label: "Заявлено", value: `${uaSummary.browser} / ${uaSummary.os}` },
            { label: "platform / vendor", value: `${id.platform || "—"} / "${id.vendor}"` },
            { label: "productSub", value: id.productSub || "—" },
            { label: "oscpu / buildID", value: `${id.oscpu ?? "—"} / ${id.buildID ?? "—"}` },
            ...(id.appVersion ? [{ label: "appVersion", value: id.appVersion }] : []),
          ],
        ),
      );
    }

    const engineApiIssues: string[] = [];
    if (uaSummary.browser === "firefox" && uaSummary.os !== "android") {
      if (id.hasNavigatorConnection === true) {
        engineApiIssues.push("navigator.connection присутній під Firefox");
      }
      if (id.hasWebkitAppRegion === true) {
        engineApiIssues.push("CSS -webkit-app-region підтримується під Firefox");
      }
      if (id.hasMozFocusRing === false) {
        engineApiIssues.push("CSS selector(:-moz-focusring) не підтримується під Firefox");
      }
    } else if (uaSummary.browser === "chrome" && id.hasMozFocusRing === true) {
      engineApiIssues.push("CSS selector(:-moz-focusring) підтримується під Chrome");
    }
    if (engineApiIssues.length > 0) {
      checks.push(
        makeCheck(
          "engine_css_api_mismatch",
          "headers_js_api",
          "problem",
          `CSS/JS матриця рушія суперечить ${uaSummary.browser === "firefox" ? "Firefox (Gecko)" : "Chrome (Blink)"}`,
          `${engineApiIssues.join("; ")}. Ознака підміни User-Agent поверх іншого рушія браузера.`,
          [
            { label: "navigator.connection", value: String(id.hasNavigatorConnection ?? "—") },
            { label: "CSS -webkit-app-region", value: String(id.hasWebkitAppRegion ?? "—") },
            { label: "CSS :-moz-focusring", value: String(id.hasMozFocusRing ?? "—") },
          ],
        ),
      );
    }
  }

  // Global Privacy Control (Sec-GPC HTTP header vs navigator.globalPrivacyControl JS API)
  const httpSecGpc = httpHeaders.get("sec-gpc")?.trim() ?? null;
  const jsGpc = submission.navigatorIdentity?.globalPrivacyControl ?? null;
  if ((jsGpc === true && httpSecGpc !== "1") || (httpSecGpc === "1" && jsGpc === false)) {
    checks.push(
      makeCheck(
        "headers_gpc_mismatch",
        "headers_js_api",
        "problem",
        "Розбіжність Global Privacy Control між HTTP Sec-GPC та navigator.globalPrivacyControl",
        `navigator.globalPrivacyControl=${String(jsGpc)}, тоді як HTTP-заголовок Sec-GPC=${httpSecGpc ?? "не надіслано"}. У штатному браузері JS-прапорець і заголовок Sec-GPC: 1 завжди синхронізовані — ознака підміни налаштування лише на рівні JS або pref без мережевого заголовка.`,
        [
          { label: "navigator.globalPrivacyControl", value: String(jsGpc) },
          { label: "HTTP Sec-GPC", value: httpSecGpc ?? "не надіслано" },
        ],
      ),
    );
  }

  // Cross-Intl API locale consistency
  if (submission.crossIntl) {
    const entries = Object.entries(submission.crossIntl).filter(
      (pair): pair is [string, string] => Boolean(pair[1]),
    );
    if (entries.length >= 2) {
      const uniqueFull = new Set(entries.map(([, v]) => v.toLowerCase()));
      const uniqueBase = new Set(entries.map(([, v]) => baseLang(v)).filter(Boolean));
      const crossDetails = entries.map(([k, v]) => ({ label: `Intl.${k}`, value: v }));
      if (uniqueBase.size > 1) {
        checks.push(
          makeCheck(
            "intl_cross_api_mismatch",
            "headers_js_api",
            "problem",
            "Різні Intl API повідомляють різні базові мови",
            `Часткова підміна Intl: ${entries.map(([k, v]) => `${k}=${v}`).join(", ")}.`,
            crossDetails,
          ),
        );
      } else if (uniqueFull.size > 1) {
        checks.push(
          makeCheck(
            "intl_cross_api_mismatch",
            "headers_js_api",
            "inaccuracy",
            "Локалі різних Intl API відрізняються регіоном",
            `Базова мова збігається, але регіони відрізняються: ${entries.map(([k, v]) => `${k}=${v}`).join(", ")}.`,
            crossDetails,
          ),
        );
      }
    }
  }

  // Intl / ICU / CLDR Build Consistency
  if (submission.intlBuild) {
    const ib = submission.intlBuild;
    const icuIssues: string[] = [];
    if (
      ib.supportedTimeZonesCount !== null &&
      (ib.supportedTimeZonesCount < 350 || ib.supportedTimeZonesCount > 700)
    ) {
      icuIssues.push(`кількість timeZone в ICU=${ib.supportedTimeZonesCount} (очікується 350..700)`);
    }
    if (ib.displayNameUs !== null && ib.displayNameUs !== "United States") {
      icuIssues.push(`Intl.DisplayNames('en').of('US')="${ib.displayNameUs}"`);
    }
    if (ib.datePartsCount !== null && ib.datePartsCount < 5) {
      icuIssues.push(`formatToParts() повернув замало частин (${ib.datePartsCount})`);
    }
    if (ib.timeZoneNameLong !== null && ib.timeZoneNameLong.trim().length === 0) {
      icuIssues.push("порожній timeZoneName у formatToParts()");
    }
    if (intl.locale && (intl.calendar === "" || intl.numberingSystem === "")) {
      icuIssues.push("порожні calendar/numberingSystem в Intl.DateTimeFormat().resolvedOptions()");
    }
    if (icuIssues.length > 0) {
      checks.push(
        makeCheck(
          "intl_icu_anomaly",
          "headers_js_api",
          "inaccuracy",
          "Нетиповий набір ICU / CLDR у Intl API",
          `${icuIssues.join("; ")}. Може свідчити про кастомне складання або перехоплення Intl.`,
          [
            { label: "ICU TimeZones", value: String(ib.supportedTimeZonesCount ?? "—") },
            { label: "Europe/Kyiv in ICU", value: String(ib.hasEuropeKyiv ?? "—") },
            { label: "DisplayNames('US')", value: ib.displayNameUs ?? "—" },
            { label: "dateParts / TZName", value: `${ib.datePartsCount ?? "—"} / ${ib.timeZoneNameLong ?? "—"}` },
          ],
        ),
      );
    }
    if (ib.dateToLocaleMatch === false) {
      checks.push(
        makeCheck(
          "intl_tolocalestring_mismatch",
          "headers_js_api",
          "inaccuracy",
          "Date.prototype.toLocaleString() розходиться з Intl.DateTimeFormat",
          "Результат Date.prototype.toLocaleString() не збігається з еквівалентним викликом Intl.DateTimeFormat — ознака часткового хука локалі або часового поясу.",
          [
            { label: "dateToLocaleMatch", value: "false" },
            { label: "Intl.locale / timeZone", value: `${intl.locale ?? "—"} / ${intl.timeZone ?? "—"}` },
          ],
        ),
      );
    }
  }

  if (
    typeof submission.clockOriginDriftMs === "number" &&
    Number.isFinite(submission.clockOriginDriftMs) &&
    Math.abs(submission.clockOriginDriftMs) > 60_000
  ) {
    checks.push(
      makeCheck(
        "clock_origin_drift",
        "headers_js_api",
        "problem",
        "Розбіжність Date.now() та performance.timeOrigin (офлайн-підміна часу)",
        `Різниця між Date.now() та performance.timeOrigin + performance.now() становить ${Math.round(submission.clockOriginDriftMs / 1000)} с (> 60 с). Ознака JS-хука над Date для підміни часу або часового поясу.`,
        [
          {
            label: "Date.now() − (timeOrigin + now)",
            value: `${submission.clockOriginDriftMs} мс`,
          },
        ],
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
