import type { AutomationSubmission } from "@/modules/automation/types";
import type {
  CheckSeverity,
  ClaimedBrowser,
  ClaimedOs,
  NetworkCategory,
  NetworkCheck,
  NetworkCheckDetail,
} from "@/modules/network/types";

type AutomationCategory = Extract<
  NetworkCategory,
  "automation_cdp" | "behavior_biometrics"
>;

const CATEGORY_LABELS: Record<AutomationCategory, string> = {
  automation_cdp: "Автоматизація, WebDriver & CDP",
  behavior_biometrics: "Поведінка та Біометрія",
};

function makeCheck(
  id: string,
  category: AutomationCategory,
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

export function analyzeAutomationSignals(input: {
  submission: AutomationSubmission;
  claimedBrowser?: ClaimedBrowser;
  claimedOs?: ClaimedOs;
  workerUserAgent?: string | null;
  fnToStringTampered?: boolean;
  webglWorkerMismatch?: boolean;
  webglRenderer?: string | null;
}): NetworkCheck[] {
  const checks: NetworkCheck[] = [];
  const { webdriver, cdp, headlessEnv, permissions, behavior } = input.submission;
  const claimedBrowser = input.claimedBrowser ?? "unsupported";
  const claimedOs = input.claimedOs ?? "other";

  // ---------------------------------------------------------------------------
  // 1. WebDriver, Prototype Deletion & Playwright/Puppeteer/Selenium Artifacts
  // ---------------------------------------------------------------------------
  const wdDetails: NetworkCheckDetail[] = [
    {
      label: "navigator.webdriver / typeof",
      value: `${webdriver.webdriver === null ? "null" : String(webdriver.webdriver)} (${webdriver.webdriverTypeof})`,
    },
    {
      label: "navigator ownProps / webdriver writable",
      value: `${webdriver.navigatorOwnProps.length > 0 ? webdriver.navigatorOwnProps.join(", ") : "порожньо"} / ${webdriver.webdriverWritable === null ? "—" : String(webdriver.webdriverWritable)}`,
    },
    {
      label: "pwInitScripts / exposeFunction",
      value: `${String(webdriver.pwInitScriptsDetected)} / ${webdriver.exposeFunctionLeaks.length > 0 ? webdriver.exposeFunctionLeaks.join(", ") : "чисто"}`,
    },
    {
      label: "Артефакти window/doc",
      value:
        webdriver.artifacts.length > 0
          ? webdriver.artifacts.join(", ")
          : "не знайдено",
    },
    {
      label: "DOM атрибути",
      value:
        webdriver.documentAttributes.length > 0
          ? webdriver.documentAttributes.join(", ")
          : "не знайдено",
    },
  ];

  const wdReasons: string[] = [];
  if (webdriver.webdriver === true) wdReasons.push("navigator.webdriver === true");
  if (webdriver.webdriverTypeof === "undefined") {
    wdReasons.push("typeof navigator.webdriver === 'undefined' (видалений геттер)");
  }
  if (webdriver.hasOwnWebdriverOnInstance) {
    wdReasons.push("власна властивість navigator.webdriver на екземплярі");
  }
  if (webdriver.navigatorOwnProps.length > 0) {
    wdReasons.push(
      `Object.getOwnPropertyNames(navigator) непорожній (${webdriver.navigatorOwnProps.join(", ")})`,
    );
  }
  if (webdriver.webdriverWritable === true) {
    wdReasons.push("navigator.webdriver перезаписується (writable)");
  }
  if (webdriver.pwInitScriptsDetected) {
    wdReasons.push("виявлено window.__pwInitScripts (Playwright)");
  }
  if (webdriver.exposeFunctionLeaks.length > 0) {
    wdReasons.push(`exposeFunction leak: ${webdriver.exposeFunctionLeaks.join(", ")}`);
  }
  if (webdriver.artifacts.length > 0) {
    wdReasons.push(`артефакти: ${webdriver.artifacts.join(", ")}`);
  }
  if (webdriver.documentAttributes.length > 0) {
    wdReasons.push(`DOM-атрибути: ${webdriver.documentAttributes.join(", ")}`);
  }
  if (
    webdriver.protoWebdriverDescValid === false &&
    webdriver.protoWebdriverIssues &&
    webdriver.protoWebdriverIssues.length > 0
  ) {
    wdReasons.push(...webdriver.protoWebdriverIssues);
  }

  if (wdReasons.length > 0) {
    checks.push(
      makeCheck(
        "webdriver_detected",
        "automation_cdp",
        "problem",
        "Виявлено ознаки WebDriver / Playwright / Puppeteer / Selenium",
        `Браузер містить сліди автоматизації або грубого маскування webdriver: ${wdReasons.join("; ")}.`,
        wdDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "webdriver_clean",
        "automation_cdp",
        "ok",
        "WebDriver та артефакти автоматизації відсутні",
        "navigator.webdriver = false (нативний геттер, не перезаписується), ownProperties порожній, маркерів Playwright/Puppeteer/Selenium не знайдено.",
        wdDetails,
      ),
    );
  }

  if (webdriver.firefoxAutomationArtifacts && webdriver.firefoxAutomationArtifacts.length > 0) {
    checks.push(
      makeCheck(
        "firefox_automation_detected",
        "automation_cdp",
        "problem",
        "Виявлено артефакти автоматизації Firefox (Marionette / Juggler / BiDi)",
        `Виявлено глобальні змінні Firefox-драйвера: ${webdriver.firefoxAutomationArtifacts.join(", ")}.`,
        [
          {
            label: "Firefox артефакти",
            value: webdriver.firefoxAutomationArtifacts.join(", "),
          },
        ],
      ),
    );
  }
  if (webdriver.cdpBindingGlobals.length > 0) {
    checks.push(
      makeCheck(
        "cdp_binding_globals",
        "automation_cdp",
        "inaccuracy",
        "Підозрілі безіменні нативні глобали на window (Runtime.addBinding)",
        `Знайдено ${webdriver.cdpBindingGlobals.length} безіменних нативних функцій на window (${webdriver.cdpBindingGlobals.slice(0, 6).join(", ")}), які створює CDP Runtime.addBinding.`,
        [
          {
            label: "Глобальні імена",
            value: webdriver.cdpBindingGlobals.join(", "),
          },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 2. CDP Runtime.enable (Chrome <=136 & 137+) & SourceURL Leaks
  // ---------------------------------------------------------------------------
  const cdpDetails: NetworkCheckDetail[] = [
    {
      label: "Runtime.enable / DevTools",
      value: `${cdp.runtimeEnableDetected ? "активний" : "не зафіксовано"}${cdp.workerRuntimeEnableDetected ? " (+Worker)" : ""}`,
    },
    {
      label: "Error.stack trap (Chrome <=136)",
      value: cdp.errorStackGetterTriggered ? "спрацював" : "не спрацював",
    },
    {
      label: "Error.prepareStackTrace (Chrome 137+)",
      value: cdp.prepareStackTraceSkipped
        ? "пропущено (non-configurable)"
        : cdp.prepareStackTraceTriggered
          ? "спрацював"
          : "не спрацював",
    },
    {
      label: "Error.name lookups",
      value: `${cdp.errorNameGetterCount} (${cdp.extraNameLookupsDetected ? "аномалія >1" : "норма"})`,
    },
    ...(cdp.domElementIdGetterTriggered !== undefined
      ? [
          {
            label: "DOM div.id getter",
            value: cdp.domElementIdGetterTriggered ? "спрацював" : "не спрацював",
          },
        ]
      : []),
    {
      label: "sourceUrl / click stack",
      value:
        [...cdp.sourceUrlLeaks, ...behavior.clickStackLeaks].join("; ") ||
        "чисто",
    },
  ];

  const allSourceUrlLeaks = Array.from(
    new Set([...cdp.sourceUrlLeaks, ...behavior.clickStackLeaks]),
  );
  const allBareFiles = Array.from(
    new Set([...cdp.bareSourceUrlFiles, ...behavior.clickBareStackFiles]),
  );

  // Пастки Error.stack / prepareStackTrace / Error.name спрацьовують і при
  // відкритих DevTools у звичайному браузері. Без фреймів автоматизації це
  // спостереження про інспекцію, а не доказ автоматизації.
  const anyRuntimeEnable =
    cdp.runtimeEnableDetected || Boolean(cdp.workerRuntimeEnableDetected);
  const inspectionOnly = anyRuntimeEnable && allSourceUrlLeaks.length === 0;
  if (inspectionOnly) {
    const triggers: string[] = [];
    if (cdp.errorStackGetterTriggered) triggers.push("Error.stack getter");
    if (cdp.prepareStackTraceTriggered) triggers.push("Error.prepareStackTrace");
    if (cdp.extraNameLookupsDetected) {
      triggers.push(`Error.name викликано ${cdp.errorNameGetterCount} раз(и)`);
    }
    if (cdp.domElementIdGetterTriggered) {
      triggers.push("DOM element id getter");
    }
    if (cdp.workerRuntimeEnableDetected) {
      triggers.push("Worker Runtime.enable");
    }
    checks.push(
      makeCheck(
        "cdp_inspection_observed",
        "automation_cdp",
        "inaccuracy",
        "Активна інспекція сторінки (DevTools або CDP-клієнт)",
        `Спрацювали пастки серіалізації помилок: ${triggers.join("; ")}. Так поводяться і відкриті DevTools у звичайному браузері, і CDP-автоматизація; фреймів автоматизації у стеку не знайдено.`,
        cdpDetails,
      ),
    );
  } else if (anyRuntimeEnable || allSourceUrlLeaks.length > 0) {
    const triggers: string[] = [];
    if (cdp.errorStackGetterTriggered) triggers.push("Error.stack getter");
    if (cdp.prepareStackTraceTriggered) triggers.push("Error.prepareStackTrace (Chrome 137+)");
    if (cdp.extraNameLookupsDetected) {
      triggers.push(`Error.name викликано ${cdp.errorNameGetterCount} раз(и)`);
    }
    if (cdp.domElementIdGetterTriggered) {
      triggers.push("DOM element id getter");
    }
    if (cdp.workerRuntimeEnableDetected) {
      triggers.push("Worker Runtime.enable");
    }
    if (allSourceUrlLeaks.length > 0) {
      triggers.push(`фрейми автоматизації в Error.stack (${allSourceUrlLeaks[0]})`);
    }

    checks.push(
      makeCheck(
        "cdp_runtime_detected",
        "automation_cdp",
        "problem",
        "Виявлено активний CDP (Runtime.enable / sourceURL / DevTools)",
        `Зафіксовано активний протокол автоматизації або інспекції: ${triggers.join("; ")}.`,
        cdpDetails,
      ),
    );
  } else if (allBareFiles.length > 0) {
    checks.push(
      makeCheck(
        "cdp_sourceurl_bare_file",
        "automation_cdp",
        "inaccuracy",
        "Підозрілий bare-файл без URL у стеку помилок (sourceURL)",
        `У Error.stack знайдено ім'я файлу без повного URL (${allBareFiles.join(", ")}), що може бути інжектом //# sourceURL (зокрема app.js у старих версіях патчів).`,
        [
          ...cdpDetails,
          { label: "Bare файли у стеку", value: allBareFiles.join(", ") },
        ],
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "cdp_clean",
        "automation_cdp",
        "ok",
        "Ознак відкритого CDP (Runtime.enable) та sourceURL не виявлено",
        "Усі 4 пастки (Error.stack, Error.prepareStackTrace, Error.name count, DOM element id getter) та стек викликів чисті — сторонній CDP-інспектор не активний.",
        cdpDetails,
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 3. Document Interception (Patchright/CDP Fetch) & IPC Flooding Protection
  // ---------------------------------------------------------------------------
  let protectionFailed = false;
  if (cdp.documentInterception.supported && cdp.documentInterception.intercepted) {
    protectionFailed = true;
    checks.push(
      makeCheck(
        "cdp_document_interception",
        "automation_cdp",
        "problem",
        "Перехоплення документа через CDP (Fetch.fulfillRequest / Patchright)",
        "Головний HTML-документ завантажено з transferSize > 0, але з порожнім nextHopProtocol і без Service Worker — характерний слід route.fulfill() або Patchright із addInitScript/exposeFunction.",
        [
          {
            label: "nextHopProtocol",
            value: cdp.documentInterception.nextHopProtocol || '"" (порожньо)',
          },
          {
            label: "transferSize / workerStart",
            value: `${cdp.documentInterception.transferSize ?? "—"} B / ${cdp.documentInterception.workerStart ?? "—"}`,
          },
        ],
      ),
    );
  }

  if (cdp.ipcFlooding.supported && cdp.ipcFlooding.disabled) {
    protectionFailed = true;
    checks.push(
      makeCheck(
        "cdp_ipc_flooding_disabled",
        "automation_cdp",
        "problem",
        "Вимкнено захист від IPC flooding (--disable-ipc-flooding-protection)",
        "Усі 300 швидких викликів history.replaceState() в iframe пройшли без обмеження (у звичайному Chrome ліміт — 200 за 10 с). Цей прапор за замовчуванням додають Playwright і Puppeteer.",
        [
          {
            label: "history.replaceState застосовано",
            value: `${cdp.ipcFlooding.applied ?? "?"} / 300`,
          },
        ],
      ),
    );
  }

  if (
    !protectionFailed &&
    (cdp.documentInterception.supported || cdp.ipcFlooding.supported)
  ) {
    // Картка описує лише ті перевірки, які реально виконувалися.
    const verified = [
      cdp.documentInterception.supported ? "доставка документа" : null,
      cdp.ipcFlooding.supported ? "IPC rate-limit" : null,
    ].filter(Boolean);
    const notVerified = [
      !cdp.documentInterception.supported ? "доставка документа" : null,
      !cdp.ipcFlooding.supported ? "IPC rate-limit" : null,
    ].filter(Boolean);
    checks.push(
      makeCheck(
        "cdp_browser_protections_ok",
        "automation_cdp",
        "ok",
        `Перевірено: ${verified.join(" та ")} — в нормі`,
        `Порушень не виявлено (${verified.join(", ")}).${notVerified.length > 0 ? ` Не перевірялося в цьому рушії: ${notVerified.join(", ")}.` : ""}`,
        [
          {
            label: "nextHopProtocol",
            value: cdp.documentInterception.supported
              ? cdp.documentInterception.nextHopProtocol || "—"
              : "не застосовується",
          },
          {
            label: "IPC replaceState (з 300)",
            value: cdp.ipcFlooding.supported
              ? String(cdp.ipcFlooding.applied ?? "—")
              : cdp.ipcFlooding.error ?? "обмежено рушієм",
          },
        ],
      ),
    );
  }

  if (cdp.navTiming?.supported && cdp.navTiming.anomalous) {
    checks.push(
      makeCheck(
        "nav_timing_anomaly",
        "automation_cdp",
        "inaccuracy",
        "Аномальні таймінги PerformanceNavigationTiming",
        `Порушено монотонність навігації: fetchStart=${cdp.navTiming.fetchStart} мс, responseEnd=${cdp.navTiming.responseEnd} мс, transferSize=${cdp.navTiming.transferSize} B — ознака синтетичної підміни документа або збою перехоплення.`,
        [
          {
            label: "fetchStart / responseEnd",
            value: `${cdp.navTiming.fetchStart ?? "—"} / ${cdp.navTiming.responseEnd ?? "—"} мс`,
          },
          {
            label: "transferSize / duration",
            value: `${cdp.navTiming.transferSize ?? "—"} B / ${cdp.navTiming.duration ?? "—"} мс`,
          },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 4. Headless Chrome, Plugins Array, Viewport & ActiveText OS Leak
  // ---------------------------------------------------------------------------
  const isMobile =
    headlessEnv.userAgentDataMobile === true ||
    claimedOs === "android" ||
    claimedOs === "ios";

  const ch = headlessEnv.creepHeuristics;
  const likeHeadlessSignals = ch
    ? {
        noChrome: claimedBrowser === "chrome" && !isMobile && !headlessEnv.hasWindowChrome,
        hasPermissionsBug:
          claimedBrowser === "chrome" &&
          permissions.permissionsQueryState === "prompt" &&
          permissions.notificationPermission === "denied",
        noPlugins: claimedBrowser === "chrome" && !isMobile && headlessEnv.pluginsCount === 0,
        noMimeTypes:
          claimedBrowser === "chrome" &&
          !isMobile &&
          (headlessEnv.mimeTypesCount ?? 0) === 0,
        notificationIsDenied:
          claimedBrowser === "chrome" && permissions.notificationPermission === "denied",
        hasKnownBgColor:
          claimedOs === "windows" &&
          (headlessEnv.chromiumMajor ?? 0) >= 138 &&
          headlessEnv.activeTextLight === "rgb(255, 0, 0)" &&
          !headlessEnv.forcedColorsActive,
        prefersLightColor: ch.prefersLightColor,
        uaDataIsBlank: ch.uaDataPlatformBlank,
        pdfIsDisabled: headlessEnv.pdfViewerEnabled === false,
        noTaskbar: ch.noTaskbar,
        hasVvpScreenRes: ch.vvpMatchesScreen,
        hasSwiftShader: Boolean(
          input.webglRenderer && /SwiftShader/i.test(input.webglRenderer),
        ),
        noWebShare: ch.noWebShare,
      }
    : null;

  const likeHeadlessKeys = likeHeadlessSignals
    ? (Object.keys(likeHeadlessSignals) as Array<keyof typeof likeHeadlessSignals>)
    : [];
  const likeHeadlessTrueKeys = likeHeadlessSignals
    ? likeHeadlessKeys.filter((k) => likeHeadlessSignals[k])
    : [];
  const likeHeadlessRating =
    likeHeadlessKeys.length > 0
      ? Math.round((likeHeadlessTrueKeys.length / likeHeadlessKeys.length) * 100)
      : null;

  const headlessRatingSignals = ch
    ? {
        webDriverIsOn:
          webdriver.webdriver === true || webdriver.webdriverTypeof === "undefined",
        hasHeadlessUA: headlessEnv.hasHeadlessUa || ch.hasHeadlessAppVersion,
        hasHeadlessWorkerUA: Boolean(
          input.workerUserAgent && /HeadlessChrome/i.test(input.workerUserAgent),
        ),
      }
    : null;
  const headlessRating = headlessRatingSignals
    ? Math.round(
        (Object.values(headlessRatingSignals).filter(Boolean).length /
          Object.keys(headlessRatingSignals).length) *
          100,
      )
    : null;

  const stealthSignals = ch
    ? {
        hasIframeProxy: ch.detachedSrcdocContentWindow,
        hasHighChromeIndex:
          claimedBrowser === "chrome" && !isMobile && ch.highChromeKeyIndex,
        hasBadChromeRuntime: ch.badChromeRuntime,
        hasToStringProxy: Boolean(input.fnToStringTampered),
        hasBadWebGL: Boolean(input.webglWorkerMismatch),
      }
    : null;
  const stealthTrueCount = stealthSignals
    ? Object.values(stealthSignals).filter(Boolean).length
    : 0;
  const stealthRating = stealthSignals
    ? Math.round((stealthTrueCount / Object.keys(stealthSignals).length) * 100)
    : null;

  const headlessDetails: NetworkCheckDetail[] = [
    {
      label: "window.chrome / plugins",
      value: `${headlessEnv.hasWindowChrome ? "є" : "відсутній"} / ${headlessEnv.pluginsCount} (valid=${headlessEnv.isValidPluginArray})`,
    },
    {
      label: "Viewport / Screen",
      value: `${headlessEnv.viewportWidth}×${headlessEnv.viewportHeight} / ${headlessEnv.screenWidth}×${headlessEnv.screenHeight}`,
    },
    {
      label: "any-pointer / rtt",
      value: `[${headlessEnv.anyPointerValues.join(", ") || "—"}] / ${headlessEnv.connectionRtt ?? "—"} мс`,
    },
    {
      label: "ActiveText (light)",
      value: headlessEnv.activeTextLight ?? "—",
    },
    ...(likeHeadlessRating !== null
      ? [
          {
            label: "LikeHeadless / Headless / Stealth",
            value: `${likeHeadlessRating}% (${likeHeadlessTrueKeys.join(", ") || "—"}) / ${headlessRating ?? 0}% / ${stealthRating ?? 0}%`,
          },
        ]
      : []),
  ];

  const hardHeadlessReasons: string[] = [];
  if (headlessEnv.hasHeadlessUa || ch?.hasHeadlessAppVersion) {
    hardHeadlessReasons.push("HeadlessChrome у User-Agent, brands або appVersion");
  }
  if (headlessEnv.isChromium && !isMobile && !headlessEnv.hasWindowChrome) {
    hardHeadlessReasons.push("відсутній window.chrome у десктопному Chromium (chrome-headless-shell)");
  }
  if (
    !headlessEnv.isValidPluginArray ||
    headlessEnv.pluginOverflowValid === false ||
    headlessEnv.pluginSelfRefValid === false
  ) {
    hardHeadlessReasons.push("невалідний або підроблений navigator.plugins (PluginArray)");
  }

  const softHeadlessReasons: string[] = [];
  if (
    claimedOs === "windows" &&
    (headlessEnv.chromiumMajor ?? 0) >= 138 &&
    headlessEnv.activeTextLight === "rgb(255, 0, 0)" &&
    !headlessEnv.forcedColorsActive
  ) {
    softHeadlessReasons.push(
      "ActiveText === rgb(255, 0, 0) при заявленій Windows у Chrome 138+ (характерно для Linux/macOS контейнера)",
    );
  }
  if (
    (headlessEnv.viewportWidth === 800 && headlessEnv.viewportHeight === 600) ||
    (headlessEnv.viewportWidth === 1280 && headlessEnv.viewportHeight === 720) ||
    (headlessEnv.screenWidth === 800 && headlessEnv.screenHeight === 600)
  ) {
    softHeadlessReasons.push(
      `дефолтний розмір автоматизації (${headlessEnv.viewportWidth}×${headlessEnv.viewportHeight}, екран ${headlessEnv.screenWidth}×${headlessEnv.screenHeight})`,
    );
  }
  if (
    !isMobile &&
    headlessEnv.anyPointerValues.length === 1 &&
    headlessEnv.anyPointerValues[0] === "none"
  ) {
    softHeadlessReasons.push("any-pointer: none на десктопному профілі (відсутня миша)");
  }
  if (headlessEnv.connectionRtt === 0 && claimedOs !== "android") {
    softHeadlessReasons.push("navigator.connection.rtt === 0");
  }
  if (
    headlessEnv.isChromium &&
    !isMobile &&
    headlessEnv.pluginsCount === 0 &&
    headlessEnv.pdfViewerEnabled === false
  ) {
    softHeadlessReasons.push("0 плагінів та pdfViewerEnabled === false у Chromium");
  }
  if (
    headlessEnv.userAgentDataFullBrands.includes("Chromium") &&
    !headlessEnv.userAgentDataFullBrands.some((b) =>
      /Google Chrome/i.test(b),
    )
  ) {
    softHeadlessReasons.push(
      "лише Chromium без Google Chrome у fullVersionList (Chrome for Testing / Playwright Chromium)",
    );
  }
  if (
    claimedBrowser === "chrome" &&
    permissions.notificationPermission === "denied" &&
    permissions.permissionsQueryState === "denied"
  ) {
    softHeadlessReasons.push(
      "Notification.permission === 'denied' за замовчуванням (характерно для Headless Chrome)",
    );
  }

  const wcShape = headlessEnv.windowChromeShape;
  if (claimedBrowser === "chrome" && !isMobile && wcShape?.present) {
    const wcLeak = wcShape.hasRuntimeOnMessage === true;
    const wcReasons: string[] = [];
    if (wcShape.csiNative === false) wcReasons.push("csi() не нативна");
    if (wcShape.loadTimesNative === false) wcReasons.push("loadTimes() не нативна");
    if (
      typeof wcShape.csiStartDeltaMs === "number" &&
      Math.abs(wcShape.csiStartDeltaMs) > 1000
    ) {
      wcReasons.push(
        `csi().startE відстоїть від performance.timeOrigin на ${wcShape.csiStartDeltaMs} мс (у Chrome ≈ 0)`,
      );
    }
    if (typeof wcShape.csiPageT === "number" && wcShape.csiPageT <= 0) {
      wcReasons.push(`csi().pageT = ${wcShape.csiPageT} (у Chrome > 0)`);
    }
    if (
      typeof wcShape.loadTimesKeysCount === "number" &&
      (wcShape.loadTimesKeysCount < 10 || wcShape.loadTimesKeysCount > 16)
    ) {
      wcReasons.push(`loadTimes() має ${wcShape.loadTimesKeysCount} ключів (у Chrome 13)`);
    }
    if (
      typeof wcShape.loadTimesRequestTimeDeltaMs === "number" &&
      Math.abs(wcShape.loadTimesRequestTimeDeltaMs) > 60_000
    ) {
      wcReasons.push(
        `loadTimes().requestTime відстоїть від timeOrigin на ${wcShape.loadTimesRequestTimeDeltaMs} мс`,
      );
    }
    const navNextHop = cdp.documentInterception.nextHopProtocol;
    if (
      wcShape.loadTimesConnectionInfo &&
      navNextHop &&
      ((wcShape.loadTimesConnectionInfo === "h2" && navNextHop === "http/1.1") ||
        (wcShape.loadTimesConnectionInfo === "http/1.1" && navNextHop === "h2"))
    ) {
      wcReasons.push(
        `loadTimes().connectionInfo="${wcShape.loadTimesConnectionInfo}" суперечить nextHopProtocol="${navNextHop}"`,
      );
    }
    if (wcShape.appIsInstalled === true) {
      wcReasons.push("chrome.app.isInstalled === true на звичайній сторінці");
    }
    if (wcLeak || wcReasons.length > 0) {
      checks.push(
        makeCheck(
          "window_chrome_tampered",
          "automation_cdp",
          wcLeak || wcReasons.length >= 2 ? "problem" : "inaccuracy",
          wcLeak
            ? "Витік фейкового window.chrome.runtime на сторінці"
            : "Фейковий або перевизначений об'єкт window.chrome",
          wcLeak
            ? `window.chrome.runtime.onMessage доступний у контексті звичайної сторінки — типовий слід stealth-підміни window.chrome.${wcReasons.length > 0 ? ` Також: ${wcReasons.join("; ")}.` : ""}`
            : `Об'єкт window.chrome не поводиться як нативний: ${wcReasons.join("; ")}. Ознака статичного стелс-мока у headless-середовищі.`,
          [
            {
              label: "window.chrome ключі",
              value: wcShape.keys?.join(", ") || String(wcShape.ownKeysCount),
            },
            {
              label: "csi / loadTimes native",
              value: `${String(wcShape.csiNative)} / ${String(wcShape.loadTimesNative ?? "—")}`,
            },
            {
              label: "csi startE−timeOrigin / pageT",
              value: `${wcShape.csiStartDeltaMs ?? "—"} мс / ${wcShape.csiPageT ?? "—"}`,
            },
            {
              label: "loadTimes() ключів / app.isInstalled",
              value: `${wcShape.loadTimesKeysCount ?? "—"} / ${String(wcShape.appIsInstalled ?? "—")}`,
            },
            {
              label: "runtime.onMessage",
              value: String(wcShape.hasRuntimeOnMessage ?? false),
            },
          ],
        ),
      );
    }
  }

  // У чистому Firefox typeof window.chrome === "undefined" — наявність об'єкта
  // під Firefox UA є витоком Chromium-рушія.
  if (claimedBrowser === "firefox" && headlessEnv.hasWindowChrome) {
    checks.push(
      makeCheck(
        "window_chrome_firefox_leak",
        "automation_cdp",
        "problem",
        "Витік Chromium window.chrome під User-Agent Firefox",
        "У Firefox об'єкт window.chrome відсутній; його наявність означає, що під Firefox UA працює рушій Chromium (або стелс-скрипт інжектить Chrome-моки без перевірки UA).",
        [
          {
            label: "window.chrome ключі",
            value: wcShape?.keys?.join(", ") || String(wcShape?.ownKeysCount ?? "—"),
          },
        ],
      ),
    );
  }

  if (hardHeadlessReasons.length > 0) {
    checks.push(
      makeCheck(
        "headless_chrome_detected",
        "automation_cdp",
        "problem",
        "Виявлено Headless Chrome або підміну PluginArray",
        `Критичні ознаки headless/модифікованого середовища: ${hardHeadlessReasons.join("; ")}.`,
        headlessDetails,
      ),
    );
  }

  // Окремі непрямі маркери (дефолтний розмір вікна, RTT=0, ActiveText,
  // Chrome for Testing) — лише контекст. Самостійного штрафу не дають;
  // неточністю вважається лише збіг двох і більше.
  if (softHeadlessReasons.length >= 2) {
    checks.push(
      makeCheck(
        "headless_env_hints",
        "automation_cdp",
        "inaccuracy",
        "Непрямі ознаки Headless / контейнера / Chrome for Testing",
        `Зафіксовано підозрілі маркери оточення: ${softHeadlessReasons.join("; ")}.`,
        headlessDetails,
      ),
    );
  }

  if (hardHeadlessReasons.length === 0 && softHeadlessReasons.length < 2) {
    checks.push(
      makeCheck(
        "headless_env_clean",
        "automation_cdp",
        "ok",
        "Ознак Headless Chrome не виявлено",
        softHeadlessReasons.length === 1
          ? `Жорстких ознак немає. Допоміжна характеристика (без штрафу): ${softHeadlessReasons[0]}.`
          : "window.chrome, PluginArray, viewport, any-pointer, RTT та системний колір ActiveText відповідають живому браузеру.",
        headlessDetails,
      ),
    );
  }

  if (ch?.detachedSrcdocContentWindow) {
    checks.push(
      makeCheck(
        "stealth_iframe_proxy",
        "automation_cdp",
        "problem",
        "Підміна HTMLIFrameElement.contentWindow на від'єднаному <iframe srcdoc>",
        "Невставлений у DOM <iframe srcdoc> вже має непустий contentWindow — типова ознака стелс-перехоплення contentWindow.",
        headlessDetails,
      ),
    );
  }

  if (ch?.badChromeRuntime) {
    checks.push(
      makeCheck(
        "stealth_chrome_runtime_mock",
        "automation_cdp",
        "problem",
        "Фейковий JS-мок chrome.runtime.sendMessage / connect",
        "Методи chrome.runtime мають властивість prototype або конструюються через new без TypeError — ознака стелс-обгортки window.chrome.",
        headlessDetails,
      ),
    );
  }

  if (ch?.pluginLies && ch.pluginLies.length > 0) {
    checks.push(
      makeCheck(
        "plugins_cross_integrity_lies",
        "automation_cdp",
        "problem",
        "Порушена цілісність зв'язків PluginArray ↔ MimeTypeArray",
        `Виявлено структурні суперечності у navigator.plugins / navigator.mimeTypes: ${ch.pluginLies.join(", ")}.`,
        [
          ...headlessDetails,
          { label: "Plugin lies", value: ch.pluginLies.join(", ") },
        ],
      ),
    );
  }

  if (claimedBrowser === "chrome" && ch?.uaDataPlatformBlank) {
    checks.push(
      makeCheck(
        "headless_uadata_blank",
        "automation_cdp",
        "problem",
        "Порожня платформа у navigator.userAgentData (headless / спуфінг)",
        'navigator.userAgentData.platform або getHighEntropyValues(["platform"]) повернув порожній рядок "" — характерно для старого Headless Chrome або зламаної підміни Client Hints.',
        headlessDetails,
      ),
    );
  }

  if (input.workerUserAgent && /HeadlessChrome/i.test(input.workerUserAgent)) {
    checks.push(
      makeCheck(
        "headless_worker_ua",
        "automation_cdp",
        "problem",
        "HeadlessChrome виявлено у Web Worker User-Agent",
        `Worker navigator.userAgent містить "HeadlessChrome" ("${input.workerUserAgent}") — підміна UA не торкнулася воркерів.`,
        [
          ...headlessDetails,
          { label: "Worker User-Agent", value: input.workerUserAgent },
        ],
      ),
    );
  }

  if (claimedBrowser === "chrome" && !isMobile && ch?.highChromeKeyIndex) {
    const otherStealthActive =
      ch.detachedSrcdocContentWindow ||
      ch.badChromeRuntime ||
      Boolean(input.fnToStringTampered) ||
      Boolean(input.webglWorkerMismatch);
    checks.push(
      makeCheck(
        "stealth_chrome_key_order",
        "automation_cdp",
        otherStealthActive ? "problem" : "inaccuracy",
        "Пізній індекс ключа window.chrome у властивостях window",
        'Властивість "chrome" знаходиться серед останніх 50 ключів Object.keys(window) / Object.getOwnPropertyNames(window), що типово для інжектованого стелс-мока у headless.',
        headlessDetails,
      ),
    );
  }

  if (
    claimedBrowser === "chrome" &&
    !isMobile &&
    likeHeadlessRating !== null &&
    likeHeadlessTrueKeys.length >= 5 &&
    likeHeadlessRating >= 45 &&
    hardHeadlessReasons.length === 0
  ) {
    checks.push(
      makeCheck(
        "headless_like_rating_high",
        "automation_cdp",
        "inaccuracy",
        `Високий зведений індекс Like-Headless (${likeHeadlessRating}%)`,
        `Збіг ${likeHeadlessTrueKeys.length} непрямих ознак headless (${likeHeadlessTrueKeys.join(", ")}).`,
        headlessDetails,
      ),
    );
  }

  // Firefox mozInnerScreenX/Y invariants & leak check
  if (claimedBrowser === "chrome" && headlessEnv.mozInnerScreen) {
    checks.push(
      makeCheck(
        "firefox_moz_screen_leak",
        "automation_cdp",
        "problem",
        "Витік Firefox mozInnerScreenX/Y під User-Agent Chrome",
        "Знайдено Gecko-специфічні властивості window.mozInnerScreenX/Y при заявленому Chrome.",
        [
          {
            label: "mozInnerScreen",
            value: `${headlessEnv.mozInnerScreen.innerScreenX}, ${headlessEnv.mozInnerScreen.innerScreenY}`,
          },
        ],
      ),
    );
  } else if (
    claimedBrowser === "firefox" &&
    headlessEnv.mozInnerScreen &&
    !headlessEnv.mozInnerScreen.documentHidden
  ) {
    const m = headlessEnv.mozInnerScreen;
    const dx = m.innerScreenX - m.screenX;
    const dy = m.innerScreenY - m.screenY;
    const chromeW = m.outerWidth - m.innerWidth;
    const chromeH = m.outerHeight - m.innerHeight;
    if (dy < -12 || dy > chromeH + 32 || dx < -12 || dx > chromeW + 32) {
      checks.push(
        makeCheck(
          "firefox_moz_screen_anomaly",
          "automation_cdp",
          "problem",
          "Аномальна геометрія Firefox mozInnerScreenX/Y відносно screenX/Y",
          `Зсув внутрішньої області (${dx}, ${dy}) не відповідає рамці вікна (${chromeW}×${chromeH}) — типовий слід підміни Screen або Playwright/Camoufox.`,
          [
            { label: "screen / mozInnerScreen", value: `(${m.screenX}, ${m.screenY}) → (${m.innerScreenX}, ${m.innerScreenY})` },
            { label: "dx / dy", value: `${dx} / ${dy}` },
            { label: "outer - inner", value: `${chromeW} × ${chromeH}` },
          ],
        ),
      );
    }
  }

  // Strict 5-standard PDF plugins & mimeTypes validation
  const STANDARD_PDF_PLUGINS = new Set([
    "PDF Viewer",
    "Chrome PDF Viewer",
    "Chromium PDF Viewer",
    "Microsoft Edge PDF Viewer",
    "WebKit built-in PDF",
  ]);
  // pdfViewerEnabled === true означає вбудований PDF-переглядач, а він у
  // Chrome і Firefox завжди публікує 5 PDF-плагінів. Порожній PluginArray при
  // true — суперечність, яку дає часткова підміна navigator.plugins.
  if (
    (claimedBrowser === "chrome" || claimedBrowser === "firefox") &&
    !isMobile &&
    headlessEnv.pdfViewerEnabled === true &&
    headlessEnv.pluginsCount === 0
  ) {
    checks.push(
      makeCheck(
        "plugins_pdf_contradiction",
        "automation_cdp",
        "problem",
        "pdfViewerEnabled === true, але navigator.plugins порожній",
        "Вбудований PDF-переглядач увімкнений, а PluginArray порожній. У справжніх Chrome і Firefox увімкнений переглядач завжди дає 5 PDF-плагінів — ознака часткової підміни navigator.plugins або headless-оточення.",
        [
          { label: "pdfViewerEnabled", value: "true" },
          { label: "plugins / mimeTypes", value: `0 / ${headlessEnv.mimeTypesCount ?? "—"}` },
        ],
      ),
    );
  }

  if (headlessEnv.pluginNames && headlessEnv.pluginNames.length > 0) {
    const legacyFake = headlessEnv.pluginNames.filter((n) =>
      /shockwave|flash|native client|widevine|silverlight/i.test(n),
    );
    const hasNonStd = headlessEnv.pluginNames.some((n) => !STANDARD_PDF_PLUGINS.has(n));
    const mimeZero = headlessEnv.pluginsCount > 0 && headlessEnv.mimeTypesCount === 0;
    if (legacyFake.length > 0 || mimeZero) {
      checks.push(
        makeCheck(
          "plugins_nonstandard_list",
          "automation_cdp",
          "problem",
          legacyFake.length > 0
            ? "Застарілі або фейкові плагіни в navigator.plugins"
            : "Непорожній navigator.plugins при 0 mimeTypes",
          legacyFake.length > 0
            ? `Виявлено неіснуючі в сучасних Chrome/Firefox плагіни: ${legacyFake.join(", ")}.`
            : `plugins.length=${headlessEnv.pluginsCount}, але mimeTypes.length=0 — зламаний спуфінг плагінів.`,
          [
            { label: "plugins", value: headlessEnv.pluginNames.join(", ") },
            { label: "mimeTypes", value: String(headlessEnv.mimeTypesCount ?? "—") },
          ],
        ),
      );
    } else if (
      (claimedBrowser === "chrome" || claimedBrowser === "firefox") &&
      !isMobile &&
      headlessEnv.pdfViewerEnabled === true &&
      (hasNonStd ||
        headlessEnv.pluginNames.length !== 5 ||
        (headlessEnv.mimeTypesCount !== undefined && headlessEnv.mimeTypesCount !== 2))
    ) {
      checks.push(
        makeCheck(
          "plugins_nonstandard_list",
          "automation_cdp",
          "inaccuracy",
          "Нестандартний список PDF-плагінів або mimeTypes",
          `Очікуються 5 стандартних PDF-плагінів і 2 mimeTypes; отримано ${headlessEnv.pluginNames.length} плагінів і ${headlessEnv.mimeTypesCount ?? "?"} mimeTypes.`,
          [
            { label: "plugins", value: headlessEnv.pluginNames.join(", ") },
            { label: "mimeTypes", value: (headlessEnv.mimeTypeNames ?? []).join(", ") || String(headlessEnv.mimeTypesCount ?? "—") },
          ],
        ),
      );
    }
  }

  // requestAnimationFrame VSync cadence probe
  if (headlessEnv.rafCadence?.supported && !headlessEnv.rafCadence.skippedHidden) {
    const raf = headlessEnv.rafCadence;
    if (
      (raf.framesCount >= 8 && ((raf.meanDtMs ?? 99) < 2.0 || raf.subMsCount >= 4)) ||
      raf.framesCount < 3
    ) {
      checks.push(
        makeCheck(
          "raf_vsync_anomaly",
          "automation_cdp",
          "inaccuracy",
          "Аномальний таймінг requestAnimationFrame (відсутній VSync / заморожений композитор)",
          `frames=${raf.framesCount}, meanDt=${raf.meanDtMs ?? "?"} мс, subMs=${raf.subMsCount}. У headless/Xvfb без VSync кадри йдуть або миттєво, або не рендеряться.`,
          [
            { label: "Frames / subMs", value: `${raf.framesCount} / ${raf.subMsCount}` },
            { label: "mean / std / min..max (ms)", value: `${raf.meanDtMs ?? "?"} / ${raf.stdDtMs ?? "?"} / ${raf.minDtMs ?? "?"}..${raf.maxDtMs ?? "?"}` },
          ],
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Mobile Emulation Checks
  // ---------------------------------------------------------------------------
  const mobileHardReasons: string[] = [];
  if (
    claimedOs === "ios" &&
    (headlessEnv.hasUserAgentData || headlessEnv.navigatorVendor === "Google Inc.")
  ) {
    mobileHardReasons.push(
      "заявлено iOS, але присутній Blink/Chromium (userAgentData або vendor=Google Inc.)",
    );
  }
  if (
    claimedOs === "android" &&
    /x86|i686/i.test(headlessEnv.navigatorPlatform)
  ) {
    mobileHardReasons.push(
      `Android User-Agent із десктопною платформою "${headlessEnv.navigatorPlatform}"`,
    );
  }

  if (mobileHardReasons.length > 0) {
    checks.push(
      makeCheck(
        "mobile_emulation_detected",
        "automation_cdp",
        "problem",
        "Виявлено емуляцію мобільного пристрою",
        `Невідповідність рушія/архітектури заявленій мобільній ОС: ${mobileHardReasons.join("; ")}.`,
        [
          { label: "Claimed OS", value: claimedOs },
          { label: "platform / vendor", value: `${headlessEnv.navigatorPlatform} / ${headlessEnv.navigatorVendor}` },
          { label: "maxTouchPoints", value: String(headlessEnv.maxTouchPoints) },
        ],
      ),
    );
  } else if (
    isMobile &&
    (headlessEnv.maxTouchPoints === 1 || headlessEnv.maxTouchPoints === 0)
  ) {
    checks.push(
      makeCheck(
        "mobile_emulation_hint",
        "automation_cdp",
        "inaccuracy",
        "Підозріле значення maxTouchPoints для мобільного профілю",
        `Мобільний профіль має maxTouchPoints=${headlessEnv.maxTouchPoints} (типовий артефакт CDP touch emulation — у реальних смартфонів зазвичай 5+).`,
        [
          { label: "maxTouchPoints", value: String(headlessEnv.maxTouchPoints) },
          { label: "Claimed OS", value: claimedOs },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 6. Notification.permission vs navigator.permissions.query
  // ---------------------------------------------------------------------------
  const mappedNotificationState =
    permissions.notificationPermission === "default"
      ? "prompt"
      : permissions.notificationPermission;

  const permDetails: NetworkCheckDetail[] = [
    {
      label: "Notification.permission",
      value: permissions.notificationPermission,
    },
    {
      label: "permissions.query('notifications')",
      value: permissions.permissionsQueryState,
    },
  ];

  if (
    permissions.notificationPermission === "unsupported" ||
    permissions.permissionsQueryState === "unsupported" ||
    permissions.permissionsQueryState === "error"
  ) {
    checks.push(
      makeCheck(
        "permissions_unavailable",
        "automation_cdp",
        "inaccuracy",
        "Неможливо повністю звірити Notification.permission та Permissions API",
        permissions.error ??
          "Один з API дозволів недоступний або повернув помилку.",
        permDetails,
      ),
    );
  } else if (mappedNotificationState !== permissions.permissionsQueryState) {
    checks.push(
      makeCheck(
        "permissions_mismatch",
        "automation_cdp",
        "problem",
        "Розбіжність Notification.permission та navigator.permissions.query()",
        `Notification.permission = "${permissions.notificationPermission}" (еквівалент "${mappedNotificationState}"), тоді як permissions.query повернув "${permissions.permissionsQueryState}". Класична ознака headless/автоматизації або часткової підміни API.`,
        permDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "permissions_ok",
        "automation_cdp",
        "ok",
        "Notification.permission та Permissions API узгоджені",
        `Обидва інтерфейси повернули узгоджений стан (${permissions.notificationPermission} ↔ ${permissions.permissionsQueryState}).`,
        permDetails,
      ),
    );
  }

  if (permissions.invalidPermAccepted) {
    checks.push(
      makeCheck(
        "permissions_mock_detected",
        "automation_cdp",
        "problem",
        "navigator.permissions.query() приймає неіснуючі імена дозволів (мок/перехоплення)",
        "Запит неіснуючого дозволу 'invalid-probe-perm-xyz' повернув стан замість TypeError — явний слід підміни navigator.permissions.query.",
        permDetails,
      ),
    );
  } else if (permissions.matrix && (claimedBrowser === "chrome" || claimedBrowser === "firefox")) {
    const m = permissions.matrix;
    const clipRead = m["clipboard-read"];
    const clipWrite = m["clipboard-write"];
    const matrixMismatch =
      (claimedBrowser === "chrome" &&
        (clipRead === "type_error" || clipWrite === "type_error")) ||
      (claimedBrowser === "firefox" &&
        Boolean(clipRead && clipRead !== "type_error" && clipRead !== "error") &&
        Boolean(clipWrite && clipWrite !== "type_error" && clipWrite !== "error"));
    if (matrixMismatch) {
      checks.push(
        makeCheck(
          "permissions_browser_matrix_mismatch",
          "automation_cdp",
          "inaccuracy",
          `Матриця navigator.permissions.query() суперечить ${claimedBrowser}`,
          `Стани clipboard-read=${clipRead ?? "—"} / clipboard-write=${clipWrite ?? "—"} не відповідають поведінці нативного ${claimedBrowser}.`,
          [
            ...permDetails,
            { label: "clipboard-read / write", value: `${clipRead ?? "—"} / ${clipWrite ?? "—"}` },
          ],
        ),
      );
    }
  }

  // ---------------------------------------------------------------------------
  // 7. Event Trust (event.isTrusted) & Input.cordinatesLeak
  // ---------------------------------------------------------------------------
  const trustDetails: NetworkCheckDetail[] = [
    {
      label: "Клік «Перевірити» isTrusted",
      value:
        behavior.clickIsTrusted === null
          ? "не зафіксовано"
          : String(behavior.clickIsTrusted),
    },
    {
      label: "Синтетичних подій (untrusted)",
      value: String(behavior.untrustedEventCount),
    },
    {
      label: "Усього подій / pointerType",
      value: `${behavior.totalEventsObserved} (${behavior.clickPointerType ?? "—"})`,
    },
  ];

  if (behavior.clickIsTrusted === false || behavior.untrustedEventCount > 0) {
    checks.push(
      makeCheck(
        "behavior_untrusted_events",
        "behavior_biometrics",
        "problem",
        "Виявлено синтетичні події (event.isTrusted === false)",
        behavior.clickIsTrusted === false
          ? "Натискання кнопки перевірки виконано скриптом без реального користувацького вводу (clickIsTrusted = false)."
          : `Зафіксовано ${behavior.untrustedEventCount} програмно згенерованих DOM-подій (isTrusted = false).`,
        trustDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "behavior_trusted_ok",
        "behavior_biometrics",
        "ok",
        "Усі зафіксовані події довірені (event.isTrusted = true)",
        "Синтетичних програмних кліків чи рухів (isTrusted = false) не виявлено.",
        trustDetails,
      ),
    );
  }

  if (behavior.clickCoordLeak || behavior.coordLeakCount > 0) {
    checks.push(
      makeCheck(
        "behavior_coord_leak",
        "behavior_biometrics",
        "problem",
        "Витік координат вводу Input.cordinatesLeak (clientX === screenX)",
        "Зафіксовано події вводу поза fullscreen, де clientX === screenX та clientY === screenY. Це класична сигнатура синтетичних CDP-кліків (Input.dispatchMouseEvent / page.mouse.click).",
        [
          {
            label: "Клік «Перевірити» (client === screen)",
            value: String(behavior.clickCoordLeak),
          },
          {
            label: "Усього подій з витоком координат",
            value: String(behavior.coordLeakCount),
          },
        ],
      ),
    );
  }

  // ---------------------------------------------------------------------------
  // 8. Mouse Trajectory & Keystroke Biometrics
  // ---------------------------------------------------------------------------
  const { mouse, keyboard } = behavior;
  const isTouchInteraction =
    behavior.touchEventsCount > 0 || behavior.clickPointerType === "touch";

  const bioDetails: NetworkCheckDetail[] = [
    {
      label: "Точок миші / Дистанція",
      value: `${mouse.pointsCount} (${mouse.totalDistancePx} px)`,
    },
    {
      label: "Лінійність (straight / collinear)",
      value: `${mouse.straightnessRatio ?? "—"} / ${mouse.collinearRatio ?? "—"}`,
    },
    {
      label: "Мікрорухи / Зміни прискорення",
      value: `${mouse.microMoveCount} / ${mouse.accelSignChanges}`,
    },
    {
      label: "Швидкість CV / dt std",
      value: `${mouse.speedCv ?? "—"} / ${mouse.dtStdMs !== null ? `${mouse.dtStdMs} мс` : "—"}`,
    },
    {
      label: "Клавіатура (інтервали / std)",
      value:
        keyboard.intervalsCount > 0
          ? `${keyboard.intervalsCount} (mean=${keyboard.meanIntervalMs} мс, std=${keyboard.stdIntervalMs} мс)`
          : "не зафіксовано",
    },
    ...(mouse.pointerDownCount || mouse.coalescedMovesTotal
      ? [
          {
            label: "Pointer (pressure=0 / coalesced / drift)",
            value: `p0=${mouse.pointerDownZeroPressureCount ?? 0}/${mouse.pointerDownCount ?? 0} | coal(multi=${mouse.coalescedMultiCount ?? 0}, zero=${mouse.coalescedZeroCount ?? 0}, max=${mouse.maxCoalescedLen ?? 0}) | drift=${mouse.maxEventTimeDriftMs ?? "—"} мс`,
          },
        ]
      : []),
    {
      label: "Час взаємодії",
      value: `${(behavior.elapsedMs / 1000).toFixed(1)} с`,
    },
  ];

  if (behavior.clickWithoutMouseMove && !isTouchInteraction) {
    bioDetails.push({
      label: "Клік без mousemove",
      value: "так (жодного pointermove до кліку)",
    });
  }

  const roboticKeys =
    (keyboard.intervalsCount >= 5 &&
      ((keyboard.stdIntervalMs !== null && keyboard.stdIntervalMs < 2) ||
        (keyboard.meanIntervalMs !== null && keyboard.meanIntervalMs < 15))) ||
    ((keyboard.dwellCount ?? 0) >= 5 &&
      ((keyboard.meanDwellMs !== null && keyboard.meanDwellMs !== undefined && keyboard.meanDwellMs < 5) ||
        (keyboard.stdDwellMs !== null && keyboard.stdDwellMs !== undefined && keyboard.stdDwellMs < 1.5)));

  const zeroMovementBot =
    (mouse.movementTotalCount ?? 0) >= 10 &&
    mouse.movementZeroCount === mouse.movementTotalCount &&
    mouse.totalDistancePx > 30;

  const roboticMouseLinear =
    mouse.pointsCount >= 10 &&
    mouse.collinearRatio !== null &&
    mouse.collinearRatio >= 0.98 &&
    mouse.speedCv !== null &&
    mouse.speedCv < 0.08;

  const roboticMouseDt =
    mouse.pointsCount >= 15 && mouse.dtStdMs !== null && mouse.dtStdMs < 0.5;

  const syntheticPointerReasons: string[] = [];
  if (
    !isTouchInteraction &&
    (mouse.pointerDownCount ?? 0) >= 1 &&
    (mouse.pointerDownZeroPressureCount ?? 0) === mouse.pointerDownCount
  ) {
    syntheticPointerReasons.push(
      `mouse pointerdown із pressure === 0 (${mouse.pointerDownZeroPressureCount}/${mouse.pointerDownCount})`,
    );
  }
  if ((mouse.pointerDownZeroButtonsCount ?? 0) > 0) {
    syntheticPointerReasons.push(
      `pointerdown із buttons === 0 (${mouse.pointerDownZeroButtonsCount}/${mouse.pointerDownTrustedCount ?? "?"})`,
    );
  }
  if ((mouse.pointerDownEmptyTypeCount ?? 0) > 0) {
    syntheticPointerReasons.push(
      `pointerdown з порожнім pointerType (${mouse.pointerDownEmptyTypeCount}/${mouse.pointerDownTrustedCount ?? "?"})`,
    );
  }
  if ((mouse.coalescedZeroCount ?? 0) > 0) {
    syntheticPointerReasons.push(
      `порожній getCoalescedEvents() (${mouse.coalescedZeroCount} подій)`,
    );
  }
  if (behavior.clickWithoutPointerDown) {
    syntheticPointerReasons.push(
      "клік відбувся без попередньої події pointerdown (синтетичний click())",
    );
  }
  if ((mouse.mozInputSourceZeroCount ?? 0) > 0) {
    syntheticPointerReasons.push(
      `mozInputSource === 0 у Gecko (${mouse.mozInputSourceZeroCount} подій)`,
    );
  }
  if (
    typeof mouse.maxEventTimeDriftMs === "number" &&
    mouse.maxEventTimeDriftMs > 5000
  ) {
    syntheticPointerReasons.push(
      `розсинхрон event.timeStamp із performance.now() (${mouse.maxEventTimeDriftMs} мс)`,
    );
  }

  if (syntheticPointerReasons.length > 0) {
    checks.push(
      makeCheck(
        "behavior_pointer_synthetic",
        "behavior_biometrics",
        "problem",
        "Синтетичні апаратні параметри PointerEvent",
        `Апаратний шар PointerEvent видає програмне керування: ${syntheticPointerReasons.join("; ")}.`,
        bioDetails,
      ),
    );
  }

  if (roboticKeys) {
    checks.push(
      makeCheck(
        "behavior_robotic_keys",
        "behavior_biometrics",
        "problem",
        "Роботизовані інтервали натискань клавіш",
        `Інтервали натискань занадто рівномірні або швидкі (mean=${keyboard.meanIntervalMs} мс, std=${keyboard.stdIntervalMs} мс), що характерно для автоматичного вводу.`,
        bioDetails,
      ),
    );
  } else if (zeroMovementBot) {
    checks.push(
      makeCheck(
        "behavior_zero_movement",
        "behavior_biometrics",
        "problem",
        "Події миші з нульовим movementX/movementY (CDP dispatchMouseEvent)",
        `Зафіксовано ${mouse.movementTotalCount} рухів миші на ${mouse.totalDistancePx} px, але в усіх movementX === 0 та movementY === 0 — типова ознака синтетичного руху через CDP.`,
        bioDetails,
      ),
    );
  } else if (roboticMouseLinear) {
    checks.push(
      makeCheck(
        "behavior_robotic_mouse_linear",
        "behavior_biometrics",
        "problem",
        "Неприродно лінійна траєкторія миші (ознака бота)",
        `Траєкторія миші має колінеарність ${mouse.collinearRatio} і постійну швидкість (CV=${mouse.speedCv}) на ${mouse.pointsCount} точках — типова програмна інтерполяція руху.`,
        bioDetails,
      ),
    );
  } else if (roboticMouseDt) {
    checks.push(
      makeCheck(
        "behavior_robotic_mouse_timer",
        "behavior_biometrics",
        "problem",
        "Занадто рівномірні часові інтервали подій миші",
        `Розкид часу між подіями миші становить лише ${mouse.dtStdMs} мс на ${mouse.pointsCount} точках — ознака скрипта з фіксованим таймером.`,
        bioDetails,
      ),
    );
  } else if (isTouchInteraction) {
    checks.push(
      makeCheck(
        "behavior_touch_ok",
        "behavior_biometrics",
        "ok",
        "Сенсорна взаємодія без ознак синтетики",
        `Зафіксовано тач-події (${behavior.touchEventsCount}) із природною взаємодією.`,
        bioDetails,
      ),
    );
  } else if (mouse.pointsCount < 5) {
    // Мала вибірка — це брак даних (покриття), а не ознака бота: запуск
    // клавіатурою, Enter або одразу після відкриття сторінки цілком штатні.
    const viaKeyboard = behavior.clickDetail === 0 || keyboard.intervalsCount > 0;
    checks.push(
      makeCheck(
        "behavior_insufficient_samples",
        "behavior_biometrics",
        "unknown",
        "Недостатньо точок руху миші для біометрії траєкторії",
        `Зафіксовано ${mouse.pointsCount} точок миші за ${Math.round(behavior.elapsedMs / 1000)} с${viaKeyboard ? " (запуск/ввід з клавіатури)" : ""}. Траєкторію не оцінено; для оцінки порухайте мишею 3–5 секунд перед перевіркою.`,
        bioDetails,
      ),
    );
  } else {
    checks.push(
      makeCheck(
        "behavior_trajectory_ok",
        "behavior_biometrics",
        "ok",
        "Траєкторія миші та інтервали взаємодії природні",
        `Зафіксовано ${mouse.pointsCount} точок руху, мікрорухи (${mouse.microMoveCount}), зміни прискорення (${mouse.accelSignChanges}) і природну варіативність швидкості (CV=${mouse.speedCv}).`,
        bioDetails,
      ),
    );
  }

  if (behavior.clickDocumentHasFocus === false && behavior.clickIsTrusted !== null) {
    checks.push(
      makeCheck(
        "behavior_unfocused_click",
        "behavior_biometrics",
        "inaccuracy",
        "Клік у документі без фокусу вікна (document.hasFocus() === false)",
        "Взаємодія відбулася при неактивному фокусі документа — буває в автоматизованих фонових вікнах.",
        trustDetails,
      ),
    );
  }

  return checks;
}
