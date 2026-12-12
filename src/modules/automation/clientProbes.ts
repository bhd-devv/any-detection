"use client";

import { inspectStackForLeaks } from "@/modules/automation/behaviorTracker";
import type {
  AutomationSubmission,
  BehaviorProbeData,
  CdpProbeData,
  DocumentInterceptionData,
  HeadlessEnvProbeData,
  IpcFloodingData,
  PermissionsProbeData,
  WebDriverProbeData,
} from "@/modules/automation/types";

interface NavigatorWithAutomationExtras extends Navigator {
  connection?: {
    rtt?: number;
  };
  userAgentData?: {
    brands?: Array<{ brand: string; version: string }>;
    mobile?: boolean;
    platform?: string;
    getHighEntropyValues?: (hints: string[]) => Promise<{
      fullVersionList?: Array<{ brand: string; version: string }>;
    }>;
  };
}

const ARTIFACT_PATTERNS: RegExp[] = [
  /^\$cdc_/i,
  /^\$wdc_/i,
  /^__webdriver/i,
  /^__selenium/i,
  /^__driver_/i,
  /^_selenium/i,
  /^_Selenium_IDE_Recorder/i,
  /^calledSelenium$/i,
  /^domAutomation$/i,
  /^domAutomationController$/i,
  /^__playwright/i,
  /^__pw_manual/i,
  /^__PW_inspect/i,
  /^__puppeteer/i,
  /^callPhantom$/i,
  /^_phantom$/i,
  /^__nightmare$/i,
  /^Cypress$/i,
  /^__cypress$/i,
  // BotD distinctive automation properties
  /^[a-z]{3}_.*_(Array|Promise|Symbol)$/,
  /^awesomium$/i,
  /^RunPerfTest$/,
  /^CefSharp$/,
  /^fmget_targets$/,
  /^geb$/,
  /^__phantomas$/i,
  /^wdioElectron$/,
  /^__lastWatir(Alert|Confirm|Prompt)$/i,
  /^_WEBDRIVER_ELEM_CACHE$/,
  /^ChromeDriverw$/,
  /^__fxdriver_(evaluate|unwrapped)$/i,
  /^__webdriver_(script_fn|script_func|script_function|evaluate|unwrapped)$/i,
  /^__selenium_(evaluate|unwrapped)$/i,
  /^__driver_(evaluate|unwrapped)$/i,
  /^\$chrome_asyncScriptInfo$/,
  /^__\$webdriverAsyncExecutor$/,
  /^__webdriverFunc$/,
];

function checkWebdriverWritable(): boolean | null {
  if (typeof navigator === "undefined") return null;
  const nav = navigator as unknown as Record<string, unknown>;
  try {
    if (!nav.webdriver && !Object.prototype.hasOwnProperty.call(nav, "webdriver")) {
      try {
        nav.webdriver = 1;
        return nav.webdriver === 1;
      } finally {
        try {
          delete nav.webdriver;
        } catch {
          // ignore
        }
      }
    }
    const ownDesc = Object.getOwnPropertyDescriptor(nav, "webdriver");
    if (ownDesc) {
      return ownDesc.writable === true || Boolean(ownDesc.set);
    }
    return null;
  } catch {
    return false;
  }
}

function collectWebDriverArtifacts(): WebDriverProbeData {
  const rawTypeof = typeof navigator !== "undefined" ? typeof navigator.webdriver : "undefined";
  const webdriverTypeof: WebDriverProbeData["webdriverTypeof"] =
    rawTypeof === "boolean"
      ? "boolean"
      : rawTypeof === "undefined"
        ? "undefined"
        : "other";

  const webdriver =
    typeof navigator !== "undefined" && typeof navigator.webdriver === "boolean"
      ? navigator.webdriver
      : null;
  const hasWebdriverProp =
    typeof navigator !== "undefined" && "webdriver" in navigator;

  let navigatorOwnProps: string[] = [];
  let hasOwnWebdriverOnInstance = false;
  if (typeof navigator !== "undefined") {
    try {
      navigatorOwnProps = Object.getOwnPropertyNames(navigator);
      hasOwnWebdriverOnInstance =
        Object.getOwnPropertyDescriptor(navigator, "webdriver") !== undefined;
    } catch {
      navigatorOwnProps = [];
    }
  }

  const webdriverWritable = checkWebdriverWritable();

  const artifacts = new Set<string>();
  const scanProps = (obj: unknown, prefix: string) => {
    if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return;
    try {
      for (const prop of Object.getOwnPropertyNames(obj)) {
        if (ARTIFACT_PATTERNS.some((rx) => rx.test(prop))) {
          artifacts.add(`${prefix}.${prop}`);
        }
      }
    } catch {
      // ignore inaccessible host properties
    }
  };

  if (typeof window !== "undefined") scanProps(window, "window");
  if (typeof document !== "undefined") scanProps(document, "document");

  const documentAttributes: string[] = [];
  if (typeof document !== "undefined" && document.documentElement) {
    for (const attr of ["webdriver", "selenium", "driver"]) {
      if (document.documentElement.hasAttribute(attr)) {
        documentAttributes.push(attr);
      }
    }
  }

  let pwInitScriptsDetected = false;
  const exposeFunctionLeaks: string[] = [];
  const cdpBindingGlobals: string[] = [];

  if (typeof window !== "undefined") {
    try {
      pwInitScriptsDetected =
        (window as unknown as Record<string, unknown>).__pwInitScripts !== undefined;
    } catch {
      pwInitScriptsDetected = false;
    }

    try {
      for (const key of Object.getOwnPropertyNames(window)) {
        if (key.startsWith("puppeteer_") || key === "__playwright__binding__") {
          exposeFunctionLeaks.push(`window.${key}`);
        }

        let desc: PropertyDescriptor | undefined;
        try {
          desc = Object.getOwnPropertyDescriptor(window, key);
        } catch {
          continue;
        }
        if (!desc || !("value" in desc) || typeof desc.value !== "function") {
          continue;
        }

        const fn = desc.value as ((...args: unknown[]) => unknown) & {
          __installed?: unknown;
        };

        try {
          if (fn.__installed === true) {
            exposeFunctionLeaks.push(`window.${key}.__installed`);
          }
        } catch {
          // ignore
        }

        try {
          if (key === "exposedFn") {
            const fnStr = Function.prototype.toString.call(fn);
            if (
              fnStr.includes("This is the Puppeteer binding") ||
              fnStr.includes("exposeBindingHandle supports a single argument")
            ) {
              exposeFunctionLeaks.push("window.exposedFn");
            }
          }
        } catch {
          // ignore
        }

        try {
          if (
            fn.name === "" &&
            /\{\s*\[native code\]\s*\}\s*$/.test(
              Function.prototype.toString.call(fn),
            )
          ) {
            cdpBindingGlobals.push(key);
          }
        } catch {
          // ignore
        }
      }
    } catch {
      // ignore window enumeration failures
    }
  }

  return {
    webdriver,
    webdriverTypeof,
    hasWebdriverProp,
    navigatorOwnProps,
    hasOwnWebdriverOnInstance,
    webdriverWritable,
    pwInitScriptsDetected,
    exposeFunctionLeaks: Array.from(new Set(exposeFunctionLeaks)),
    cdpBindingGlobals: Array.from(new Set(cdpBindingGlobals)),
    artifacts: Array.from(artifacts),
    documentAttributes,
  };
}

function collectDocumentInterception(): DocumentInterceptionData {
  const nav =
    typeof navigator !== "undefined"
      ? (navigator as NavigatorWithAutomationExtras)
      : undefined;
  const isChromiumUaData = nav?.userAgentData !== undefined;
  if (!isChromiumUaData || typeof performance === "undefined") {
    return {
      supported: false,
      intercepted: false,
      nextHopProtocol: null,
      transferSize: null,
      deliveryType: null,
      workerStart: null,
    };
  }

  try {
    const entry = performance.getEntriesByType("navigation")[0] as
      | (PerformanceNavigationTiming & { deliveryType?: string })
      | undefined;
    if (!entry) {
      return {
        supported: false,
        intercepted: false,
        nextHopProtocol: null,
        transferSize: null,
        deliveryType: null,
        workerStart: null,
      };
    }

    const nextHopProtocol = entry.nextHopProtocol ?? "";
    const transferSize = entry.transferSize ?? 0;
    const deliveryType = entry.deliveryType ?? "";
    const workerStart = entry.workerStart ?? 0;

    const intercepted =
      nextHopProtocol === "" &&
      transferSize > 0 &&
      deliveryType === "" &&
      workerStart === 0;

    return {
      supported: true,
      intercepted,
      nextHopProtocol,
      transferSize,
      deliveryType,
      workerStart,
    };
  } catch {
    return {
      supported: false,
      intercepted: false,
      nextHopProtocol: null,
      transferSize: null,
      deliveryType: null,
      workerStart: null,
    };
  }
}

function collectIpcFloodingProtection(): IpcFloodingData {
  if (typeof document === "undefined" || !document.body) {
    return {
      supported: false,
      applied: null,
      disabled: false,
      error: "Document body unavailable",
    };
  }

  const iframe = document.createElement("iframe");
  iframe.style.display = "none";
  iframe.setAttribute("aria-hidden", "true");

  let applied: number | null = null;
  let errorMsg: string | undefined;

  try {
    document.body.appendChild(iframe);
    const frameWindow = iframe.contentWindow;
    if (!frameWindow || !frameWindow.history) {
      return {
        supported: false,
        applied: null,
        disabled: false,
        error: "Iframe history unavailable",
      };
    }

    for (let i = 1; i <= 300; i += 1) {
      try {
        frameWindow.history.replaceState({ i }, "");
      } catch (e) {
        errorMsg = e instanceof Error ? e.name : String(e);
        break;
      }
    }

    const stateVal = (frameWindow.history.state as { i?: unknown } | null)?.i;
    applied = typeof stateVal === "number" ? stateVal : null;
  } catch (e) {
    errorMsg = e instanceof Error ? e.name : String(e);
  } finally {
    try {
      iframe.remove();
    } catch {
      // ignore
    }
  }

  if (errorMsg || applied === null) {
    // Firefox throws at call 201 and Safari at 101: inconclusive, never a red flag
    return {
      supported: false,
      applied,
      disabled: false,
      error: errorMsg ?? "History state update rejected",
    };
  }

  return {
    supported: true,
    applied,
    disabled: applied === 300,
  };
}

function collectCdpProbe(): CdpProbeData {
  const isChromium =
    typeof navigator !== "undefined" &&
    (navigator as NavigatorWithAutomationExtras).userAgentData !== undefined;

  let errorStackGetterTriggered = false;
  let prepareStackTraceTriggered = false;
  let prepareStackTraceSkipped = false;
  let errorNameGetterCount = 0;

  // 1. Chrome <= 136 / open DevTools: Error.stack getter
  try {
    const err = new Error("");
    Object.defineProperty(err, "stack", {
      configurable: true,
      get() {
        errorStackGetterTriggered = true;
        return "";
      },
    });
    console.debug(err);
  } catch {
    // ignore
  }

  // 2. Chrome 137+: Error.prepareStackTrace hook
  try {
    const errorCtor = Error as ErrorConstructor & {
      prepareStackTrace?: (err: Error, frames: NodeJS.CallSite[]) => unknown;
    };
    const originalDescriptor = Object.getOwnPropertyDescriptor(
      Error,
      "prepareStackTrace",
    );

    if (!originalDescriptor || originalDescriptor.configurable) {
      const originalPrepareStackTrace = errorCtor.prepareStackTrace;
      let probeError: Error | null = null;
      Object.defineProperty(Error, "prepareStackTrace", {
        configurable: true,
        writable: true,
        value: (error: Error, frames: NodeJS.CallSite[]) => {
          if (error === probeError) {
            prepareStackTraceTriggered = true;
          }
          return originalPrepareStackTrace
            ? originalPrepareStackTrace(error, frames)
            : String(error);
        },
      });
      try {
        probeError = new Error("runtimeEnableLeak");
        console.debug(probeError);
      } finally {
        if (originalDescriptor) {
          Object.defineProperty(Error, "prepareStackTrace", originalDescriptor);
        } else {
          delete (errorCtor as { prepareStackTrace?: unknown }).prepareStackTrace;
        }
      }
    } else {
      prepareStackTraceSkipped = true;
    }
  } catch {
    prepareStackTraceSkipped = true;
  }

  // 3. Chrome 137+: Error.name getter count (1 normally, 3 with Runtime.enable)
  try {
    class RuntimeEnableProbeError extends Error {
      get name() {
        errorNameGetterCount += 1;
        return "RuntimeEnableProbeError";
      }
    }
    console.debug(new RuntimeEnableProbeError("cdp_probe"));
  } catch {
    // ignore
  }

  const extraNameLookupsDetected = isChromium && errorNameGetterCount > 1;
  const runtimeEnableDetected =
    errorStackGetterTriggered ||
    prepareStackTraceTriggered ||
    extraNameLookupsDetected;

  const stackScan = inspectStackForLeaks(new Error("source_url_probe").stack);
  const documentInterception = collectDocumentInterception();
  const ipcFlooding = collectIpcFloodingProtection();

  return {
    runtimeEnableDetected,
    errorStackGetterTriggered,
    prepareStackTraceTriggered,
    prepareStackTraceSkipped,
    errorNameGetterCount,
    extraNameLookupsDetected,
    sourceUrlLeaks: stackScan.automationFrames,
    bareSourceUrlFiles: stackScan.bareFiles,
    documentInterception,
    ipcFlooding,
  };
}

async function collectHeadlessEnvProbe(): Promise<HeadlessEnvProbeData> {
  const nav = (
    typeof navigator !== "undefined" ? navigator : {}
  ) as NavigatorWithAutomationExtras;
  const ua = typeof nav.userAgent === "string" ? nav.userAgent : "";
  const uaData = nav.userAgentData;
  const hasUserAgentData = uaData !== undefined;
  const isChromium = hasUserAgentData || /Chrome\//.test(ua);

  const baseBrands = Array.isArray(uaData?.brands)
    ? uaData.brands.map((b) => String(b.brand))
    : [];

  let fullBrands: string[] = [];
  if (uaData && typeof uaData.getHighEntropyValues === "function") {
    try {
      const high = await Promise.race([
        uaData.getHighEntropyValues(["fullVersionList"]),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
      ]);
      if (high && Array.isArray(high.fullVersionList)) {
        fullBrands = high.fullVersionList.map((b) => String(b.brand));
      }
    } catch {
      fullBrands = [];
    }
  }

  let chromiumMajor: number | null = null;
  const chBrand = uaData?.brands?.find((b) =>
    /Chromium|Google Chrome/i.test(b.brand),
  );
  if (chBrand) {
    const parsed = parseInt(String(chBrand.version).split(".")[0] ?? "", 10);
    if (Number.isFinite(parsed) && parsed > 0) chromiumMajor = parsed;
  }
  if (chromiumMajor === null) {
    const match = ua.match(/Chrome\/(\d+)/);
    if (match?.[1]) {
      const parsed = parseInt(match[1], 10);
      if (Number.isFinite(parsed) && parsed > 0) chromiumMajor = parsed;
    }
  }

  const hasHeadlessUa =
    ua.includes("HeadlessChrome") || baseBrands.includes("HeadlessChrome");
  const hasWindowChrome =
    typeof window !== "undefined" &&
    typeof (window as unknown as Record<string, unknown>).chrome !== "undefined";
  const connectionRtt =
    typeof nav.connection?.rtt === "number" ? nav.connection.rtt : null;

  let pluginsCount = 0;
  let isValidPluginArray = false;
  let pluginOverflowValid: boolean | null = null;
  let pluginSelfRefValid: boolean | null = null;

  try {
    const plugins = navigator.plugins;
    if (plugins) {
      pluginsCount = plugins.length;
      const str =
        typeof plugins.toString === "function"
          ? plugins.toString()
          : Object.prototype.toString.call(plugins);
      isValidPluginArray =
        str === "[object PluginArray]" ||
        str === "[object MSPluginsCollection]" ||
        str === "[object HTMLPluginsCollection]";

      if (plugins.length > 0) {
        try {
          pluginOverflowValid = plugins.item(4294967296) === plugins[0];
        } catch {
          pluginOverflowValid = false;
        }
        try {
          const firstMime = plugins[0]?.[0];
          if (firstMime) {
            pluginSelfRefValid = plugins[0] === firstMime.enabledPlugin;
          }
        } catch {
          pluginSelfRefValid = false;
        }
      }
    }
  } catch {
    isValidPluginArray = false;
  }

  const pdfViewerEnabled =
    typeof nav.pdfViewerEnabled === "boolean" ? nav.pdfViewerEnabled : null;

  const anyPointerValues =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? (["fine", "coarse", "none"] as const).filter(
          (p) => window.matchMedia(`(any-pointer: ${p})`).matches,
        )
      : [];

  const viewportWidth =
    typeof document !== "undefined" && typeof window !== "undefined"
      ? Math.max(
          document.documentElement?.clientWidth || 0,
          window.innerWidth || 0,
        )
      : 0;
  const viewportHeight =
    typeof document !== "undefined" && typeof window !== "undefined"
      ? Math.max(
          document.documentElement?.clientHeight || 0,
          window.innerHeight || 0,
        )
      : 0;
  const screenWidth =
    typeof window !== "undefined" && window.screen ? window.screen.width : 0;
  const screenHeight =
    typeof window !== "undefined" && window.screen ? window.screen.height : 0;

  let activeTextLight: string | null = null;
  if (typeof document !== "undefined" && document.body) {
    const el = document.createElement("div");
    el.style.setProperty("color-scheme", "light", "important");
    el.style.setProperty("color", "ActiveText", "important");
    el.style.position = "absolute";
    el.style.visibility = "hidden";
    try {
      document.body.appendChild(el);
      activeTextLight = getComputedStyle(el).color || null;
    } catch {
      activeTextLight = null;
    } finally {
      try {
        el.remove();
      } catch {
        // ignore
      }
    }
  }

  const forcedColorsActive =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(forced-colors: active)").matches
      : false;

  return {
    isChromium,
    chromiumMajor,
    hasHeadlessUa,
    hasWindowChrome,
    connectionRtt,
    pluginsCount,
    isValidPluginArray,
    pluginOverflowValid,
    pluginSelfRefValid,
    pdfViewerEnabled,
    anyPointerValues: Array.from(anyPointerValues),
    viewportWidth,
    viewportHeight,
    screenWidth,
    screenHeight,
    activeTextLight,
    forcedColorsActive,
    maxTouchPoints: typeof nav.maxTouchPoints === "number" ? nav.maxTouchPoints : 0,
    navigatorPlatform: typeof nav.platform === "string" ? nav.platform : "",
    navigatorVendor: typeof nav.vendor === "string" ? nav.vendor : "",
    hasUserAgentData,
    userAgentDataMobile:
      typeof uaData?.mobile === "boolean" ? uaData.mobile : null,
    userAgentDataBrands: baseBrands,
    userAgentDataFullBrands: fullBrands,
  };
}

async function collectPermissionsProbe(): Promise<PermissionsProbeData> {
  const notificationPermission: PermissionsProbeData["notificationPermission"] =
    typeof Notification !== "undefined" && Notification.permission
      ? Notification.permission
      : "unsupported";

  if (
    typeof navigator === "undefined" ||
    !navigator.permissions ||
    typeof navigator.permissions.query !== "function"
  ) {
    return {
      notificationPermission,
      permissionsQueryState: "unsupported",
    };
  }

  try {
    const status = await Promise.race([
      navigator.permissions.query({
        name: "notifications" as PermissionName,
      }),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
    ]);

    if (!status) {
      return {
        notificationPermission,
        permissionsQueryState: "error",
        error: "permissions.query timeout",
      };
    }

    return {
      notificationPermission,
      permissionsQueryState: status.state,
    };
  } catch (error) {
    return {
      notificationPermission,
      permissionsQueryState: "error",
      error: error instanceof Error ? error.message : "permissions.query error",
    };
  }
}

export async function runAutomationProbes(
  behavior: BehaviorProbeData,
  onStage?: (stage: string) => void,
): Promise<AutomationSubmission> {
  onStage?.("Перевірка WebDriver, CDP (Runtime.enable), Headless, Permissions та біометрії...");

  const webdriver = collectWebDriverArtifacts();
  const cdp = collectCdpProbe();
  const [headlessEnv, permissions] = await Promise.all([
    collectHeadlessEnvProbe(),
    collectPermissionsProbe(),
  ]);

  return {
    webdriver,
    cdp,
    headlessEnv,
    permissions,
    behavior,
  };
}
