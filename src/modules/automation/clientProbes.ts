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
      platform?: string;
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

const FIREFOX_ARTIFACT_PATTERNS: RegExp[] = [
  /^__marionette/i,
  /^marionette$/i,
  /^__fxdriver/i,
  /^__juggler/i,
  /^_juggler/i,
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
  const firefoxAutomationArtifacts = new Set<string>();
  const scanProps = (obj: unknown, prefix: string) => {
    if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return;
    try {
      for (const prop of Object.getOwnPropertyNames(obj)) {
        if (ARTIFACT_PATTERNS.some((rx) => rx.test(prop))) {
          artifacts.add(`${prefix}.${prop}`);
        }
        if (FIREFOX_ARTIFACT_PATTERNS.some((rx) => rx.test(prop))) {
          firefoxAutomationArtifacts.add(`${prefix}.${prop}`);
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

  let protoWebdriverDescValid: boolean | null = null;
  const protoWebdriverIssues: string[] = [];
  if (typeof Navigator !== "undefined" && Navigator.prototype) {
    try {
      const desc = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver");
      if (!desc) {
        protoWebdriverIssues.push("дескриптор Navigator.prototype.webdriver видалений");
      } else if ("value" in desc) {
        protoWebdriverIssues.push("Navigator.prototype.webdriver визначений як value замість getter");
      } else if (typeof desc.get !== "function") {
        protoWebdriverIssues.push("Navigator.prototype.webdriver не має getter-функції");
      } else {
        if (desc.configurable !== true) {
          protoWebdriverIssues.push("Navigator.prototype.webdriver не configurable");
        }
        try {
          const fnStr = Function.prototype.toString.call(desc.get);
          if (!/\{\s*\[native code\]\s*\}\s*$/.test(fnStr)) {
            protoWebdriverIssues.push("getter Navigator.prototype.webdriver не нативний");
          }
        } catch {
          protoWebdriverIssues.push("не вдалося серіалізувати getter Navigator.prototype.webdriver");
        }
      }
      protoWebdriverDescValid = protoWebdriverIssues.length === 0;
    } catch {
      protoWebdriverDescValid = null;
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
    firefoxAutomationArtifacts: Array.from(firefoxAutomationArtifacts),
    documentAttributes,
    protoWebdriverDescValid,
    protoWebdriverIssues,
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

function collectNavigationTimingCoherence(): CdpProbeData["navTiming"] {
  if (
    typeof performance === "undefined" ||
    typeof performance.getEntriesByType !== "function"
  ) {
    return {
      supported: false,
      fetchStart: null,
      responseEnd: null,
      transferSize: null,
      duration: null,
      anomalous: false,
    };
  }
  try {
    const entry = performance.getEntriesByType("navigation")[0] as
      | PerformanceNavigationTiming
      | undefined;
    if (!entry) {
      return {
        supported: false,
        fetchStart: null,
        responseEnd: null,
        transferSize: null,
        duration: null,
        anomalous: false,
      };
    }
    const fetchStart = Number.isFinite(entry.fetchStart)
      ? Number(entry.fetchStart.toFixed(2))
      : null;
    const responseEnd = Number.isFinite(entry.responseEnd)
      ? Number(entry.responseEnd.toFixed(2))
      : null;
    const transferSize =
      typeof entry.transferSize === "number" ? entry.transferSize : null;
    const duration = Number.isFinite(entry.duration)
      ? Number(entry.duration.toFixed(2))
      : null;
    const anomalous = Boolean(
      (fetchStart !== null &&
        responseEnd !== null &&
        ((transferSize !== null &&
          transferSize > 0 &&
          responseEnd <= fetchStart) ||
          responseEnd < fetchStart - 1)) ||
        (duration !== null && duration < 0),
    );
    return {
      supported: true,
      fetchStart,
      responseEnd,
      transferSize,
      duration,
      anomalous,
    };
  } catch {
    return {
      supported: false,
      fetchStart: null,
      responseEnd: null,
      transferSize: null,
      duration: null,
      anomalous: false,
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
    // Firefox throws at call 201: inconclusive, never a red flag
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

async function collectWorkerCdpTrap(): Promise<boolean> {
  if (
    typeof Worker === "undefined" ||
    typeof Blob === "undefined" ||
    typeof URL === "undefined" ||
    typeof URL.createObjectURL !== "function"
  ) {
    return false;
  }
  const source = `
    let triggered = false;
    try {
      const err = new Error("");
      Object.defineProperty(err, "stack", {
        configurable: true,
        get() { triggered = true; return ""; }
      });
      console.debug(err);
    } catch {}
    try {
      const desc = Object.getOwnPropertyDescriptor(Error, "prepareStackTrace");
      if (!desc || desc.configurable) {
        const orig = Error.prepareStackTrace;
        let probeErr = null;
        Object.defineProperty(Error, "prepareStackTrace", {
          configurable: true,
          writable: true,
          value: (e, frames) => {
            if (e === probeErr) triggered = true;
            return orig ? orig(e, frames) : String(e);
          }
        });
        try {
          probeErr = new Error("worker_cdp");
          console.debug(probeErr);
        } finally {
          if (desc) Object.defineProperty(Error, "prepareStackTrace", desc);
          else delete Error.prepareStackTrace;
        }
      }
    } catch {}
    try {
      let nameCount = 0;
      const isChrom = typeof navigator !== "undefined" && Boolean(navigator.userAgentData || /Chrome\\//.test(navigator.userAgent));
      class WorkerProbeErr extends Error {
        get name() { nameCount += 1; return "WorkerProbeErr"; }
      }
      console.debug(new WorkerProbeErr("w"));
      if (isChrom && nameCount > 1) triggered = true;
    } catch {}
    postMessage({ triggered });
  `;
  const url = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
  try {
    const worker = new Worker(url);
    const triggered = await new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(false), 1200);
      worker.onmessage = (e: MessageEvent) => {
        clearTimeout(timer);
        resolve(Boolean((e.data as { triggered?: boolean } | null)?.triggered));
      };
      worker.onerror = () => {
        clearTimeout(timer);
        resolve(false);
      };
    });
    worker.terminate();
    return triggered;
  } catch {
    return false;
  } finally {
    URL.revokeObjectURL(url);
  }
}

async function collectCdpProbe(): Promise<CdpProbeData> {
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

  // 4. DOM Element id getter trap (CDP Runtime.enable DOM preview)
  let domElementIdGetterTriggered = false;
  if (typeof document !== "undefined" && typeof document.createElement === "function") {
    try {
      const trapDiv = document.createElement("div");
      Object.defineProperty(trapDiv, "id", {
        configurable: true,
        get() {
          domElementIdGetterTriggered = true;
          return "";
        },
      });
      console.debug(trapDiv);
    } catch {
      // ignore
    }
  }

  const extraNameLookupsDetected = isChromium && errorNameGetterCount > 1;
  const runtimeEnableDetected =
    errorStackGetterTriggered ||
    prepareStackTraceTriggered ||
    extraNameLookupsDetected ||
    (isChromium && domElementIdGetterTriggered);

  const stackScan = inspectStackForLeaks(new Error("source_url_probe").stack);
  const documentInterception = collectDocumentInterception();
  const ipcFlooding = collectIpcFloodingProtection();
  const navTiming = collectNavigationTimingCoherence();
  const workerRuntimeEnableDetected = await collectWorkerCdpTrap();

  return {
    runtimeEnableDetected,
    workerRuntimeEnableDetected,
    errorStackGetterTriggered,
    prepareStackTraceTriggered,
    prepareStackTraceSkipped,
    errorNameGetterCount,
    extraNameLookupsDetected,
    domElementIdGetterTriggered,
    sourceUrlLeaks: stackScan.automationFrames,
    bareSourceUrlFiles: stackScan.bareFiles,
    documentInterception,
    ipcFlooding,
    navTiming,
  };
}

function collectPluginLies(): string[] {
  if (typeof navigator === "undefined" || !navigator.plugins || !navigator.mimeTypes) {
    return [];
  }
  const lies: string[] = [];
  try {
    const pluginsList = Array.from(navigator.plugins);
    if (pluginsList.length === 0) return [];

    const pluginsOwnPropNames = new Set(
      Object.getOwnPropertyNames(navigator.plugins).filter((name) =>
        Number.isNaN(Number(name)),
      ),
    );
    const mimeTypesOwnPropNames = new Set(
      Object.getOwnPropertyNames(navigator.mimeTypes).filter((name) =>
        Number.isNaN(Number(name)),
      ),
    );
    const mimeTypesList = Array.from(navigator.mimeTypes);

    for (const mime of mimeTypesList) {
      const enabledName = mime?.enabledPlugin?.name;
      if (enabledName && !pluginsOwnPropNames.has(enabledName)) {
        lies.push("orphaned_mimetype_plugin");
      }
    }

    for (const plugin of pluginsList) {
      try {
        const firstMime = plugin[0];
        const validMimeProto =
          firstMime && Object.getPrototypeOf(firstMime)?.constructor?.name === "MimeType";
        if (!validMimeProto) {
          lies.push("missing_mimetype");
        }
      } catch {
        lies.push("missing_mimetype");
      }

      try {
        const pluginMimes = Object.values(plugin) as MimeType[];
        for (const m of pluginMimes) {
          if (m?.type && !mimeTypesOwnPropNames.has(m.type)) {
            lies.push("invalid_mimetype");
          }
        }
      } catch {
        lies.push("invalid_mimetype");
      }
    }
  } catch {
    return ["plugin_inspection_error"];
  }
  return Array.from(new Set(lies));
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
  let highPlatform: string | null = null;
  if (uaData && typeof uaData.getHighEntropyValues === "function") {
    try {
      const high = await Promise.race([
        uaData.getHighEntropyValues(["fullVersionList", "platform"]),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 1000)),
      ]);
      if (high && Array.isArray(high.fullVersionList)) {
        fullBrands = high.fullVersionList.map((b) => String(b.brand));
      }
      if (high && typeof high.platform === "string") {
        highPlatform = high.platform;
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
    ua.includes("HeadlessChrome") ||
    baseBrands.includes("HeadlessChrome") ||
    fullBrands.includes("HeadlessChrome");
  const hasWindowChrome =
    typeof window !== "undefined" &&
    typeof (window as unknown as Record<string, unknown>).chrome !== "undefined";
  const connectionRtt =
    typeof nav.connection?.rtt === "number" ? nav.connection.rtt : null;

  let pluginsCount = 0;
  let isValidPluginArray = false;
  let pluginOverflowValid: boolean | null = null;
  let pluginSelfRefValid: boolean | null = null;
  let pluginNames: string[] = [];
  let mimeTypesCount = 0;
  let mimeTypeNames: string[] = [];

  try {
    const plugins = navigator.plugins;
    if (plugins) {
      pluginsCount = plugins.length;
      pluginNames = Array.from(plugins)
        .map((p) => String(p?.name ?? ""))
        .filter(Boolean)
        .slice(0, 32);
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
    if (navigator.mimeTypes) {
      mimeTypesCount = navigator.mimeTypes.length;
      mimeTypeNames = Array.from(navigator.mimeTypes)
        .map((m) => String(m?.type ?? ""))
        .filter(Boolean)
        .slice(0, 32);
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

  let windowChromeShape: HeadlessEnvProbeData["windowChromeShape"];
  try {
    const wc =
      typeof window !== "undefined"
        ? ((window as unknown as Record<string, unknown>).chrome as Record<string, unknown> | undefined)
        : undefined;
    if (wc && typeof wc === "object") {
      let csiNative: boolean | null = null;
      if (typeof wc.csi === "function") {
        try {
          csiNative = /\{\s*\[native code\]\s*\}\s*$/.test(
            Function.prototype.toString.call(wc.csi),
          );
        } catch {
          csiNative = false;
        }
      }
      const runtimeObj =
        wc.runtime && typeof wc.runtime === "object"
          ? (wc.runtime as Record<string, unknown>)
          : undefined;
      const isNativeFn = (fn: unknown): boolean | null => {
        if (typeof fn !== "function") return null;
        try {
          return /\{\s*\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(fn));
        } catch {
          return false;
        }
      };
      // csi() у справжньому Chrome віддає startE ≈ performance.timeOrigin
      // (navigationStart) і pageT > 0; статичні моки часто повертають Date.now()
      // або нулі.
      let csiStartDeltaMs: number | null = null;
      let csiPageT: number | null = null;
      if (typeof wc.csi === "function") {
        try {
          const r = (wc.csi as () => Record<string, unknown>).call(wc);
          if (r && typeof r === "object") {
            if (typeof r.startE === "number" && typeof performance !== "undefined") {
              csiStartDeltaMs = Math.round(r.startE - performance.timeOrigin);
            }
            if (typeof r.pageT === "number") csiPageT = r.pageT;
          }
        } catch {
          csiStartDeltaMs = null;
        }
      }
      let loadTimesKeysCount: number | null = null;
      let loadTimesConnectionInfo: string | null = null;
      let loadTimesRequestTimeDeltaMs: number | null = null;
      if (typeof wc.loadTimes === "function") {
        try {
          const lt = (wc.loadTimes as () => Record<string, unknown>).call(wc);
          loadTimesKeysCount = lt && typeof lt === "object" ? Object.keys(lt).length : 0;
          if (lt && typeof lt === "object") {
            if (typeof lt.connectionInfo === "string") {
              loadTimesConnectionInfo = lt.connectionInfo;
            }
            if (
              typeof lt.requestTime === "number" &&
              Number.isFinite(lt.requestTime) &&
              typeof performance !== "undefined"
            ) {
              loadTimesRequestTimeDeltaMs = Math.round(
                (lt.requestTime - performance.timeOrigin / 1000) * 1000,
              );
            }
          }
        } catch {
          loadTimesKeysCount = null;
        }
      }
      let appIsInstalled: boolean | null = null;
      try {
        const app = wc.app as Record<string, unknown> | undefined;
        if (app && typeof app === "object" && typeof app.isInstalled === "boolean") {
          appIsInstalled = app.isInstalled;
        }
      } catch {
        appIsInstalled = null;
      }
      windowChromeShape = {
        keys: Object.getOwnPropertyNames(wc).slice(0, 16),
        loadTimesNative: isNativeFn(wc.loadTimes),
        loadTimesKeysCount,
        loadTimesConnectionInfo,
        loadTimesRequestTimeDeltaMs,
        csiStartDeltaMs,
        csiPageT,
        appIsInstalled,
        present: true,
        ownKeysCount: Object.getOwnPropertyNames(wc).length,
        hasApp: "app" in wc,
        hasCsi: typeof wc.csi === "function",
        hasLoadTimes: typeof wc.loadTimes === "function",
        hasRuntime: "runtime" in wc,
        csiNative,
        hasRuntimeOnMessage: typeof runtimeObj?.onMessage !== "undefined",
        hasRuntimeConnect: typeof runtimeObj?.connect === "function",
      };
    } else {
      windowChromeShape = {
        present: false,
        ownKeysCount: 0,
        hasApp: false,
        hasCsi: false,
        hasLoadTimes: false,
        hasRuntime: false,
        csiNative: null,
        hasRuntimeOnMessage: false,
        hasRuntimeConnect: false,
      };
    }
  } catch {
    windowChromeShape = undefined;
  }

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
    pluginNames,
    mimeTypesCount,
    mimeTypeNames,
    mozInnerScreen:
      typeof window !== "undefined" &&
      typeof (window as unknown as { mozInnerScreenX?: unknown }).mozInnerScreenX === "number" &&
      typeof (window as unknown as { mozInnerScreenY?: unknown }).mozInnerScreenY === "number"
        ? {
            innerScreenX: (window as unknown as { mozInnerScreenX: number }).mozInnerScreenX,
            innerScreenY: (window as unknown as { mozInnerScreenY: number }).mozInnerScreenY,
            screenX: window.screenX ?? 0,
            screenY: window.screenY ?? 0,
            outerWidth: window.outerWidth ?? 0,
            outerHeight: window.outerHeight ?? 0,
            innerWidth: window.innerWidth ?? 0,
            innerHeight: window.innerHeight ?? 0,
            documentHidden: document.visibilityState === "hidden",
          }
        : null,
    rafCadence: await collectRafCadenceProbe(),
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
    windowChromeShape,
    creepHeuristics: {
      detachedSrcdocContentWindow: (() => {
        if (typeof document === "undefined") return false;
        try {
          const iframe = document.createElement("iframe");
          iframe.srcdoc = "__fp_detached_srcdoc_probe__";
          return Boolean(iframe.contentWindow);
        } catch {
          return true;
        }
      })(),
      highChromeKeyIndex: (() => {
        if (!isChromium || !hasWindowChrome || typeof window === "undefined") {
          return false;
        }
        try {
          return (
            Object.keys(window).slice(-50).includes("chrome") &&
            Object.getOwnPropertyNames(window).slice(-50).includes("chrome")
          );
        } catch {
          return false;
        }
      })(),
      badChromeRuntime: (() => {
        if (typeof window === "undefined") return false;
        try {
          const wc = (window as unknown as {
            chrome?: { runtime?: Record<string, unknown> };
          }).chrome;
          const rt = wc?.runtime;
          if (!rt || typeof rt !== "object") return false;
          for (const methodName of ["sendMessage", "connect"] as const) {
            const fn = rt[methodName];
            if (typeof fn === "function") {
              if ("prototype" in fn) return true;
              try {
                void new (fn as new () => unknown)();
                return true;
              } catch (err) {
                if (!(err instanceof TypeError)) return true;
              }
            }
          }
          return false;
        } catch {
          return false;
        }
      })(),
      uaDataPlatformBlank: Boolean(
        uaData && (uaData.platform === "" || highPlatform === ""),
      ),
      noTaskbar:
        screenHeight > 0 &&
        screenWidth > 0 &&
        typeof window !== "undefined" &&
        window.screen?.availHeight === screenHeight &&
        window.screen?.availWidth === screenWidth,
      vvpMatchesScreen:
        typeof window !== "undefined" &&
        screenWidth > 0 &&
        screenHeight > 0 &&
        ((window.innerWidth === screenWidth && window.outerHeight === screenHeight) ||
          (Boolean(window.visualViewport) &&
            window.visualViewport!.width === screenWidth &&
            window.visualViewport!.height === screenHeight)),
      noWebShare:
        isChromium &&
        typeof navigator !== "undefined" &&
        (!("share" in navigator) || !("canShare" in navigator)),
      prefersLightColor:
        typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-color-scheme: light)").matches,
      hasHeadlessAppVersion: /HeadlessChrome/i.test(
        typeof nav.appVersion === "string" ? nav.appVersion : "",
      ),
      pluginLies: collectPluginLies(),
    },
  };
}

async function collectRafCadenceProbe(): Promise<NonNullable<HeadlessEnvProbeData["rafCadence"]>> {
  if (
    typeof window === "undefined" ||
    typeof document === "undefined" ||
    typeof window.requestAnimationFrame !== "function"
  ) {
    return {
      supported: false,
      skippedHidden: false,
      framesCount: 0,
      meanDtMs: null,
      stdDtMs: null,
      minDtMs: null,
      maxDtMs: null,
      subMsCount: 0,
    };
  }
  if (document.visibilityState !== "visible") {
    return {
      supported: true,
      skippedHidden: true,
      framesCount: 0,
      meanDtMs: null,
      stdDtMs: null,
      minDtMs: null,
      maxDtMs: null,
      subMsCount: 0,
    };
  }

  return await new Promise((resolve) => {
    const timestamps: number[] = [];
    let hiddenAbort = false;
    let rafId = 0;
    const finish = () => {
      clearTimeout(timer);
      if (rafId) {
        try {
          window.cancelAnimationFrame(rafId);
        } catch {
          // ignore
        }
      }
      if (hiddenAbort) {
        resolve({
          supported: true,
          skippedHidden: true,
          framesCount: timestamps.length,
          meanDtMs: null,
          stdDtMs: null,
          minDtMs: null,
          maxDtMs: null,
          subMsCount: 0,
        });
        return;
      }
      const dts: number[] = [];
      let subMsCount = 0;
      for (let i = 1; i < timestamps.length; i += 1) {
        const dt = (timestamps[i] ?? 0) - (timestamps[i - 1] ?? 0);
        dts.push(dt);
        if (dt < 1.0) subMsCount += 1;
      }
      if (dts.length === 0) {
        resolve({
          supported: true,
          skippedHidden: false,
          framesCount: timestamps.length,
          meanDtMs: null,
          stdDtMs: null,
          minDtMs: null,
          maxDtMs: null,
          subMsCount: 0,
        });
        return;
      }
      const mean = dts.reduce((a, b) => a + b, 0) / dts.length;
      const variance = dts.reduce((acc, x) => acc + (x - mean) ** 2, 0) / dts.length;
      resolve({
        supported: true,
        skippedHidden: false,
        framesCount: timestamps.length,
        meanDtMs: Number(mean.toFixed(2)),
        stdDtMs: Number(Math.sqrt(variance).toFixed(2)),
        minDtMs: Number(Math.min(...dts).toFixed(2)),
        maxDtMs: Number(Math.max(...dts).toFixed(2)),
        subMsCount,
      });
    };

    const timer = setTimeout(finish, 1200);
    const step = (ts: number) => {
      if (document.visibilityState !== "visible") {
        hiddenAbort = true;
        finish();
        return;
      }
      timestamps.push(ts);
      if (timestamps.length >= 14) {
        finish();
        return;
      }
      rafId = window.requestAnimationFrame(step);
    };
    rafId = window.requestAnimationFrame(step);
  });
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

  const probeNames = [
    "notifications",
    "geolocation",
    "camera",
    "microphone",
    "midi",
    "clipboard-read",
    "clipboard-write",
    "persistent-storage",
    "screen-wake-lock",
    "invalid-probe-perm-xyz",
  ] as const;

  const matrix: NonNullable<PermissionsProbeData["matrix"]> = {};
  await Promise.all(
    probeNames.map(async (name) => {
      try {
        const status = await Promise.race([
          navigator.permissions.query({ name: name as PermissionName }),
          new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
        ]);
        if (!status) {
          matrix[name] = "error";
        } else {
          matrix[name] = status.state;
        }
      } catch (err) {
        matrix[name] = err instanceof TypeError ? "type_error" : "error";
      }
    }),
  );

  const notif = matrix.notifications;
  const invalidState = matrix["invalid-probe-perm-xyz"];
  const invalidPermAccepted =
    invalidState === "granted" || invalidState === "prompt" || invalidState === "denied";

  if (!notif || notif === "error") {
    return {
      notificationPermission,
      permissionsQueryState: "error",
      matrix,
      invalidPermAccepted,
      error: "permissions.query timeout/error",
    };
  }

  return {
    notificationPermission,
    permissionsQueryState: notif === "type_error" ? "error" : notif,
    matrix,
    invalidPermAccepted,
  };
}

export async function runAutomationProbes(
  behavior: BehaviorProbeData,
  onStage?: (stage: string) => void,
): Promise<AutomationSubmission> {
  onStage?.("Перевірка WebDriver, CDP (Runtime.enable), Headless, Permissions та біометрії...");

  const webdriver = collectWebDriverArtifacts();
  const [cdp, headlessEnv, permissions] = await Promise.all([
    collectCdpProbe(),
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
