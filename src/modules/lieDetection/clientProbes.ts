"use client";

import { detectVersionFeatures } from "@/modules/lieDetection/versionFeatures";
import type {
  ApiIntegrityEntry,
  HighEntropyUaData,
  IntlInfo,
  LieDetectionSubmission,
  PrototypeTamperPayload,
  RealmSnapshot,
  WebGlInfo,
} from "@/modules/lieDetection/types";

interface NavigatorWithExtra extends Navigator {
  deviceMemory?: number;
  userAgentData?: {
    brands?: Array<{ brand: string; version: string }>;
    mobile?: boolean;
    platform?: string;
    getHighEntropyValues?: (hints: string[]) => Promise<{
      brands?: Array<{ brand: string; version: string }>;
      mobile?: boolean;
      platform?: string;
      platformVersion?: string;
      architecture?: string;
      bitness?: string;
      model?: string;
      uaFullVersion?: string;
      fullVersionList?: Array<{ brand: string; version: string }>;
    }>;
  };
}

interface CallableInspection {
  toStringNative: boolean;
  iframeToStringNative: boolean | null;
  hasOwnToString: boolean;
  hasOwnPrototype: boolean;
  nameValid: boolean;
  actualName: string | null;
  lengthValid: boolean;
  actualLength: number | null;
  illegalReceiverThrowsTypeError: boolean | null;
  cyclicProtoCaught: boolean | null;
  objectCreateToStringThrows: boolean | null;
  objectCreateToStringV8FrameOk: boolean | null;
  reflectOwnKeysValid: boolean | null;
  automationStackFrame: string | null;
}

const NATIVE_FN_REGEX =
  /^function\s*(?:[\w$\s]*)\(\)\s*\{\s*\[native code\]\s*\}$/;

const AUTOMATION_FRAME_REGEX =
  /pptr:|UtilityScript\.|newHandler\.<computed>/;

const V8_OBJECT_CREATE_FRAME_OK = /at Function\.toString/;
const V8_OBJECT_CREATE_PROXY_FRAME = /at Object\.toString/;
const V8_STACK_FRAME = /^\s+at\s/;

function emptyRealmSnapshot(error?: string): RealmSnapshot {
  return {
    supported: false,
    error,
    userAgent: null,
    platform: null,
    hardwareConcurrency: null,
    deviceMemory: null,
    languages: [],
    language: null,
    timezone: null,
    timezoneOffsetMinutes: null,
    locale: null,
    webgl: null,
    webdriver: null,
    hasWebdriverProp: false,
    userAgentData: null,
  };
}

function readWebGlFromContext(
  gl: WebGLRenderingContext | null,
  via: "canvas" | "offscreen",
): WebGlInfo | null {
  if (!gl) return null;
  try {
    const vendor = String(gl.getParameter(gl.VENDOR) ?? "") || null;
    const renderer = String(gl.getParameter(gl.RENDERER) ?? "") || null;
    const debugExt = gl.getExtension("WEBGL_debug_renderer_info");
    const unmaskedVendor = debugExt
      ? String(gl.getParameter(debugExt.UNMASKED_VENDOR_WEBGL) ?? "") || null
      : null;
    const unmaskedRenderer = debugExt
      ? String(gl.getParameter(debugExt.UNMASKED_RENDERER_WEBGL) ?? "") || null
      : null;

    return {
      vendor,
      renderer,
      unmaskedVendor,
      unmaskedRenderer,
      via,
    };
  } catch {
    return null;
  }
}

function collectWebGlInWindow(doc: Document | null): WebGlInfo | null {
  if (doc) {
    try {
      const canvas = doc.createElement("canvas");
      const gl = (canvas.getContext("webgl") ||
        canvas.getContext("experimental-webgl")) as WebGLRenderingContext | null;
      const info = readWebGlFromContext(gl, "canvas");
      if (info) return info;
    } catch {
      // fallback to OffscreenCanvas
    }
  }

  if (typeof OffscreenCanvas !== "undefined") {
    try {
      const offscreen = new OffscreenCanvas(1, 1);
      const gl = (offscreen.getContext("webgl") ||
        offscreen.getContext(
          "webgl2",
        )) as unknown as WebGLRenderingContext | null;
      const info = readWebGlFromContext(gl, "offscreen");
      if (info) return info;
    } catch {
      // ignore
    }
  }

  return {
    vendor: null,
    renderer: null,
    unmaskedVendor: null,
    unmaskedRenderer: null,
    via: "none",
  };
}

function readRealmFromGlobal(
  nav: NavigatorWithExtra,
  intlCtor: typeof Intl,
  dateCtor: typeof Date,
  doc: Document | null,
): RealmSnapshot {
  let timezone: string | null = null;
  let locale: string | null = null;
  try {
    const resolved = new intlCtor.DateTimeFormat().resolvedOptions();
    timezone = resolved.timeZone ?? null;
    locale = resolved.locale ?? null;
  } catch {
    timezone = null;
    locale = null;
  }

  let timezoneOffsetMinutes: number | null = null;
  try {
    timezoneOffsetMinutes = -new dateCtor().getTimezoneOffset();
  } catch {
    timezoneOffsetMinutes = null;
  }

  let webdriver: boolean | null = null;
  let hasWebdriverProp = false;
  try {
    webdriver = typeof nav.webdriver === "boolean" ? nav.webdriver : null;
    hasWebdriverProp = "webdriver" in nav;
  } catch {
    webdriver = null;
    hasWebdriverProp = false;
  }

  return {
    supported: true,
    userAgent: typeof nav.userAgent === "string" ? nav.userAgent : null,
    platform: typeof nav.platform === "string" ? nav.platform : null,
    hardwareConcurrency:
      typeof nav.hardwareConcurrency === "number"
        ? nav.hardwareConcurrency
        : null,
    deviceMemory:
      typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
    languages: Array.isArray(nav.languages)
      ? Array.from(nav.languages).map(String)
      : [],
    language: typeof nav.language === "string" ? nav.language : null,
    timezone,
    timezoneOffsetMinutes,
    locale,
    webgl: collectWebGlInWindow(doc),
    webdriver,
    hasWebdriverProp,
    userAgentData: null,
  };
}

function collectMainRealmSnapshot(): RealmSnapshot {
  try {
    return readRealmFromGlobal(
      navigator as NavigatorWithExtra,
      Intl,
      Date,
      document,
    );
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error ? error.message : "Main realm read error.",
    );
  }
}

function collectIframeRealmSnapshot(): {
  snapshot: RealmSnapshot;
  iframeFnToString: ((this: unknown) => string) | null;
  cleanup: () => void;
} {
  if (typeof document === "undefined" || !document.body) {
    return {
      snapshot: emptyRealmSnapshot("Document body unavailable."),
      iframeFnToString: null,
      cleanup: () => {},
    };
  }

  const iframe = document.createElement("iframe");
  iframe.style.display = "none";
  iframe.setAttribute("aria-hidden", "true");
  iframe.src = "about:blank";

  try {
    document.body.appendChild(iframe);
    const win = iframe.contentWindow as
      | (Window & {
          Intl: typeof Intl;
          Date: typeof Date;
          Function: typeof Function;
        })
      | null;
    const doc = iframe.contentDocument;

    if (!win || !win.navigator) {
      return {
        snapshot: emptyRealmSnapshot("Iframe contentWindow недоступний."),
        iframeFnToString: null,
        cleanup: () => iframe.remove(),
      };
    }

    const snapshot = readRealmFromGlobal(
      win.navigator as NavigatorWithExtra,
      win.Intl ?? Intl,
      win.Date ?? Date,
      doc,
    );

    const iframeFnToString =
      typeof win.Function?.prototype?.toString === "function"
        ? win.Function.prototype.toString
        : null;

    return {
      snapshot,
      iframeFnToString,
      cleanup: () => iframe.remove(),
    };
  } catch (error) {
    return {
      snapshot: emptyRealmSnapshot(
        error instanceof Error ? error.message : "Iframe realm error.",
      ),
      iframeFnToString: null,
      cleanup: () => iframe.remove(),
    };
  }
}

function collectBehemothIframeSnapshot(): {
  snapshot: RealmSnapshot;
  behemothFnToString: ((this: unknown) => string) | null;
  cleanup: () => void;
} {
  if (typeof document === "undefined" || !document.body) {
    return {
      snapshot: emptyRealmSnapshot("Document body unavailable."),
      behemothFnToString: null,
      cleanup: () => {},
    };
  }

  const outerDiv = document.createElement("div");
  outerDiv.setAttribute("aria-hidden", "true");
  outerDiv.style.cssText =
    "height:100vh;width:100vw;position:absolute;left:-10000px;visibility:hidden;pointer-events:none;";
  outerDiv.innerHTML = "<div><iframe></iframe></div>";

  const cleanup = () => {
    try {
      outerDiv.remove();
    } catch {
      // ignore
    }
  };

  try {
    document.body.appendChild(outerDiv);
    const iframe1 = outerDiv.firstElementChild?.firstElementChild as
      | HTMLIFrameElement
      | undefined;
    const win1 = iframe1?.contentWindow as
      | (Window & { document: Document })
      | null
      | undefined;

    if (!win1 || !win1.document?.body) {
      return {
        snapshot: emptyRealmSnapshot("Outer Behemoth iframe недоступний."),
        behemothFnToString: null,
        cleanup,
      };
    }

    const innerDiv = win1.document.createElement("div");
    innerDiv.innerHTML = "<div><iframe></iframe></div>";
    win1.document.body.appendChild(innerDiv);

    const iframe2 = innerDiv.firstElementChild?.firstElementChild as
      | HTMLIFrameElement
      | undefined;
    const win2 = iframe2?.contentWindow as
      | (Window & {
          Intl: typeof Intl;
          Date: typeof Date;
          Function: typeof Function;
        })
      | null
      | undefined;
    const doc2 = iframe2?.contentDocument ?? null;

    if (!win2 || !win2.navigator) {
      return {
        snapshot: emptyRealmSnapshot("Nested Behemoth iframe недоступний."),
        behemothFnToString: null,
        cleanup,
      };
    }

    const snapshot = readRealmFromGlobal(
      win2.navigator as NavigatorWithExtra,
      win2.Intl ?? Intl,
      win2.Date ?? Date,
      doc2,
    );

    const behemothFnToString =
      typeof win2.Function?.prototype?.toString === "function"
        ? win2.Function.prototype.toString
        : null;

    return {
      snapshot,
      behemothFnToString,
      cleanup,
    };
  } catch (error) {
    return {
      snapshot: emptyRealmSnapshot(
        error instanceof Error ? error.message : "Behemoth iframe error.",
      ),
      behemothFnToString: null,
      cleanup,
    };
  }
}

async function collectSrcdocRealmLeak(): Promise<boolean | null> {
  if (typeof document === "undefined" || !document.body) {
    return null;
  }

  return await new Promise<boolean | null>((resolve) => {
    const iframe = document.createElement("iframe");
    iframe.style.display = "none";
    iframe.setAttribute("aria-hidden", "true");
    iframe.srcdoc = "<p></p>";

    let settled = false;
    const finish = (result: boolean | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        iframe.remove();
      } catch {
        // ignore
      }
      resolve(result);
    };

    const timer = setTimeout(() => finish(null), 1500);

    iframe.onload = () => {
      try {
        const win = iframe.contentWindow as
          | (Window & { Navigator?: unknown })
          | null;
        if (!win) {
          finish(null);
          return;
        }
        finish(win === window || win.Navigator === window.Navigator);
      } catch {
        finish(null);
      }
    };

    iframe.onerror = () => finish(null);

    try {
      document.body.appendChild(iframe);
    } catch {
      finish(null);
    }
  });
}

const WORKER_SCRIPT = `
function collectWorkerRealmAsync(done) {
  var nav = self.navigator || {};
  var tz = null;
  var locale = null;
  try {
    var resolved = Intl.DateTimeFormat().resolvedOptions();
    tz = resolved.timeZone || null;
    locale = resolved.locale || null;
  } catch (e) {}

  var offset = null;
  try {
    offset = -new Date().getTimezoneOffset();
  } catch (e) {}

  var webgl = {
    vendor: null,
    renderer: null,
    unmaskedVendor: null,
    unmaskedRenderer: null,
    via: "none"
  };

  if (typeof OffscreenCanvas !== "undefined") {
    try {
      var canvas = new OffscreenCanvas(1, 1);
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (gl) {
        webgl.via = "offscreen";
        webgl.vendor = String(gl.getParameter(gl.VENDOR) || "") || null;
        webgl.renderer = String(gl.getParameter(gl.RENDERER) || "") || null;
        var ext = gl.getExtension("WEBGL_debug_renderer_info");
        if (ext) {
          webgl.unmaskedVendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || "") || null;
          webgl.unmaskedRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "") || null;
        }
      }
    } catch (e) {}
  }

  var base = {
    supported: true,
    userAgent: typeof nav.userAgent === "string" ? nav.userAgent : null,
    platform: typeof nav.platform === "string" ? nav.platform : null,
    hardwareConcurrency: typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : null,
    deviceMemory: typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
    languages: Array.isArray(nav.languages) ? Array.prototype.slice.call(nav.languages).map(String) : [],
    language: typeof nav.language === "string" ? nav.language : null,
    timezone: tz,
    timezoneOffsetMinutes: offset,
    locale: locale,
    webgl: webgl,
    webdriver: typeof nav.webdriver === "boolean" ? nav.webdriver : null,
    hasWebdriverProp: "webdriver" in nav,
    userAgentData: null
  };

  var uaData = nav.userAgentData;
  if (!uaData) {
    done(base);
    return;
  }

  var mapBrands = function(list) {
    if (!Array.isArray(list)) return [];
    return list.map(function(b) {
      return { brand: String(b && b.brand || ""), version: String(b && b.version || "") };
    });
  };

  var baseBrands = mapBrands(uaData.brands);
  var uaSnap = {
    supported: true,
    brands: baseBrands,
    mobile: typeof uaData.mobile === "boolean" ? uaData.mobile : null,
    platform: typeof uaData.platform === "string" ? uaData.platform : null,
    platformVersion: null,
    architecture: null,
    bitness: null,
    model: null,
    uaFullVersion: null,
    fullVersionList: [],
    allHighEntropyEmpty: false
  };

  if (typeof uaData.getHighEntropyValues !== "function") {
    base.userAgentData = uaSnap;
    done(base);
    return;
  }

  var finished = false;
  var finish = function() {
    if (finished) return;
    finished = true;
    clearTimeout(heTimer);
    base.userAgentData = uaSnap;
    done(base);
  };

  var heTimer = setTimeout(finish, 1500);

  try {
    uaData.getHighEntropyValues([
      "architecture",
      "bitness",
      "model",
      "platformVersion",
      "fullVersionList"
    ]).then(function(high) {
      if (high && typeof high === "object") {
        if (Array.isArray(high.brands)) uaSnap.brands = mapBrands(high.brands);
        if (typeof high.platform === "string") uaSnap.platform = high.platform;
        uaSnap.platformVersion = typeof high.platformVersion === "string" ? high.platformVersion : null;
        uaSnap.architecture = typeof high.architecture === "string" ? high.architecture : null;
        uaSnap.bitness = typeof high.bitness === "string" ? high.bitness : null;
        uaSnap.model = typeof high.model === "string" ? high.model : null;
        uaSnap.uaFullVersion = typeof high.uaFullVersion === "string" ? high.uaFullVersion : null;
        uaSnap.fullVersionList = mapBrands(high.fullVersionList);
        uaSnap.allHighEntropyEmpty = (
          uaSnap.architecture === "" &&
          uaSnap.model === "" &&
          uaSnap.platformVersion === "" &&
          uaSnap.bitness === "" &&
          uaSnap.fullVersionList.length === 0
        );
      }
      finish();
    }, finish);
  } catch (e) {
    finish();
  }
}

if (typeof self.onconnect !== "undefined" && typeof self.postMessage !== "function") {
  self.onconnect = function(e) {
    var port = e.ports[0];
    collectWorkerRealmAsync(function(result) {
      port.postMessage(result);
    });
  };
} else if (typeof self.postMessage === "function") {
  collectWorkerRealmAsync(function(result) {
    self.postMessage(result);
  });
}
`;

async function collectWorkerRealmSnapshot(): Promise<RealmSnapshot> {
  if (typeof Worker === "undefined") {
    return emptyRealmSnapshot("Web Worker не підтримується.");
  }

  let blobUrl: string | null = null;
  let worker: Worker | null = null;

  try {
    const blob = new Blob([WORKER_SCRIPT], { type: "application/javascript" });
    blobUrl = URL.createObjectURL(blob);
    worker = new Worker(blobUrl);

    return await new Promise<RealmSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        resolve(emptyRealmSnapshot("Таймаут Web Worker (3500 мс)."));
      }, 3500);

      if (!worker) {
        clearTimeout(timer);
        resolve(emptyRealmSnapshot("Worker не ініціалізовано."));
        return;
      }

      worker.onmessage = (event) => {
        clearTimeout(timer);
        resolve(
          (event.data as RealmSnapshot) ??
            emptyRealmSnapshot("Порожня відповідь Worker."),
        );
      };

      worker.onerror = (event) => {
        clearTimeout(timer);
        resolve(
          emptyRealmSnapshot(
            event.message || "Помилка виконання Web Worker.",
          ),
        );
      };
    });
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error
        ? `Web Worker заблоковано: ${error.message}`
        : "Web Worker заблоковано.",
    );
  } finally {
    try {
      worker?.terminate();
    } catch {
      // ignore
    }
    if (blobUrl) {
      URL.revokeObjectURL(blobUrl);
    }
  }
}

async function collectSharedWorkerRealmSnapshot(): Promise<RealmSnapshot> {
  if (typeof SharedWorker === "undefined") {
    return emptyRealmSnapshot("SharedWorker не підтримується в цьому браузері.");
  }

  let blobUrl: string | null = null;
  let shared: SharedWorker | null = null;

  try {
    const blob = new Blob([WORKER_SCRIPT], { type: "application/javascript" });
    blobUrl = URL.createObjectURL(blob);
    shared = new SharedWorker(blobUrl);
    const port = shared.port;

    return await new Promise<RealmSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        resolve(emptyRealmSnapshot("Таймаут SharedWorker (3000 мс)."));
      }, 3000);

      port.onmessage = (event) => {
        clearTimeout(timer);
        resolve(
          (event.data as RealmSnapshot) ??
            emptyRealmSnapshot("Порожня відповідь SharedWorker."),
        );
      };

      shared!.onerror = (event) => {
        clearTimeout(timer);
        resolve(
          emptyRealmSnapshot(
            event.message || "Помилка виконання SharedWorker.",
          ),
        );
      };

      port.start();
    });
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error
        ? `SharedWorker недоступний: ${error.message}`
        : "SharedWorker недоступний.",
    );
  } finally {
    try {
      shared?.port.close();
    } catch {
      // ignore
    }
    if (blobUrl) {
      URL.revokeObjectURL(blobUrl);
    }
  }
}

function safeFnToString(
  toStringFn: ((this: unknown) => string) | null | undefined,
  target: unknown,
): string {
  if (!toStringFn || (typeof target !== "function" && typeof target !== "object")) {
    return "";
  }
  try {
    return String(toStringFn.call(target));
  } catch {
    return "";
  }
}

function extractAutomationStackFrame(error: unknown): string | null {
  const stack =
    error && typeof error === "object" && "stack" in error
      ? String((error as { stack?: unknown }).stack ?? "")
      : "";
  if (!stack) return null;

  for (const line of stack.split("\n").slice(1)) {
    if (AUTOMATION_FRAME_REGEX.test(line)) {
      return line.trim().slice(0, 160);
    }
  }
  return null;
}

async function checkIllegalReceiverAndStack(
  fn: (...args: unknown[]) => unknown,
  checkReceiver: boolean,
): Promise<{
  throwsTypeError: boolean | null;
  automationStackFrame: string | null;
}> {
  if (!checkReceiver) {
    return { throwsTypeError: null, automationStackFrame: null };
  }

  let res: unknown;
  try {
    res = fn.call(Object.create(null));
  } catch (error) {
    return {
      throwsTypeError: error instanceof TypeError,
      automationStackFrame: extractAutomationStackFrame(error),
    };
  }

  if (
    res !== null &&
    (typeof res === "object" || typeof res === "function") &&
    "then" in res &&
    typeof (res as PromiseLike<unknown>).then === "function"
  ) {
    return await new Promise((resolve) => {
      const timer = setTimeout(() => {
        resolve({ throwsTypeError: null, automationStackFrame: null });
      }, 500);

      Promise.resolve(res).then(
        () => {
          clearTimeout(timer);
          resolve({ throwsTypeError: false, automationStackFrame: null });
        },
        (error: unknown) => {
          clearTimeout(timer);
          resolve({
            throwsTypeError: error instanceof TypeError,
            automationStackFrame: extractAutomationStackFrame(error),
          });
        },
      );
    });
  }

  return { throwsTypeError: false, automationStackFrame: null };
}

function checkCyclicProto(fn: unknown): boolean | null {
  if (typeof fn !== "function") return null;
  let origProto: object | null = null;
  try {
    origProto = Object.getPrototypeOf(fn);
  } catch {
    return null;
  }

  try {
    Object.setPrototypeOf(fn, Object.create(fn as object));
    return false;
  } catch {
    return true;
  } finally {
    try {
      if (Object.getPrototypeOf(fn) !== origProto) {
        Object.setPrototypeOf(fn, origProto);
      }
    } catch {
      // ignore restore failure
    }
  }
}

function checkObjectCreateToString(fn: unknown): {
  throwsTypeError: boolean | null;
  v8FrameOk: boolean | null;
} {
  if (typeof fn !== "function") {
    return { throwsTypeError: null, v8FrameOk: null };
  }

  try {
    (Object.create(fn as object) as { toString: () => string }).toString();
    return { throwsTypeError: false, v8FrameOk: null };
  } catch (error) {
    const throwsTypeError = error instanceof TypeError;
    // Error.captureStackTrace є і у Firefox ≥138, тому рушій визначаємо
    // за фактичним форматом стека: у V8 кадри мають вигляд "    at ...".
    // Інший формат або відсутній кадр — перевірка не застосовується.
    const stackLines = String(
      (error as { stack?: unknown })?.stack ?? "",
    ).split("\n");
    const firstFrame = stackLines[1] ?? "";
    if (!V8_STACK_FRAME.test(firstFrame)) {
      return { throwsTypeError, v8FrameOk: null };
    }
    const v8FrameOk =
      V8_OBJECT_CREATE_FRAME_OK.test(firstFrame) &&
      !V8_OBJECT_CREATE_PROXY_FRAME.test(firstFrame);
    return { throwsTypeError, v8FrameOk };
  }
}

function checkReflectOwnKeys(fn: unknown): boolean | null {
  if (typeof fn !== "function" || typeof Reflect === "undefined") {
    return null;
  }
  try {
    const keys = Reflect.ownKeys(fn).map(String).sort().join(",");
    return keys === "length,name";
  } catch {
    return null;
  }
}

async function inspectNativeCallable(
  fn: (...args: unknown[]) => unknown,
  expectedName: string,
  expectedLength: number,
  checkReceiver: boolean,
  cleanFnToString: ((this: unknown) => string) | null,
  issues: string[],
): Promise<CallableInspection> {
  const mainStr = safeFnToString(Function.prototype.toString, fn);
  const toStringNative = NATIVE_FN_REGEX.test(mainStr);
  if (!toStringNative) {
    issues.push("Function.prototype.toString не повернув [native code]");
  }

  const iframeToStringNative = cleanFnToString
    ? NATIVE_FN_REGEX.test(safeFnToString(cleanFnToString, fn))
    : null;
  if (iframeToStringNative === false) {
    issues.push("Cross-realm Function.prototype.toString виявив не-нативний код");
  }

  const hasOwnToString = Object.prototype.hasOwnProperty.call(fn, "toString");
  if (hasOwnToString) {
    issues.push("Власна властивість toString (маскування Proxy/wrapper)");
  }

  const hasOwnPrototype = Object.prototype.hasOwnProperty.call(fn, "prototype");
  if (hasOwnPrototype) {
    issues.push("Має власний prototype (ознака звичайної JS-функції)");
  }

  const actualName = typeof fn.name === "string" ? fn.name : null;
  const nameValid = actualName === expectedName;
  if (!nameValid) {
    issues.push(`Невірне name ("${actualName ?? "null"}")`);
  }

  const actualLength = typeof fn.length === "number" ? fn.length : null;
  const lengthValid = actualLength === expectedLength;
  if (!lengthValid) {
    issues.push(
      `Невірне length (${actualLength}, очікувалось ${expectedLength})`,
    );
  }

  const cyclicProtoCaught = checkCyclicProto(fn);
  if (cyclicProtoCaught === false) {
    issues.push("Proxy виявлено: не викидає TypeError на циклічний __proto__");
  }

  const objectCreateRes = checkObjectCreateToString(fn);
  if (objectCreateRes.throwsTypeError === false) {
    issues.push("Object.create(fn).toString() не викинув TypeError");
  }
  if (objectCreateRes.v8FrameOk === false) {
    issues.push(
      "Object.create(fn).toString() має підозрілий Proxy стек (Object.toString)",
    );
  }

  const reflectOwnKeysValid = checkReflectOwnKeys(fn);
  if (reflectOwnKeysValid === false) {
    issues.push("Reflect.ownKeys(fn) відрізняється від [length, name]");
  }

  const receiverRes = await checkIllegalReceiverAndStack(fn, checkReceiver);
  if (receiverRes.throwsTypeError === false) {
    issues.push("Illegal invocation на Object.create(null) не викидає TypeError");
  }
  if (receiverRes.automationStackFrame) {
    issues.push(
      `Стек містить фрейм автоматизації (${receiverRes.automationStackFrame})`,
    );
  }

  return {
    toStringNative,
    iframeToStringNative,
    hasOwnToString,
    hasOwnPrototype,
    nameValid,
    actualName,
    lengthValid,
    actualLength,
    illegalReceiverThrowsTypeError: receiverRes.throwsTypeError,
    cyclicProtoCaught,
    objectCreateToStringThrows: objectCreateRes.throwsTypeError,
    objectCreateToStringV8FrameOk: objectCreateRes.v8FrameOk,
    reflectOwnKeysValid,
    automationStackFrame: receiverRes.automationStackFrame,
  };
}

async function inspectGetter(
  surfaceName: string,
  instance: object | null,
  proto: object | null | undefined,
  prop: string,
  cleanFnToString: ((this: unknown) => string) | null,
): Promise<ApiIntegrityEntry> {
  const target = `${surfaceName}.${prop}`;
  const issues: string[] = [];

  // Для статичних об'єктів (Math тощо) екземпляр і власник збігаються —
  // власна властивість на штатному власнику не є перекриттям.
  const shadowedOnInstance =
    instance && instance !== proto
      ? Object.prototype.hasOwnProperty.call(instance, prop)
      : false;
  if (shadowedOnInstance) {
    issues.push("Перевизначено напряму на екземплярі (ownProperty)");
  }

  const desc = proto ? Object.getOwnPropertyDescriptor(proto, prop) : undefined;
  const hasValueDescriptor = Boolean(desc && "value" in desc);
  if (hasValueDescriptor) {
    issues.push(
      "Визначено як data-descriptor (value) замість WebIDL-геттера на прототипі",
    );
  }

  const getter = desc?.get;
  if (typeof getter !== "function") {
    if (!shadowedOnInstance && !hasValueDescriptor) {
      issues.push("Геттер відсутній на прототипі");
    }
    return {
      target,
      kind: "getter",
      exists: false,
      hasValueDescriptor,
      shadowedOnInstance,
      toStringNative: false,
      iframeToStringNative: null,
      hasOwnToString: false,
      hasOwnPrototype: false,
      nameValid: false,
      actualName: null,
      lengthValid: false,
      actualLength: null,
      illegalReceiverThrowsTypeError: null,
      descriptorConfigurable: desc?.configurable ?? null,
      cyclicProtoCaught: null,
      objectCreateToStringThrows: null,
      objectCreateToStringV8FrameOk: null,
      reflectOwnKeysValid: null,
      automationStackFrame: null,
      issues,
    };
  }

  const inspected = await inspectNativeCallable(
    getter as (...args: unknown[]) => unknown,
    `get ${prop}`,
    0,
    true,
    cleanFnToString,
    issues,
  );

  return {
    target,
    kind: "getter",
    exists: true,
    hasValueDescriptor,
    shadowedOnInstance,
    descriptorConfigurable: desc?.configurable ?? null,
    ...inspected,
    issues,
  };
}

async function inspectMethod(
  surfaceName: string,
  instance: object | null,
  proto: object | null | undefined,
  methodName: string,
  expectedLength: number,
  cleanFnToString: ((this: unknown) => string) | null,
  checkReceiver = true,
): Promise<ApiIntegrityEntry> {
  const target = `${surfaceName}.${methodName}`;
  const issues: string[] = [];

  const shadowedOnInstance =
    instance && instance !== proto
      ? Object.prototype.hasOwnProperty.call(instance, methodName)
      : false;
  if (shadowedOnInstance) {
    issues.push("Перевизначено напряму на екземплярі (ownProperty)");
  }

  const desc = proto
    ? Object.getOwnPropertyDescriptor(proto, methodName)
    : undefined;
  const fn = typeof desc?.value === "function" ? desc.value : undefined;

  if (!fn) {
    issues.push("Метод відсутній на прототипі");
    return {
      target,
      kind: "method",
      exists: false,
      hasValueDescriptor: false,
      shadowedOnInstance,
      toStringNative: false,
      iframeToStringNative: null,
      hasOwnToString: false,
      hasOwnPrototype: false,
      nameValid: false,
      actualName: null,
      lengthValid: false,
      actualLength: null,
      illegalReceiverThrowsTypeError: null,
      descriptorConfigurable: desc?.configurable ?? null,
      cyclicProtoCaught: null,
      objectCreateToStringThrows: null,
      objectCreateToStringV8FrameOk: null,
      reflectOwnKeysValid: null,
      automationStackFrame: null,
      issues,
    };
  }

  const inspected = await inspectNativeCallable(
    fn as (...args: unknown[]) => unknown,
    methodName,
    expectedLength,
    checkReceiver,
    cleanFnToString,
    issues,
  );

  return {
    target,
    kind: "method",
    exists: true,
    hasValueDescriptor: false,
    shadowedOnInstance,
    descriptorConfigurable: desc?.configurable ?? null,
    ...inspected,
    issues,
  };
}

async function collectPrototypeTamper(
  iframeFnToString: ((this: unknown) => string) | null,
  behemothFnToString: ((this: unknown) => string) | null,
  srcdocSharesRealm: boolean | null,
): Promise<PrototypeTamperPayload> {
  const fnToString = Function.prototype.toString;
  const selfStr = safeFnToString(fnToString, fnToString);
  const fnToStringHealthy =
    NATIVE_FN_REGEX.test(selfStr) &&
    fnToString.name === "toString" &&
    fnToString.length === 0 &&
    !Object.prototype.hasOwnProperty.call(fnToString, "toString") &&
    !Object.prototype.hasOwnProperty.call(fnToString, "prototype");

  const cleanFnToString = behemothFnToString ?? iframeFnToString;

  let fnToStringCrossRealmMatch: boolean | null = null;
  if (iframeFnToString) {
    const iframeStr = safeFnToString(iframeFnToString, fnToString);
    fnToStringCrossRealmMatch =
      NATIVE_FN_REGEX.test(iframeStr) && iframeStr === selfStr;
  }

  let behemothToStringMatch: boolean | null = null;
  if (behemothFnToString) {
    const behemothStr = safeFnToString(behemothFnToString, fnToString);
    behemothToStringMatch =
      NATIVE_FN_REGEX.test(behemothStr) && behemothStr === selfStr;
  }

  const navigatorOwnProps =
    typeof navigator !== "undefined" ? Object.getOwnPropertyNames(navigator) : [];

  const tasks: Array<Promise<ApiIntegrityEntry>> = [];

  // Navigator.prototype getters
  const navProto =
    typeof Navigator !== "undefined" ? Navigator.prototype : null;
  const navGetters = [
    "userAgent",
    "platform",
    "hardwareConcurrency",
    "languages",
    "language",
    "webdriver",
    "maxTouchPoints",
    "plugins",
    "mimeTypes",
    "vendor",
    "pdfViewerEnabled",
  ];
  if (typeof navigator !== "undefined" && "deviceMemory" in navigator) {
    navGetters.push("deviceMemory");
  }
  if (typeof navigator !== "undefined" && "userAgentData" in navigator) {
    navGetters.push("userAgentData");
  }
  for (const prop of navGetters) {
    tasks.push(
      inspectGetter("Navigator.prototype", navigator, navProto, prop, cleanFnToString),
    );
  }

  // Screen.prototype getters
  const screenProto = typeof Screen !== "undefined" ? Screen.prototype : null;
  for (const prop of [
    "width",
    "height",
    "availWidth",
    "availHeight",
    "colorDepth",
    "pixelDepth",
  ]) {
    tasks.push(
      inspectGetter("Screen.prototype", window.screen, screenProto, prop, cleanFnToString),
    );
  }

  const canvasEl = document.createElement("canvas");
  const divEl = document.createElement("div");
  const iframeEl = document.createElement("iframe");

  // HTMLIFrameElement.prototype getters
  if (typeof HTMLIFrameElement !== "undefined") {
    for (const prop of ["contentWindow", "contentDocument"]) {
      tasks.push(
        inspectGetter(
          "HTMLIFrameElement.prototype",
          iframeEl,
          HTMLIFrameElement.prototype,
          prop,
          cleanFnToString,
        ),
      );
    }
  }

  // HTMLElement.prototype getters
  if (typeof HTMLElement !== "undefined") {
    for (const prop of ["offsetWidth", "offsetHeight"]) {
      tasks.push(
        inspectGetter(
          "HTMLElement.prototype",
          divEl,
          HTMLElement.prototype,
          prop,
          cleanFnToString,
        ),
      );
    }
  }

  // Canvas / OffscreenCanvas / WebGL / DOM / Audio / Intl / Permissions / Math methods
  if (typeof HTMLCanvasElement !== "undefined") {
    tasks.push(
      inspectMethod(
        "HTMLCanvasElement.prototype",
        canvasEl,
        HTMLCanvasElement.prototype,
        "toDataURL",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "HTMLCanvasElement.prototype",
        canvasEl,
        HTMLCanvasElement.prototype,
        "getContext",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof CanvasRenderingContext2D !== "undefined") {
    tasks.push(
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "getImageData",
        4,
        cleanFnToString,
      ),
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "measureText",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof WebGLRenderingContext !== "undefined") {
    tasks.push(
      inspectMethod(
        "WebGLRenderingContext.prototype",
        null,
        WebGLRenderingContext.prototype,
        "getParameter",
        1,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGLRenderingContext.prototype",
        null,
        WebGLRenderingContext.prototype,
        "getExtension",
        1,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGLRenderingContext.prototype",
        null,
        WebGLRenderingContext.prototype,
        "getSupportedExtensions",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof WebGL2RenderingContext !== "undefined") {
    tasks.push(
      inspectMethod(
        "WebGL2RenderingContext.prototype",
        null,
        WebGL2RenderingContext.prototype,
        "getParameter",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof OffscreenCanvas !== "undefined") {
    tasks.push(
      inspectMethod(
        "OffscreenCanvas.prototype",
        null,
        OffscreenCanvas.prototype,
        "getContext",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof Element !== "undefined") {
    tasks.push(
      inspectMethod(
        "Element.prototype",
        divEl,
        Element.prototype,
        "getBoundingClientRect",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "Element.prototype",
        divEl,
        Element.prototype,
        "getClientRects",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof Range !== "undefined") {
    tasks.push(
      inspectMethod(
        "Range.prototype",
        null,
        Range.prototype,
        "getBoundingClientRect",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof AudioBuffer !== "undefined") {
    tasks.push(
      inspectMethod(
        "AudioBuffer.prototype",
        null,
        AudioBuffer.prototype,
        "getChannelData",
        1,
        cleanFnToString,
      ),
      inspectMethod(
        "AudioBuffer.prototype",
        null,
        AudioBuffer.prototype,
        "copyFromChannel",
        2,
        cleanFnToString,
      ),
    );
  }

  if (typeof AnalyserNode !== "undefined") {
    tasks.push(
      inspectMethod(
        "AnalyserNode.prototype",
        null,
        AnalyserNode.prototype,
        "getFloatFrequencyData",
        1,
        cleanFnToString,
      ),
    );
  }

  tasks.push(
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "getTimezoneOffset",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Intl.DateTimeFormat.prototype",
      null,
      Intl.DateTimeFormat.prototype,
      "resolvedOptions",
      0,
      cleanFnToString,
    ),
  );

  if (typeof Permissions !== "undefined") {
    tasks.push(
      inspectMethod(
        "Permissions.prototype",
        null,
        Permissions.prototype,
        "query",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof Performance !== "undefined") {
    tasks.push(
      inspectMethod(
        "Performance.prototype",
        typeof performance !== "undefined" ? performance : null,
        Performance.prototype,
        "now",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof SpeechSynthesis !== "undefined") {
    tasks.push(
      inspectMethod(
        "SpeechSynthesis.prototype",
        typeof speechSynthesis !== "undefined" ? speechSynthesis : null,
        SpeechSynthesis.prototype,
        "getVoices",
        0,
        cleanFnToString,
      ),
    );
  }

  tasks.push(
    inspectMethod("Math", Math, Math, "acos", 1, cleanFnToString, false),
    inspectMethod("Math", Math, Math, "sinh", 1, cleanFnToString, false),
  );

  const entries = await Promise.all(tasks);

  return {
    fnToStringHealthy,
    fnToStringCrossRealmMatch,
    behemothToStringMatch,
    srcdocSharesRealm,
    navigatorOwnProps,
    entries,
  };
}

async function collectHighEntropyUaData(): Promise<HighEntropyUaData> {
  const nav = navigator as NavigatorWithExtra;
  const uaData = nav.userAgentData;

  if (!uaData) {
    return {
      supported: false,
      brands: [],
      mobile: null,
      platform: null,
      platformVersion: null,
      architecture: null,
      bitness: null,
      model: null,
      uaFullVersion: null,
      fullVersionList: [],
    };
  }

  const baseBrands = Array.isArray(uaData.brands)
    ? uaData.brands.map((b) => ({ brand: String(b.brand), version: String(b.version) }))
    : [];

  try {
    // uaFullVersion застарілий — основне джерело повної версії fullVersionList.
    // Граничний час, щоб завислий getHighEntropyValues не блокував весь звіт.
    const high = uaData.getHighEntropyValues
      ? await Promise.race([
          uaData.getHighEntropyValues([
            "architecture",
            "bitness",
            "model",
            "platformVersion",
            "fullVersionList",
          ]),
          new Promise<never>((_, reject) =>
            setTimeout(
              () => reject(new Error("Таймаут getHighEntropyValues (1500 мс)")),
              1500,
            ),
          ),
        ])
      : {};

    return {
      supported: true,
      brands: Array.isArray(high.brands) ? high.brands : baseBrands,
      mobile: typeof uaData.mobile === "boolean" ? uaData.mobile : null,
      platform:
        typeof high.platform === "string"
          ? high.platform
          : typeof uaData.platform === "string"
            ? uaData.platform
            : null,
      platformVersion:
        typeof high.platformVersion === "string" ? high.platformVersion : null,
      architecture:
        typeof high.architecture === "string" ? high.architecture : null,
      bitness: typeof high.bitness === "string" ? high.bitness : null,
      model: typeof high.model === "string" ? high.model : null,
      uaFullVersion:
        typeof high.uaFullVersion === "string" ? high.uaFullVersion : null,
      fullVersionList: Array.isArray(high.fullVersionList)
        ? high.fullVersionList.map((b) => ({
            brand: String(b.brand),
            version: String(b.version),
          }))
        : [],
    };
  } catch (error) {
    return {
      supported: true,
      brands: baseBrands,
      mobile: typeof uaData.mobile === "boolean" ? uaData.mobile : null,
      platform: typeof uaData.platform === "string" ? uaData.platform : null,
      platformVersion: null,
      architecture: null,
      bitness: null,
      model: null,
      uaFullVersion: null,
      fullVersionList: [],
      error: error instanceof Error ? error.message : "getHighEntropyValues error",
    };
  }
}

function collectIntlInfo(): IntlInfo {
  try {
    const opts = new Intl.DateTimeFormat().resolvedOptions();
    return {
      locale: opts.locale ?? null,
      timeZone: opts.timeZone ?? null,
      calendar: opts.calendar ?? null,
      numberingSystem: opts.numberingSystem ?? null,
    };
  } catch {
    return {
      locale: null,
      timeZone: null,
      calendar: null,
      numberingSystem: null,
    };
  }
}

export async function runLieDetectionProbes(
  onStage?: (stage: string) => void,
): Promise<LieDetectionSubmission> {
  onStage?.("Перевірка Main / Iframe / Behemoth / Workers, прототипів та Client Hints...");

  const mainSnapshot = collectMainRealmSnapshot();
  const iframeRes = collectIframeRealmSnapshot();
  const behemothRes = collectBehemothIframeSnapshot();

  let srcdocSharesRealm: boolean | null = null;
  let prototypes: PrototypeTamperPayload;
  try {
    srcdocSharesRealm = await collectSrcdocRealmLeak();
    prototypes = await collectPrototypeTamper(
      iframeRes.iframeFnToString,
      behemothRes.behemothFnToString,
      srcdocSharesRealm,
    );
  } finally {
    iframeRes.cleanup();
    behemothRes.cleanup();
  }

  const [workerSnapshot, sharedWorkerSnapshot, userAgentData] =
    await Promise.all([
      collectWorkerRealmSnapshot(),
      collectSharedWorkerRealmSnapshot(),
      collectHighEntropyUaData(),
    ]);

  return {
    realms: {
      main: mainSnapshot,
      iframe: iframeRes.snapshot,
      behemothIframe: behemothRes.snapshot,
      worker: workerSnapshot,
      sharedWorker: sharedWorkerSnapshot,
    },
    prototypes,
    userAgentData,
    intl: collectIntlInfo(),
    navigatorUserAgent: navigator.userAgent ?? "",
    navigatorLanguages: Array.from(navigator.languages ?? []),
    versionFeatures: detectVersionFeatures(),
  };
}
