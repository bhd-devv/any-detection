"use client";

import { detectVersionFeatures } from "@/modules/lieDetection/versionFeatures";
import type {
  ApiIntegrityEntry,
  CrossIntlInfo,
  HighEntropyUaData,
  IntlInfo,
  IntlBuildInfo,
  LieDetectionSubmission,
  NavigatorIdentityInfo,
  PrototypeTamperPayload,
  RealmHttpEcho,
  RealmSnapshot,
  WebGlInfo,
  WorkerUaDataSnapshot,
} from "@/modules/lieDetection/types";

interface NavigatorWithExtra extends Navigator {
  deviceMemory?: number;
  oscpu?: string;
  buildID?: string;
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
      wow64?: boolean;
      formFactors?: string[];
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
  nameDescriptorValid: boolean | null;
  lengthDescriptorValid: boolean | null;
  illegalReceiverThrowsTypeError: boolean | null;
  cyclicProtoCaught: boolean | null;
  objectCreateToStringThrows: boolean | null;
  objectCreateToStringV8FrameOk: boolean | null;
  reflectOwnKeysValid: boolean | null;
  newInstanceThrowsTypeError: boolean | null;
  classExtendsThrowsTypeError: boolean | null;
  nullProtoToStringThrows: boolean | null;
  strictArgsCallerThrows: boolean | null;
  automationStackFrame: string | null;
}

const NATIVE_FN_REGEX =
  /^function\s*(?:[\w$\s]*)\(\)\s*\{\s*\[native code\]\s*\}$/;

const AUTOMATION_FRAME_REGEX =
  /pptr:|UtilityScript\.|newHandler\.<computed>|chrome-extension:\/\/|moz-extension:\/\//i;

const V8_OBJECT_CREATE_FRAME_OK = /at Function\.toString/;
const V8_OBJECT_CREATE_PROXY_FRAME = /at Object\.toString/;
const V8_STACK_FRAME = /^\s+at\s/;

function emptyRealmSnapshot(error?: string): RealmSnapshot {
  return {
    supported: false,
    error,
    userAgent: null,
    platform: null,
    oscpu: null,
    hardwareConcurrency: null,
    deviceMemory: null,
    languages: [],
    language: null,
    timezone: null,
    timezoneOffsetMinutes: null,
    temporalTimeZone: null,
    temporalOffsetMinutes: null,
    screen: null,
    locale: null,
    webgl: null,
    webdriver: null,
    hasWebdriverProp: false,
    userAgentData: null,
  };
}

function parseTemporalOffsetMinutes(offset: string | null | undefined): number | null {
  if (!offset) return null;
  if (offset === "Z") return 0;
  const m = /^([+-])(\d{2}):(\d{2})/.exec(offset.trim());
  if (!m) return null;
  const sign = m[1] === "-" ? -1 : 1;
  return sign * (Number(m[2]) * 60 + Number(m[3]));
}

interface TemporalLike {
  Now?: {
    timeZoneId?: () => string;
    zonedDateTimeISO?: () => { offset?: string };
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
  win?: Window | null,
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

  let temporalTimeZone: string | null = null;
  let temporalOffsetMinutes: number | null = null;
  try {
    const temporalObj = win
      ? (win as unknown as { Temporal?: TemporalLike }).Temporal
      : (globalThis as unknown as { Temporal?: TemporalLike }).Temporal;
    if (temporalObj?.Now) {
      if (typeof temporalObj.Now.timeZoneId === "function") {
        temporalTimeZone = String(temporalObj.Now.timeZoneId() ?? "") || null;
      }
      if (typeof temporalObj.Now.zonedDateTimeISO === "function") {
        temporalOffsetMinutes = parseTemporalOffsetMinutes(
          temporalObj.Now.zonedDateTimeISO()?.offset,
        );
      }
    }
  } catch {
    temporalTimeZone = null;
    temporalOffsetMinutes = null;
  }

  let screenSnap: RealmSnapshot["screen"] = null;
  try {
    const scr = win?.screen;
    if (scr) {
      screenSnap = {
        width: scr.width ?? 0,
        height: scr.height ?? 0,
        availWidth: scr.availWidth ?? 0,
        availHeight: scr.availHeight ?? 0,
        colorDepth: scr.colorDepth ?? 0,
        devicePixelRatio: win?.devicePixelRatio ?? 1,
      };
    }
  } catch {
    screenSnap = null;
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
    oscpu: typeof nav.oscpu === "string" ? nav.oscpu : null,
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
    temporalTimeZone,
    temporalOffsetMinutes,
    screen: screenSnap,
    locale,
    webgl: collectWebGlInWindow(doc),
    webdriver,
    hasWebdriverProp,
    userAgentData: null,
    httpEcho: null,
    workerIntegrity: null,
  };
}

async function collectMainHttpEcho(): Promise<RealmHttpEcho | null> {
  if (typeof fetch !== "function") return null;
  try {
    const res = await Promise.race([
      fetch("/api/network/worker-echo", {
        cache: "no-store",
        credentials: "same-origin",
      }),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 2000)),
    ]);
    if (!res || !res.ok) {
      return { ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null };
    }
    const data = (await res.json()) as Record<string, unknown>;
    return {
      ok: true,
      ua: typeof data.ua === "string" ? data.ua : null,
      secChUa: typeof data.secChUa === "string" ? data.secChUa : null,
      secChPlatform: typeof data.secChPlatform === "string" ? data.secChPlatform : null,
      secChMobile: typeof data.secChMobile === "string" ? data.secChMobile : null,
      secChPlatformVersion: typeof data.secChPlatformVersion === "string" ? data.secChPlatformVersion : null,
      secChArch: typeof data.secChArch === "string" ? data.secChArch : null,
      secChBitness: typeof data.secChBitness === "string" ? data.secChBitness : null,
      secChModel: typeof data.secChModel === "string" ? data.secChModel : null,
      secChFullVersionList: typeof data.secChFullVersionList === "string" ? data.secChFullVersionList : null,
      secChWow64: typeof data.secChWow64 === "string" ? data.secChWow64 : null,
      secChFormFactors: typeof data.secChFormFactors === "string" ? data.secChFormFactors : null,
      acceptLanguage: typeof data.acceptLanguage === "string" ? data.acceptLanguage : null,
      secFetchDest: typeof data.secFetchDest === "string" ? data.secFetchDest : null,
    };
  } catch {
    return { ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null };
  }
}
function collectMainRealmSnapshot(): RealmSnapshot {
  try {
    return readRealmFromGlobal(
      navigator as NavigatorWithExtra,
      Intl,
      Date,
      document,
      window,
    );
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error ? error.message : "Main realm read error.",
    );
  }
}

function collectIframeRealmSnapshot(): {
  snapshot: RealmSnapshot;
  iframeNav: NavigatorWithExtra | null;
  iframeFnToString: ((this: unknown) => string) | null;
  cleanup: () => void;
} {
  if (typeof document === "undefined" || !document.body) {
    return {
      snapshot: emptyRealmSnapshot("Document body unavailable."),
      iframeNav: null,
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
        iframeNav: null,
        iframeFnToString: null,
        cleanup: () => iframe.remove(),
      };
    }

    const iframeNav = win.navigator as NavigatorWithExtra;
    const snapshot = readRealmFromGlobal(
      iframeNav,
      win.Intl ?? Intl,
      win.Date ?? Date,
      doc,
      win,
    );

    const iframeFnToString =
      typeof win.Function?.prototype?.toString === "function"
        ? win.Function.prototype.toString
        : null;

    return {
      snapshot,
      iframeNav,
      iframeFnToString,
      cleanup: () => iframe.remove(),
    };
  } catch (error) {
    return {
      snapshot: emptyRealmSnapshot(
        error instanceof Error ? error.message : "Iframe realm error.",
      ),
      iframeNav: null,
      iframeFnToString: null,
      cleanup: () => iframe.remove(),
    };
  }
}

function collectBehemothIframeSnapshot(): {
  snapshot: RealmSnapshot;
  behemothNav: NavigatorWithExtra | null;
  behemothFnToString: ((this: unknown) => string) | null;
  cleanup: () => void;
} {
  if (typeof document === "undefined" || !document.body) {
    return {
      snapshot: emptyRealmSnapshot("Document body unavailable."),
      behemothNav: null,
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
        behemothNav: null,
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
        behemothNav: null,
        behemothFnToString: null,
        cleanup,
      };
    }

    const behemothNav = win2.navigator as NavigatorWithExtra;
    const snapshot = readRealmFromGlobal(
      behemothNav,
      win2.Intl ?? Intl,
      win2.Date ?? Date,
      doc2,
      win2,
    );

    const behemothFnToString =
      typeof win2.Function?.prototype?.toString === "function"
        ? win2.Function.prototype.toString
        : null;

    return {
      snapshot,
      behemothNav,
      behemothFnToString,
      cleanup,
    };
  } catch (error) {
    return {
      snapshot: emptyRealmSnapshot(
        error instanceof Error ? error.message : "Behemoth iframe error.",
      ),
      behemothNav: null,
      behemothFnToString: null,
      cleanup,
    };
  }
}

async function collectSrcdocRealmLeak(): Promise<{
  sharesRealm: boolean | null;
  snapshot?: RealmSnapshot;
}> {
  if (typeof document === "undefined" || !document.body) {
    return { sharesRealm: null };
  }

  return await new Promise<{ sharesRealm: boolean | null; snapshot?: RealmSnapshot }>((resolve) => {
    const iframe = document.createElement("iframe");
    iframe.style.display = "none";
    iframe.setAttribute("aria-hidden", "true");
    iframe.srcdoc = "<p></p>";

    let settled = false;
    const finish = (sharesRealm: boolean | null, snapshot?: RealmSnapshot) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        iframe.remove();
      } catch {
        // ignore
      }
      resolve({ sharesRealm, snapshot });
    };

    const timer = setTimeout(() => finish(null), 1500);

    iframe.onload = () => {
      try {
        const win = iframe.contentWindow as
          | (Window & {
              Navigator?: unknown;
              Intl?: typeof Intl;
              Date?: typeof Date;
            })
          | null;
        if (!win) {
          finish(null);
          return;
        }
        const shares = win === window || win.Navigator === window.Navigator;
        let snapshot: RealmSnapshot | undefined;
        if (!shares && win.navigator) {
          snapshot = readRealmFromGlobal(
            win.navigator as NavigatorWithExtra,
            win.Intl ?? Intl,
            win.Date ?? Date,
            win.document ?? null,
            win,
          );
        }
        finish(shares, snapshot);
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
function collectWorkerIntegrity() {
  var nav = self.navigator || {};
  var evalLen = null;
  try { evalLen = eval.toString().length; } catch (e) {}
  var stackStyle = "other";
  try {
    var st = String(new Error("worker_probe").stack || "");
    if (/^\\s+at\\s/m.test(st)) stackStyle = "v8";
    else if (/@/.test(st)) stackStyle = "at_symbol";
  } catch (e) {}
  var fnToStringNative = null;
  try {
    fnToStringNative = /\\{\\s*\\[native code\\]\\s*\\}/.test(
      Function.prototype.toString.call(Function.prototype.toString)
    );
  } catch (e) { fnToStringNative = false; }
  var navUaNative = null;
  try {
    var proto = (typeof WorkerNavigator !== "undefined" && WorkerNavigator.prototype) || Object.getPrototypeOf(nav);
    var desc = proto ? Object.getOwnPropertyDescriptor(proto, "userAgent") : null;
    if (desc) {
      navUaNative = typeof desc.get === "function" && desc.value === undefined &&
        /\\{\\s*\\[native code\\]\\s*\\}/.test(Function.prototype.toString.call(desc.get));
    }
  } catch (e) { navUaNative = false; }
  var ownWatch = ["userAgent", "platform", "oscpu", "hardwareConcurrency", "deviceMemory", "languages", "language", "webdriver"];
  var ownProps = [];
  try {
    var names = Object.getOwnPropertyNames(nav);
    for (var i = 0; i < names.length; i++) {
      if (ownWatch.indexOf(names[i]) !== -1) ownProps.push(names[i]);
    }
  } catch (e) {}
  return {
    evalToStringLength: evalLen,
    errorStackStyle: stackStyle,
    fnToStringNative: fnToStringNative,
    navigatorUaGetterNative: navUaNative,
    navigatorOwnProps: ownProps
  };
}

function collectWorkerHttpEcho(echoUrl) {
  return new Promise(function(resolve) {
    if (!echoUrl || typeof fetch !== "function") {
      resolve(null);
      return;
    }
    var timer = setTimeout(function() {
      resolve({ ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null });
    }, 2000);
    fetch(echoUrl, { cache: "no-store", credentials: "same-origin" })
      .then(function(res) { return res.ok ? res.json() : null; })
      .then(function(data) {
        clearTimeout(timer);
        if (!data || typeof data !== "object") {
          resolve({ ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null });
          return;
        }
        resolve({
          ok: true,
          ua: typeof data.ua === "string" ? data.ua : null,
          secChUa: typeof data.secChUa === "string" ? data.secChUa : null,
          secChPlatform: typeof data.secChPlatform === "string" ? data.secChPlatform : null,
          secChMobile: typeof data.secChMobile === "string" ? data.secChMobile : null,
          secChPlatformVersion: typeof data.secChPlatformVersion === "string" ? data.secChPlatformVersion : null,
          secChArch: typeof data.secChArch === "string" ? data.secChArch : null,
          secChBitness: typeof data.secChBitness === "string" ? data.secChBitness : null,
          secChModel: typeof data.secChModel === "string" ? data.secChModel : null,
          secChFullVersionList: typeof data.secChFullVersionList === "string" ? data.secChFullVersionList : null,
          secChWow64: typeof data.secChWow64 === "string" ? data.secChWow64 : null,
          secChFormFactors: typeof data.secChFormFactors === "string" ? data.secChFormFactors : null,
          acceptLanguage: typeof data.acceptLanguage === "string" ? data.acceptLanguage : null,
          secFetchDest: typeof data.secFetchDest === "string" ? data.secFetchDest : null
        });
      })
      .catch(function() {
        clearTimeout(timer);
        resolve({ ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null });
      });
  });
}

function collectWorkerRealmAsync(echoUrl, done) {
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

  var temporalTz = null;
  var temporalOffset = null;
  try {
    var temporalNow = self.Temporal && self.Temporal.Now;
    if (temporalNow && typeof temporalNow.timeZoneId === "function") {
      temporalTz = String(temporalNow.timeZoneId() || "") || null;
    }
    if (temporalNow && typeof temporalNow.zonedDateTimeISO === "function") {
      var zdt = temporalNow.zonedDateTimeISO();
      var offStr = String((zdt && zdt.offset) || "");
      if (offStr === "Z") {
        temporalOffset = 0;
      } else {
        var m = /^([+-])(\\d{2}):(\\d{2})/.exec(offStr);
        if (m) {
          var sign = m[1] === "-" ? -1 : 1;
          temporalOffset = sign * (Number(m[2]) * 60 + Number(m[3]));
        }
      }
    }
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
    oscpu: typeof nav.oscpu === "string" ? nav.oscpu : null,
    hardwareConcurrency: typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : null,
    deviceMemory: typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
    languages: Array.isArray(nav.languages) ? Array.prototype.slice.call(nav.languages).map(String) : [],
    language: typeof nav.language === "string" ? nav.language : null,
    timezone: tz,
    timezoneOffsetMinutes: offset,
    temporalTimeZone: temporalTz,
    temporalOffsetMinutes: temporalOffset,
    screen: null,
    locale: locale,
    webgl: webgl,
    webdriver: typeof nav.webdriver === "boolean" ? nav.webdriver : null,
    hasWebdriverProp: "webdriver" in nav,
    userAgentData: null,
    httpEcho: null,
    workerIntegrity: collectWorkerIntegrity()
  };

  var echoPromise = collectWorkerHttpEcho(echoUrl);
  var uaData = nav.userAgentData;
  var uaPromise = new Promise(function(resolve) {
    if (!uaData) {
      resolve(null);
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
      wow64: null,
      formFactors: [],
      allHighEntropyEmpty: false
    };

    if (typeof uaData.getHighEntropyValues !== "function") {
      resolve(uaSnap);
      return;
    }

    var finished = false;
    var finish = function() {
      if (finished) return;
      finished = true;
      clearTimeout(heTimer);
      resolve(uaSnap);
    };

    var heTimer = setTimeout(finish, 1500);

    try {
      uaData.getHighEntropyValues([
        "architecture",
        "bitness",
        "model",
        "platformVersion",
        "fullVersionList",
        "wow64",
        "formFactors"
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
          uaSnap.wow64 = typeof high.wow64 === "boolean" ? high.wow64 : null;
          uaSnap.formFactors = Array.isArray(high.formFactors) ? high.formFactors.map(String) : [];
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
  });

  Promise.all([uaPromise, echoPromise]).then(function(res) {
    base.userAgentData = res[0];
    base.httpEcho = res[1];
    done(base);
  });
}

if (typeof self.onconnect !== "undefined" && typeof self.postMessage !== "function") {
  self.onconnect = function(e) {
    var port = e.ports[0];
    var started = false;
    port.onmessage = function(me) {
      if (started) return;
      started = true;
      var url = me && me.data && me.data.echoUrl ? me.data.echoUrl : null;
      collectWorkerRealmAsync(url, function(result) {
        port.postMessage(result);
      });
    };
    port.start();
  };
} else if (typeof self.postMessage === "function") {
  self.onmessage = function(me) {
    var data = me && me.data ? me.data : {};
    var url = data.echoUrl || null;
    var nestedScript = data.nestedScript || null;
    var runNested = function(cb) {
      if (!nestedScript || typeof Worker !== "function" || typeof Blob !== "function") {
        cb(null);
        return;
      }
      var nUrl = null;
      var nw = null;
      var doneNested = false;
      var finishN = function(val) {
        if (doneNested) return;
        doneNested = true;
        clearTimeout(nt);
        try { if (nw) nw.terminate(); } catch (e) {}
        try { if (nUrl) URL.revokeObjectURL(nUrl); } catch (e) {}
        cb(val);
      };
      var nt = setTimeout(function() {
        finishN({ supported: false, error: "Таймаут NestedWorker (2500 мс)." });
      }, 2500);
      try {
        nUrl = URL.createObjectURL(new Blob([nestedScript], { type: "application/javascript" }));
        nw = new Worker(nUrl);
        nw.onmessage = function(ev) {
          var payload = ev && ev.data && ev.data.main ? ev.data.main : ev.data;
          finishN(payload);
        };
        nw.onerror = function(ev) {
          finishN({ supported: false, error: (ev && ev.message) || "Помилка NestedWorker." });
        };
        nw.postMessage({ echoUrl: url });
      } catch (e) {
        finishN({ supported: false, error: String(e) });
      }
    };

    if (nestedScript) {
      var gotMain = null;
      var gotNested = undefined;
      var tryPost = function() {
        if (gotMain && gotNested !== undefined) {
          self.postMessage({ main: gotMain, nested: gotNested });
        }
      };
      collectWorkerRealmAsync(url, function(res) { gotMain = res; tryPost(); });
      runNested(function(nRes) { gotNested = nRes; tryPost(); });
    } else {
      collectWorkerRealmAsync(url, function(result) {
        self.postMessage(result);
      });
    }
  };
}
`;

async function collectWorkerRealmSnapshot(): Promise<{
  worker: RealmSnapshot;
  nestedWorker?: RealmSnapshot;
}> {
  if (typeof Worker === "undefined") {
    return { worker: emptyRealmSnapshot("Web Worker не підтримується.") };
  }

  let blobUrl: string | null = null;
  let worker: Worker | null = null;

  try {
    const blob = new Blob([WORKER_SCRIPT], { type: "application/javascript" });
    blobUrl = URL.createObjectURL(blob);
    worker = new Worker(blobUrl);

    return await new Promise<{ worker: RealmSnapshot; nestedWorker?: RealmSnapshot }>((resolve) => {
      const timer = setTimeout(() => {
        resolve({ worker: emptyRealmSnapshot("Таймаут Web Worker (4000 мс).") });
      }, 4000);

      if (!worker) {
        clearTimeout(timer);
        resolve({ worker: emptyRealmSnapshot("Worker не ініціалізовано.") });
        return;
      }

      worker.onmessage = (event) => {
        clearTimeout(timer);
        const raw = event.data as
          | { main?: RealmSnapshot; nested?: RealmSnapshot | null }
          | RealmSnapshot
          | null;
        if (raw && typeof raw === "object" && "main" in raw && raw.main) {
          resolve({
            worker: raw.main,
            nestedWorker: raw.nested ?? undefined,
          });
          return;
        }
        resolve({
          worker:
            (raw as RealmSnapshot | null) ??
            emptyRealmSnapshot("Порожня відповідь Worker."),
        });
      };

      worker.onerror = (event) => {
        clearTimeout(timer);
        resolve({
          worker: emptyRealmSnapshot(
            event.message || "Помилка виконання Web Worker.",
          ),
        });
      };

      worker.postMessage({
        echoUrl:
          typeof window !== "undefined"
            ? `${window.location.origin}/api/network/worker-echo`
            : null,
        nestedScript: WORKER_SCRIPT,
      });
    });
  } catch (error) {
    return {
      worker: emptyRealmSnapshot(
        error instanceof Error
          ? `Web Worker заблоковано: ${error.message}`
          : "Web Worker заблоковано.",
      ),
    };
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

async function collectModuleWorkerRealmSnapshot(): Promise<RealmSnapshot> {
  if (typeof Worker === "undefined") {
    return emptyRealmSnapshot("Module Worker не підтримується.");
  }

  let blobUrl: string | null = null;
  let worker: Worker | null = null;
  try {
    const blob = new Blob([WORKER_SCRIPT], { type: "text/javascript" });
    blobUrl = URL.createObjectURL(blob);
    worker = new Worker(blobUrl, { type: "module" });

    return await new Promise<RealmSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        resolve(emptyRealmSnapshot("Таймаут Module Worker (2500 мс)."));
      }, 2500);

      worker!.onmessage = (event) => {
        clearTimeout(timer);
        resolve(
          (event.data as RealmSnapshot | null) ??
            emptyRealmSnapshot("Порожня відповідь Module Worker."),
        );
      };
      worker!.onerror = (event) => {
        clearTimeout(timer);
        resolve(emptyRealmSnapshot(event.message || "Помилка виконання Module Worker."));
      };
      worker!.postMessage({
        echoUrl:
          typeof window !== "undefined"
            ? `${window.location.origin}/api/network/worker-echo`
            : null,
      });
    });
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error ? `Module Worker недоступний: ${error.message}` : "Module Worker недоступний.",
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
      port.postMessage({
        echoUrl:
          typeof window !== "undefined"
            ? `${window.location.origin}/api/network/worker-echo`
            : null,
      });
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
  } catch (error) {
    return error instanceof TypeError;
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

function checkReflectOwnKeys(fn: unknown, isConstructor = false): boolean | null {
  if (typeof fn !== "function" || typeof Reflect === "undefined") {
    return null;
  }
  try {
    const keys = Reflect.ownKeys(fn).map(String).sort().join(",");
    return keys === (isConstructor ? "length,name,prototype" : "length,name");
  } catch {
    return null;
  }
}

function checkNewInstanceThrows(
  fn: unknown,
  isConstructor = false,
): boolean | null {
  if (typeof fn !== "function" || isConstructor) return null;
  try {
    void new (fn as new () => unknown)();
    return false;
  } catch (error) {
    return error instanceof TypeError;
  }
}

function checkClassExtendsThrows(
  fn: unknown,
  isConstructor = false,
): boolean | null {
  if (typeof fn !== "function" || isConstructor) return null;
  try {
    class Fake extends (fn as new () => object) {}
    void Fake;
    return false;
  } catch (error) {
    return error instanceof TypeError;
  }
}

function checkNullProtoToStringThrows(fn: unknown): boolean | null {
  if (typeof fn !== "function") return null;
  let origProto: object | null = null;
  try {
    if (!Object.isExtensible(fn)) return null;
    origProto = Object.getPrototypeOf(fn);
  } catch {
    return null;
  }
  try {
    Object.setPrototypeOf(fn, null);
    (fn as { toString: () => string }).toString();
    return false;
  } catch (error) {
    return error instanceof TypeError;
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

function checkStrictArgsCaller(fn: unknown): boolean | null {
  if (typeof fn !== "function") return null;
  try {
    if (
      Object.getOwnPropertyDescriptor(fn, "arguments") !== undefined ||
      Object.getOwnPropertyDescriptor(fn, "caller") !== undefined ||
      (typeof Reflect !== "undefined" &&
        (Reflect.getOwnPropertyDescriptor(fn, "arguments") !== undefined ||
          Reflect.getOwnPropertyDescriptor(fn, "caller") !== undefined))
    ) {
      return false;
    }
  } catch {
    return null;
  }
  try {
    const f = fn as { arguments?: unknown; caller?: unknown };
    void f.arguments;
    void f.caller;
    return false;
  } catch (error) {
    return error instanceof TypeError;
  }
}

async function inspectNativeCallable(
  fn: (...args: unknown[]) => unknown,
  expectedName: string,
  expectedLength: number,
  checkReceiver: boolean,
  cleanFnToString: ((this: unknown) => string) | null,
  issues: string[],
  isConstructor = false,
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

  const hasOwnPrototypeRaw = Object.prototype.hasOwnProperty.call(fn, "prototype");
  const hasOwnPrototype = isConstructor ? false : hasOwnPrototypeRaw;
  if (hasOwnPrototype) {
    issues.push("Має власний prototype (ознака звичайної JS-функції)");
  } else if (isConstructor && !hasOwnPrototypeRaw) {
    issues.push("Конструктор втратив власний prototype");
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

  const checkMetaDesc = (propName: "name" | "length"): boolean | null => {
    try {
      const d = Object.getOwnPropertyDescriptor(fn, propName);
      if (!d) return false;
      return d.configurable === true && d.writable === false && d.enumerable === false;
    } catch {
      return null;
    }
  };
  const nameDescriptorValid = checkMetaDesc("name");
  if (nameDescriptorValid === false) {
    issues.push("Нетиповий дескриптор fn.name (очікувалось configurable,!writable,!enumerable)");
  }
  const lengthDescriptorValid = checkMetaDesc("length");
  if (lengthDescriptorValid === false) {
    issues.push("Нетиповий дескриптор fn.length (очікувалось configurable,!writable,!enumerable)");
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

  const reflectOwnKeysValid = checkReflectOwnKeys(fn, isConstructor);
  if (reflectOwnKeysValid === false) {
    issues.push(
      isConstructor
        ? "Reflect.ownKeys(fn) відрізняється від [length, name, prototype]"
        : "Reflect.ownKeys(fn) відрізняється від [length, name]",
    );
  }

  const newInstanceThrowsTypeError = checkNewInstanceThrows(fn, isConstructor);
  if (newInstanceThrowsTypeError === false) {
    issues.push("new fn() не викинув TypeError (ознака JS-конструктора замість нативного API)");
  }

  const classExtendsThrowsTypeError = checkClassExtendsThrows(fn, isConstructor);
  if (classExtendsThrowsTypeError === false) {
    issues.push("class extends fn не викинув TypeError");
  }

  const nullProtoToStringThrows = checkNullProtoToStringThrows(fn);
  if (nullProtoToStringThrows === false) {
    issues.push("Object.setPrototypeOf(fn, null).toString() не викинув TypeError");
  }

  const strictArgsCallerThrows = checkStrictArgsCaller(fn);
  if (strictArgsCallerThrows === false) {
    issues.push("fn.arguments / fn.caller доступні без TypeError (sloppy-mode обгортка)");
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
    nameDescriptorValid,
    lengthDescriptorValid,
    illegalReceiverThrowsTypeError: receiverRes.throwsTypeError,
    cyclicProtoCaught,
    objectCreateToStringThrows: objectCreateRes.throwsTypeError,
    objectCreateToStringV8FrameOk: objectCreateRes.v8FrameOk,
    reflectOwnKeysValid,
    newInstanceThrowsTypeError,
    classExtendsThrowsTypeError,
    nullProtoToStringThrows,
    strictArgsCallerThrows,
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
      newInstanceThrowsTypeError: null,
      classExtendsThrowsTypeError: null,
      nullProtoToStringThrows: null,
      strictArgsCallerThrows: null,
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
  isConstructor = false,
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
      newInstanceThrowsTypeError: null,
      classExtendsThrowsTypeError: null,
      nullProtoToStringThrows: null,
      strictArgsCallerThrows: null,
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
    isConstructor,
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

async function collectServiceWorkerRealmSnapshot(): Promise<RealmSnapshot> {
  if (typeof window === "undefined" || !window.isSecureContext) {
    return emptyRealmSnapshot("ServiceWorker доступний лише в Secure Context (HTTPS/localhost).");
  }
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    return emptyRealmSnapshot("ServiceWorker не підтримується в цьому браузері.");
  }

  let reg: ServiceWorkerRegistration | null = null;
  try {
    reg = await Promise.race([
      navigator.serviceWorker.register("/sw-probe.js", {
        scope: "/sw-probe-scope/",
        updateViaCache: "none",
      }),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 3000)),
    ]);
    if (!reg) {
      return emptyRealmSnapshot("Таймаут реєстрації ServiceWorker (3000 мс).");
    }

    const sw = reg.active ?? reg.waiting ?? reg.installing;
    if (!sw) {
      return emptyRealmSnapshot("ServiceWorker не перейшов у робочий стан.");
    }

    if (
      sw.state === "parsed" ||
      sw.state === "installing" ||
      sw.state === "installed" ||
      sw.state === "activating"
    ) {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 2000);
        const onState = () => {
          if (sw.state === "activated" || sw.state === "redundant") {
            clearTimeout(timer);
            sw.removeEventListener("statechange", onState);
            resolve();
          }
        };
        sw.addEventListener("statechange", onState);
      });
    }

    const activeSw = reg.active ?? reg.waiting ?? sw;
    if (activeSw.state === "redundant") {
      return emptyRealmSnapshot("ServiceWorker став redundant.");
    }

    return await new Promise<RealmSnapshot>((resolve) => {
      const channel = new MessageChannel();
      const timer = setTimeout(() => {
        channel.port1.close();
        resolve(emptyRealmSnapshot("Таймаут відповіді ServiceWorker (3000 мс)."));
      }, 3000);

      channel.port1.onmessage = (event) => {
        clearTimeout(timer);
        channel.port1.close();
        resolve(
          (event.data as RealmSnapshot) ??
            emptyRealmSnapshot("Порожня відповідь ServiceWorker."),
        );
      };

      activeSw.postMessage({ type: "probe" }, [channel.port2]);
    });
  } catch (error) {
    return emptyRealmSnapshot(
      error instanceof Error
        ? `ServiceWorker недоступний: ${error.message}`
        : "ServiceWorker недоступний.",
    );
  } finally {
    try {
      await reg?.unregister();
    } catch {
      // ignore
    }
  }
}

async function collectWorkerUaDataSnapshot(
  nav: NavigatorWithExtra | null,
): Promise<WorkerUaDataSnapshot | null> {
  const uaData = nav?.userAgentData;
  if (!uaData) return null;

  const mapBrands = (list: Array<{ brand: string; version: string }> | undefined) =>
    Array.isArray(list)
      ? list.map((b) => ({ brand: String(b.brand), version: String(b.version) }))
      : [];

  const snap: WorkerUaDataSnapshot = {
    supported: true,
    brands: mapBrands(uaData.brands),
    mobile: typeof uaData.mobile === "boolean" ? uaData.mobile : null,
    platform: typeof uaData.platform === "string" ? uaData.platform : null,
    platformVersion: null,
    architecture: null,
    bitness: null,
    model: null,
    uaFullVersion: null,
    fullVersionList: [],
    wow64: null,
    formFactors: [],
    allHighEntropyEmpty: false,
  };

  if (typeof uaData.getHighEntropyValues !== "function") {
    return snap;
  }

  try {
    const high = await Promise.race([
      uaData.getHighEntropyValues([
        "architecture",
        "bitness",
        "model",
        "platformVersion",
        "fullVersionList",
        "wow64",
        "formFactors",
      ]),
      new Promise<null>((resolve) => setTimeout(() => resolve(null), 1500)),
    ]);
    if (high && typeof high === "object") {
      if (Array.isArray(high.brands)) snap.brands = mapBrands(high.brands);
      if (typeof high.platform === "string") snap.platform = high.platform;
      snap.platformVersion =
        typeof high.platformVersion === "string" ? high.platformVersion : null;
      snap.architecture =
        typeof high.architecture === "string" ? high.architecture : null;
      snap.bitness = typeof high.bitness === "string" ? high.bitness : null;
      snap.model = typeof high.model === "string" ? high.model : null;
      snap.uaFullVersion =
        typeof high.uaFullVersion === "string" ? high.uaFullVersion : null;
      snap.fullVersionList = mapBrands(high.fullVersionList);
      snap.wow64 = typeof high.wow64 === "boolean" ? high.wow64 : null;
      snap.formFactors = Array.isArray(high.formFactors)
        ? high.formFactors.map(String)
        : [];
      snap.allHighEntropyEmpty =
        snap.architecture === "" &&
        snap.model === "" &&
        snap.platformVersion === "" &&
        snap.bitness === "" &&
        snap.fullVersionList.length === 0;
    }
  } catch {
    // keep base snap
  }
  return snap;
}

async function collectPrototypeTamper(
  iframeFnToString: ((this: unknown) => string) | null,
  behemothFnToString: ((this: unknown) => string) | null,
  srcdocSharesRealm: boolean | null,
): Promise<PrototypeTamperPayload> {
  const fnToString = Function.prototype.toString;
  const selfStr = safeFnToString(fnToString, fnToString);
  const fnToStringCyclicOk = checkCyclicProto(fnToString) !== false;
  const fnToStringObjCreate = checkObjectCreateToString(fnToString);
  const fnToStringHealthy =
    NATIVE_FN_REGEX.test(selfStr) &&
    fnToString.name === "toString" &&
    fnToString.length === 0 &&
    !Object.prototype.hasOwnProperty.call(fnToString, "toString") &&
    !Object.prototype.hasOwnProperty.call(fnToString, "prototype") &&
    fnToStringCyclicOk &&
    fnToStringObjCreate.throwsTypeError !== false &&
    fnToStringObjCreate.v8FrameOk !== false;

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
  const navigatorOwnSymbolsCount =
    typeof navigator !== "undefined" ? Object.getOwnPropertySymbols(navigator).length : 0;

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
    "appVersion",
    "productSub",
  ];
  if (navProto) {
    for (const optProp of ["oscpu", "buildID"]) {
      if (Object.getOwnPropertyDescriptor(navProto, optProp)) {
        navGetters.push(optProp);
      }
    }
    if (typeof (navProto as { sendBeacon?: unknown }).sendBeacon === "function") {
      tasks.push(
        inspectMethod(
          "Navigator.prototype",
          typeof navigator !== "undefined" ? navigator : null,
          navProto,
          "sendBeacon",
          1,
          cleanFnToString,
        ),
      );
    }
  }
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
  const screenGetters = [
    "width",
    "height",
    "availWidth",
    "availHeight",
    "colorDepth",
    "pixelDepth",
  ];
  if (screenProto) {
    for (const optScreenProp of ["availLeft", "availTop"]) {
      if (Object.getOwnPropertyDescriptor(screenProto, optScreenProp)) {
        screenGetters.push(optScreenProp);
      }
    }
  }
  for (const prop of screenGetters) {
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

  // Element.prototype geometry getters
  if (typeof Element !== "undefined" && Element.prototype) {
    for (const prop of ["clientWidth", "clientHeight", "scrollWidth", "scrollHeight"]) {
      if (Object.getOwnPropertyDescriptor(Element.prototype, prop)) {
        tasks.push(
          inspectGetter(
            "Element.prototype",
            divEl,
            Element.prototype,
            prop,
            cleanFnToString,
          ),
        );
      }
    }
  }

  // DOMRectReadOnly.prototype getters
  if (typeof DOMRectReadOnly !== "undefined" && DOMRectReadOnly.prototype) {
    for (const prop of ["x", "y", "width", "height", "top", "right", "bottom", "left"]) {
      if (Object.getOwnPropertyDescriptor(DOMRectReadOnly.prototype, prop)) {
        tasks.push(
          inspectGetter(
            "DOMRectReadOnly.prototype",
            null,
            DOMRectReadOnly.prototype,
            prop,
            cleanFnToString,
          ),
        );
      }
    }
  }

  // FontFace.prototype
  if (typeof FontFace !== "undefined" && FontFace.prototype) {
    for (const prop of ["family", "status"]) {
      if (Object.getOwnPropertyDescriptor(FontFace.prototype, prop)) {
        tasks.push(
          inspectGetter(
            "FontFace.prototype",
            null,
            FontFace.prototype,
            prop,
            cleanFnToString,
          ),
        );
      }
    }
    if (typeof FontFace.prototype.load === "function") {
      tasks.push(
        inspectMethod(
          "FontFace.prototype",
          null,
          FontFace.prototype,
          "load",
          0,
          cleanFnToString,
        ),
      );
    }
  }

  // CSSStyleDeclaration & CSS2Properties (Gecko)
  if (
    typeof CSSStyleDeclaration !== "undefined" &&
    CSSStyleDeclaration.prototype &&
    typeof CSSStyleDeclaration.prototype.setProperty === "function"
  ) {
    tasks.push(
      inspectMethod(
        "CSSStyleDeclaration.prototype",
        null,
        CSSStyleDeclaration.prototype,
        "setProperty",
        2,
        cleanFnToString,
      ),
    );
  }
  const css2Proto = (globalThis as unknown as { CSS2Properties?: { prototype?: { setProperty?: unknown } } }).CSS2Properties?.prototype;
  if (css2Proto && typeof css2Proto.setProperty === "function") {
    tasks.push(
      inspectMethod(
        "CSS2Properties.prototype",
        null,
        css2Proto as object,
        "setProperty",
        2,
        cleanFnToString,
      ),
    );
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
        "toBlob",
        1,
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
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "isPointInStroke",
        2,
        cleanFnToString,
      ),
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "isPointInPath",
        2,
        cleanFnToString,
      ),
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "fillText",
        3,
        cleanFnToString,
      ),
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "strokeText",
        3,
        cleanFnToString,
      ),
      inspectMethod(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "getLineDash",
        0,
        cleanFnToString,
      ),
      inspectGetter(
        "CanvasRenderingContext2D.prototype",
        null,
        CanvasRenderingContext2D.prototype,
        "font",
        cleanFnToString,
      ),
    );
  }

  if (
    typeof OffscreenCanvasRenderingContext2D !== "undefined" &&
    OffscreenCanvasRenderingContext2D.prototype
  ) {
    const octxProto = OffscreenCanvasRenderingContext2D.prototype;
    for (const [mName, mLen] of [
      ["getImageData", 4],
      ["measureText", 1],
      ["isPointInPath", 2],
      ["isPointInStroke", 2],
    ] as const) {
      if (typeof (octxProto as unknown as Record<string, unknown>)[mName] === "function") {
        tasks.push(
          inspectMethod(
            "OffscreenCanvasRenderingContext2D.prototype",
            null,
            octxProto,
            mName,
            mLen,
            cleanFnToString,
          ),
        );
      }
    }
    if (Object.getOwnPropertyDescriptor(octxProto, "font")) {
      tasks.push(
        inspectGetter(
          "OffscreenCanvasRenderingContext2D.prototype",
          null,
          octxProto,
          "font",
          cleanFnToString,
        ),
      );
    }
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
      inspectMethod(
        "WebGLRenderingContext.prototype",
        null,
        WebGLRenderingContext.prototype,
        "readPixels",
        7,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGLRenderingContext.prototype",
        null,
        WebGLRenderingContext.prototype,
        "bufferData",
        3,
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
      inspectMethod(
        "WebGL2RenderingContext.prototype",
        null,
        WebGL2RenderingContext.prototype,
        "getExtension",
        1,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGL2RenderingContext.prototype",
        null,
        WebGL2RenderingContext.prototype,
        "getSupportedExtensions",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGL2RenderingContext.prototype",
        null,
        WebGL2RenderingContext.prototype,
        "readPixels",
        7,
        cleanFnToString,
      ),
      inspectMethod(
        "WebGL2RenderingContext.prototype",
        null,
        WebGL2RenderingContext.prototype,
        "bufferData",
        3,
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
      inspectMethod(
        "OffscreenCanvas.prototype",
        null,
        OffscreenCanvas.prototype,
        "convertToBlob",
        0,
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

  if (typeof Range !== "undefined" && Range.prototype) {
    tasks.push(
      inspectMethod(
        "Range.prototype",
        null,
        Range.prototype,
        "getBoundingClientRect",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "Range.prototype",
        null,
        Range.prototype,
        "getClientRects",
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
      inspectMethod(
        "AnalyserNode.prototype",
        null,
        AnalyserNode.prototype,
        "getByteFrequencyData",
        1,
        cleanFnToString,
      ),
    );
  }

  if (
    typeof BiquadFilterNode !== "undefined" &&
    BiquadFilterNode.prototype &&
    typeof BiquadFilterNode.prototype.getFrequencyResponse === "function"
  ) {
    tasks.push(
      inspectMethod(
        "BiquadFilterNode.prototype",
        null,
        BiquadFilterNode.prototype,
        "getFrequencyResponse",
        3,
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
      "Date.prototype",
      null,
      Date.prototype,
      "toString",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "toTimeString",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "toDateString",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "toLocaleString",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "toLocaleDateString",
      0,
      cleanFnToString,
    ),
    inspectMethod(
      "Date.prototype",
      null,
      Date.prototype,
      "toLocaleTimeString",
      0,
      cleanFnToString,
    ),
    inspectGetter(
      "Intl.DateTimeFormat.prototype",
      null,
      Intl.DateTimeFormat.prototype,
      "format",
      cleanFnToString,
    ),
    inspectMethod(
      "Intl.DateTimeFormat.prototype",
      null,
      Intl.DateTimeFormat.prototype,
      "formatToParts",
      1,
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
    inspectMethod(
      "Intl.NumberFormat.prototype",
      null,
      Intl.NumberFormat.prototype,
      "resolvedOptions",
      0,
      cleanFnToString,
    ),
  );
  if (typeof Intl.RelativeTimeFormat !== "undefined" && Intl.RelativeTimeFormat.prototype) {
    tasks.push(
      inspectMethod(
        "Intl.RelativeTimeFormat.prototype",
        null,
        Intl.RelativeTimeFormat.prototype,
        "resolvedOptions",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof RTCPeerConnection !== "undefined") {
    tasks.push(
      inspectMethod(
        "RTCPeerConnection.prototype",
        null,
        RTCPeerConnection.prototype,
        "createOffer",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "RTCPeerConnection.prototype",
        null,
        RTCPeerConnection.prototype,
        "setLocalDescription",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof MediaDevices !== "undefined") {
    tasks.push(
      inspectMethod(
        "MediaDevices.prototype",
        typeof navigator !== "undefined" ? navigator.mediaDevices : null,
        MediaDevices.prototype,
        "enumerateDevices",
        0,
        cleanFnToString,
      ),
    );
  }

  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    tasks.push(
      inspectMethod(
        "window",
        window,
        window,
        "matchMedia",
        1,
        cleanFnToString,
      ),
    );
  }

  const uaDataCtor = (globalThis as unknown as { NavigatorUAData?: { prototype?: object } })
    .NavigatorUAData;
  if (uaDataCtor?.prototype) {
    tasks.push(
      inspectMethod(
        "NavigatorUAData.prototype",
        (navigator as NavigatorWithExtra).userAgentData ?? null,
        uaDataCtor.prototype,
        "getHighEntropyValues",
        1,
        cleanFnToString,
      ),
    );
  }

  if (typeof SVGTextContentElement !== "undefined") {
    tasks.push(
      inspectMethod(
        "SVGTextContentElement.prototype",
        null,
        SVGTextContentElement.prototype,
        "getComputedTextLength",
        0,
        cleanFnToString,
      ),
      inspectMethod(
        "SVGTextContentElement.prototype",
        null,
        SVGTextContentElement.prototype,
        "getExtentOfChar",
        1,
        cleanFnToString,
      ),
      inspectMethod(
        "SVGTextContentElement.prototype",
        null,
        SVGTextContentElement.prototype,
        "getSubStringLength",
        2,
        cleanFnToString,
      ),
    );
  }

  if (typeof TextMetrics !== "undefined" && TextMetrics.prototype) {
    for (const prop of ["width", "actualBoundingBoxAscent", "actualBoundingBoxDescent"]) {
      if (Object.getOwnPropertyDescriptor(TextMetrics.prototype, prop)) {
        tasks.push(
          inspectGetter(
            "TextMetrics.prototype",
            null,
            TextMetrics.prototype,
            prop,
            cleanFnToString,
          ),
        );
      }
    }
  }

  if (
    typeof StorageManager !== "undefined" &&
    StorageManager.prototype &&
    typeof StorageManager.prototype.estimate === "function"
  ) {
    tasks.push(
      inspectMethod(
        "StorageManager.prototype",
        typeof navigator !== "undefined" ? (navigator.storage as unknown as object) : null,
        StorageManager.prototype,
        "estimate",
        0,
        cleanFnToString,
      ),
    );
  }

  if (
    typeof IntersectionObserverEntry !== "undefined" &&
    IntersectionObserverEntry.prototype
  ) {
    for (const prop of ["boundingClientRect", "intersectionRect"]) {
      if (Object.getOwnPropertyDescriptor(IntersectionObserverEntry.prototype, prop)) {
        tasks.push(
          inspectGetter(
            "IntersectionObserverEntry.prototype",
            null,
            IntersectionObserverEntry.prototype,
            prop,
            cleanFnToString,
          ),
        );
      }
    }
  }

  if (typeof SVGGraphicsElement !== "undefined") {
    tasks.push(
      inspectMethod(
        "SVGGraphicsElement.prototype",
        null,
        SVGGraphicsElement.prototype,
        "getBBox",
        0,
        cleanFnToString,
      ),
    );
  }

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

  const temporalGlobal = (globalThis as unknown as { Temporal?: TemporalLike }).Temporal;
  if (temporalGlobal?.Now) {
    if (typeof temporalGlobal.Now.timeZoneId === "function") {
      tasks.push(
        inspectMethod(
          "Temporal.Now",
          temporalGlobal.Now,
          temporalGlobal.Now,
          "timeZoneId",
          0,
          cleanFnToString,
          false,
        ),
      );
    }
    if (typeof temporalGlobal.Now.zonedDateTimeISO === "function") {
      tasks.push(
        inspectMethod(
          "Temporal.Now",
          temporalGlobal.Now,
          temporalGlobal.Now,
          "zonedDateTimeISO",
          0,
          cleanFnToString,
          false,
        ),
      );
    }
  }

  if (typeof window !== "undefined") {
    if (typeof Worker !== "undefined") {
      tasks.push(inspectMethod("window", window, window, "Worker", 1, cleanFnToString, false, true));
    }
    if (typeof SharedWorker !== "undefined") {
      tasks.push(inspectMethod("window", window, window, "SharedWorker", 1, cleanFnToString, false, true));
    }
  }

  const gpuCtor = (globalThis as unknown as { GPU?: { prototype?: object }; GPUAdapter?: { prototype?: object } });
  if (gpuCtor.GPU?.prototype) {
    tasks.push(
      inspectMethod(
        "GPU.prototype",
        null,
        gpuCtor.GPU.prototype,
        "requestAdapter",
        0,
        cleanFnToString,
      ),
    );
  }
  if (gpuCtor.GPUAdapter?.prototype) {
    tasks.push(
      inspectMethod(
        "GPUAdapter.prototype",
        null,
        gpuCtor.GPUAdapter.prototype,
        "requestDevice",
        0,
        cleanFnToString,
      ),
    );
  }
  if (typeof PointerEvent !== "undefined" && PointerEvent.prototype) {
    tasks.push(
      inspectMethod(
        "PointerEvent.prototype",
        null,
        PointerEvent.prototype,
        "getCoalescedEvents",
        0,
        cleanFnToString,
      ),
    );
  }
  if (typeof HTMLCanvasElement !== "undefined") {
    tasks.push(
      inspectMethod(
        "HTMLCanvasElement.prototype",
        canvasEl,
        HTMLCanvasElement.prototype,
        "transferControlToOffscreen",
        0,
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
        "getShaderPrecisionFormat",
        2,
        cleanFnToString,
      ),
    );
  }

  const videoDec = (globalThis as unknown as { VideoDecoder?: Record<string, unknown> }).VideoDecoder;
  if (videoDec && typeof videoDec.isConfigSupported === "function") {
    tasks.push(
      inspectMethod(
        "VideoDecoder",
        null,
        videoDec,
        "isConfigSupported",
        1,
        cleanFnToString,
        false,
      ),
    );
  }
  const videoEnc = (globalThis as unknown as { VideoEncoder?: Record<string, unknown> }).VideoEncoder;
  if (videoEnc && typeof videoEnc.isConfigSupported === "function") {
    tasks.push(
      inspectMethod(
        "VideoEncoder",
        null,
        videoEnc,
        "isConfigSupported",
        1,
        cleanFnToString,
        false,
      ),
    );
  }
  if (gpuCtor.GPU?.prototype && typeof (gpuCtor.GPU.prototype as { getPreferredCanvasFormat?: unknown }).getPreferredCanvasFormat === "function") {
    tasks.push(
      inspectMethod(
        "GPU.prototype",
        null,
        gpuCtor.GPU.prototype,
        "getPreferredCanvasFormat",
        0,
        cleanFnToString,
      ),
    );
  }
  const ffsProto =
    (globalThis as unknown as { FontFaceSet?: { prototype?: object } }).FontFaceSet?.prototype ??
    (typeof document !== "undefined" && document.fonts ? Object.getPrototypeOf(document.fonts) : null);
  if (ffsProto && typeof (ffsProto as { check?: unknown }).check === "function") {
    tasks.push(
      inspectMethod(
        "FontFaceSet.prototype",
        typeof document !== "undefined" && document.fonts ? (document.fonts as unknown as object) : null,
        ffsProto,
        "check",
        1,
        cleanFnToString,
      ),
    );
  }

  const entries = await Promise.all(tasks);

  return {
    fnToStringHealthy,
    fnToStringCrossRealmMatch,
    behemothToStringMatch,
    srcdocSharesRealm,
    navigatorOwnProps,
    navigatorOwnSymbolsCount,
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
            "wow64",
            "formFactors",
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
      wow64: typeof high.wow64 === "boolean" ? high.wow64 : null,
      formFactors: Array.isArray(high.formFactors)
        ? high.formFactors.map(String)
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
  let temporalTimeZone: string | null = null;
  let temporalOffsetMinutes: number | null = null;
  try {
    const temporalObj = (globalThis as unknown as { Temporal?: TemporalLike }).Temporal;
    if (temporalObj?.Now?.timeZoneId) {
      temporalTimeZone = String(temporalObj.Now.timeZoneId() ?? "") || null;
    }
    if (temporalObj?.Now?.zonedDateTimeISO) {
      temporalOffsetMinutes = parseTemporalOffsetMinutes(
        temporalObj.Now.zonedDateTimeISO()?.offset,
      );
    }
  } catch {
    temporalTimeZone = null;
    temporalOffsetMinutes = null;
  }

  try {
    const opts = new Intl.DateTimeFormat().resolvedOptions();
    return {
      locale: opts.locale ?? null,
      timeZone: opts.timeZone ?? null,
      temporalTimeZone,
      temporalOffsetMinutes,
      calendar: opts.calendar ?? null,
      numberingSystem: opts.numberingSystem ?? null,
    };
  } catch {
    return {
      locale: null,
      timeZone: null,
      temporalTimeZone,
      temporalOffsetMinutes,
      calendar: null,
      numberingSystem: null,
    };
  }
}

function collectNavigatorIdentity(): NavigatorIdentityInfo {
  const nav = (
    typeof navigator !== "undefined" ? navigator : {}
  ) as NavigatorWithExtra & {
    connection?: unknown;
    globalPrivacyControl?: boolean;
  };
  let hasWebkitAppRegion = false;
  let hasMozFocusRing = false;
  try {
    if (typeof CSS !== "undefined" && typeof CSS.supports === "function") {
      hasWebkitAppRegion = CSS.supports("-webkit-app-region", "drag");
      hasMozFocusRing = CSS.supports("selector(:-moz-focusring)");
    }
  } catch {
    hasWebkitAppRegion = false;
    hasMozFocusRing = false;
  }
  return {
    platform: typeof nav.platform === "string" ? nav.platform : "",
    vendor: typeof nav.vendor === "string" ? nav.vendor : "",
    productSub: typeof nav.productSub === "string" ? nav.productSub : "",
    oscpu: typeof nav.oscpu === "string" ? nav.oscpu : null,
    buildID: typeof nav.buildID === "string" ? nav.buildID : null,
    appVersion: typeof nav.appVersion === "string" ? nav.appVersion : undefined,
    hasNavigatorConnection:
      typeof navigator !== "undefined" && "connection" in navigator,
    hasWebkitAppRegion,
    hasMozFocusRing,
    globalPrivacyControl:
      typeof nav.globalPrivacyControl === "boolean"
        ? nav.globalPrivacyControl
        : null,
  };
}

function collectCrossIntl(): CrossIntlInfo {
  const readLocale = (fn: () => string | undefined): string | null => {
    try {
      return fn() ?? null;
    } catch {
      return null;
    }
  };
  return {
    dateTimeFormat: readLocale(() => new Intl.DateTimeFormat().resolvedOptions().locale),
    numberFormat: readLocale(() => new Intl.NumberFormat().resolvedOptions().locale),
    collator: readLocale(() => new Intl.Collator().resolvedOptions().locale),
    pluralRules: readLocale(() => new Intl.PluralRules().resolvedOptions().locale),
    relativeTimeFormat: readLocale(() =>
      typeof Intl.RelativeTimeFormat === "function"
        ? new Intl.RelativeTimeFormat().resolvedOptions().locale
        : undefined,
    ),
    listFormat: readLocale(() =>
      typeof Intl.ListFormat === "function"
        ? new Intl.ListFormat().resolvedOptions().locale
        : undefined,
    ),
    segmenter: readLocale(() =>
      typeof Intl.Segmenter === "function"
        ? new Intl.Segmenter().resolvedOptions().locale
        : undefined,
    ),
    durationFormat: readLocale(() => {
      const df = (Intl as unknown as { DurationFormat?: new () => { resolvedOptions: () => { locale?: string } } }).DurationFormat;
      return typeof df === "function" ? new df().resolvedOptions().locale : undefined;
    }),
  };
}

function collectIntlBuild(): IntlBuildInfo {
  let supportedTimeZonesCount: number | null = null;
  let hasEuropeKyiv: boolean | null = null;
  try {
    const fn = (Intl as unknown as { supportedValuesOf?: (key: string) => string[] }).supportedValuesOf;
    if (typeof fn === "function") {
      const zones = fn("timeZone");
      supportedTimeZonesCount = zones.length;
      hasEuropeKyiv = zones.includes("Europe/Kyiv");
    }
  } catch {
    supportedTimeZonesCount = null;
  }

  let displayNameUs: string | null = null;
  try {
    const DisplayNamesCtor = (Intl as unknown as {
      DisplayNames?: new (locales: string[], opts: { type: string }) => { of: (code: string) => string | undefined };
    }).DisplayNames;
    if (typeof DisplayNamesCtor === "function") {
      displayNameUs = new DisplayNamesCtor(["en"], { type: "region" }).of("US") ?? null;
    }
  } catch {
    displayNameUs = null;
  }

  let datePartsCount: number | null = null;
  let timeZoneNameLong: string | null = null;
  let dateToLocaleMatch: boolean | null = null;
  try {
    const sampleDate = new Date("2026-07-01T12:00:00Z");
    const parts = new Intl.DateTimeFormat("en-US", {
      dateStyle: "full",
      timeStyle: "long",
    }).formatToParts(sampleDate);
    datePartsCount = parts.length;
    timeZoneNameLong = parts.find((p) => p.type === "timeZoneName")?.value ?? null;
    const expectedLocaleStr = new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "numeric",
      day: "numeric",
      hour: "numeric",
      minute: "numeric",
      second: "numeric",
    }).format(sampleDate);
    dateToLocaleMatch = sampleDate.toLocaleString() === expectedLocaleStr;
  } catch {
    datePartsCount = null;
    dateToLocaleMatch = null;
  }

  return {
    supportedTimeZonesCount,
    hasEuropeKyiv,
    displayNameUs,
    datePartsCount,
    timeZoneNameLong,
    dateToLocaleMatch,
  };
}

export async function runLieDetectionProbes(
  onStage?: (stage: string) => void,
): Promise<LieDetectionSubmission> {
  onStage?.("Перевірка Main / Iframe / Behemoth / Workers / ServiceWorker, прототипів та Client Hints...");

  const mainSnapshot = collectMainRealmSnapshot();
  const iframeRes = collectIframeRealmSnapshot();
  const behemothRes = collectBehemothIframeSnapshot();

  let srcdocSharesRealm: boolean | null = null;
  let srcdocSnapshot: RealmSnapshot | undefined;
  let prototypes: PrototypeTamperPayload;
  try {
    const [srcdocRes, iframeUa, behemothUa, mainHttpEcho] = await Promise.all([
      collectSrcdocRealmLeak(),
      collectWorkerUaDataSnapshot(iframeRes.iframeNav),
      collectWorkerUaDataSnapshot(behemothRes.behemothNav),
      collectMainHttpEcho(),
    ]);
    srcdocSharesRealm = srcdocRes.sharesRealm;
    srcdocSnapshot = srcdocRes.snapshot;
    mainSnapshot.httpEcho = mainHttpEcho;
    if (iframeUa) iframeRes.snapshot.userAgentData = iframeUa;
    if (behemothUa) behemothRes.snapshot.userAgentData = behemothUa;
    prototypes = await collectPrototypeTamper(
      iframeRes.iframeFnToString,
      behemothRes.behemothFnToString,
      srcdocSharesRealm,
    );
  } finally {
    iframeRes.cleanup();
    behemothRes.cleanup();
  }

  const [workerPair, moduleWorkerSnapshot, sharedWorkerSnapshot, serviceWorkerSnapshot, userAgentData] =
    await Promise.all([
      collectWorkerRealmSnapshot(),
      collectModuleWorkerRealmSnapshot(),
      collectSharedWorkerRealmSnapshot(),
      collectServiceWorkerRealmSnapshot(),
      collectHighEntropyUaData(),
    ]);

  const clockOriginDriftMs =
    typeof performance !== "undefined" && typeof performance.timeOrigin === "number"
      ? Number((Date.now() - (performance.timeOrigin + performance.now())).toFixed(2))
      : null;

  return {
    realms: {
      main: mainSnapshot,
      iframe: iframeRes.snapshot,
      behemothIframe: behemothRes.snapshot,
      ...(srcdocSnapshot ? { srcdocIframe: srcdocSnapshot } : {}),
      worker: workerPair.worker,
      ...(workerPair.nestedWorker ? { nestedWorker: workerPair.nestedWorker } : {}),
      moduleWorker: moduleWorkerSnapshot,
      sharedWorker: sharedWorkerSnapshot,
      serviceWorker: serviceWorkerSnapshot,
    },
    prototypes,
    userAgentData,
    intl: collectIntlInfo(),
    intlBuild: collectIntlBuild(),
    navigatorUserAgent: navigator.userAgent ?? "",
    navigatorLanguages: Array.from(navigator.languages ?? []),
    navigatorIdentity: collectNavigatorIdentity(),
    crossIntl: collectCrossIntl(),
    clockOriginDriftMs,
    versionFeatures: detectVersionFeatures(),
  };
}
