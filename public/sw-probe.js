self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

function collectWorkerIntegrity() {
  var nav = self.navigator || {};
  var evalLen = null;
  try {
    evalLen = eval.toString().length;
  } catch {}
  var stackStyle = "other";
  try {
    var st = String(new Error("sw_probe").stack || "");
    if (/^\s+at\s/m.test(st)) stackStyle = "v8";
    else if (/@/.test(st)) stackStyle = "at_symbol";
  } catch {}
  var fnToStringNative = null;
  try {
    fnToStringNative = /\{\s*\[native code\]\s*\}/.test(
      Function.prototype.toString.call(Function.prototype.toString),
    );
  } catch {
    fnToStringNative = false;
  }
  var navUaNative = null;
  try {
    var proto =
      (typeof WorkerNavigator !== "undefined" && WorkerNavigator.prototype) ||
      Object.getPrototypeOf(nav);
    var desc = proto ? Object.getOwnPropertyDescriptor(proto, "userAgent") : null;
    if (desc) {
      navUaNative =
        typeof desc.get === "function" &&
        desc.value === undefined &&
        /\{\s*\[native code\]\s*\}/.test(Function.prototype.toString.call(desc.get));
    }
  } catch {
    navUaNative = false;
  }
  var ownWatch = [
    "userAgent",
    "platform",
    "oscpu",
    "hardwareConcurrency",
    "deviceMemory",
    "languages",
    "language",
    "webdriver",
  ];
  var ownProps = [];
  try {
    var names = Object.getOwnPropertyNames(nav);
    for (var i = 0; i < names.length; i++) {
      if (ownWatch.indexOf(names[i]) !== -1) ownProps.push(names[i]);
    }
  } catch {}
  return {
    evalToStringLength: evalLen,
    errorStackStyle: stackStyle,
    fnToStringNative: fnToStringNative,
    navigatorUaGetterNative: navUaNative,
    navigatorOwnProps: ownProps,
  };
}

function collectHttpEcho(url) {
  return new Promise(function (resolve) {
    if (!url || typeof fetch !== "function") {
      resolve(null);
      return;
    }
    var timer = setTimeout(function () {
      resolve({ ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null });
    }, 2000);
    fetch(url, { cache: "no-store", credentials: "same-origin" })
      .then(function (res) {
        if (!res.ok) return null;
        return res.json();
      })
      .then(function (data) {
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
          secFetchDest: typeof data.secFetchDest === "string" ? data.secFetchDest : null,
        });
      })
      .catch(function () {
        clearTimeout(timer);
        resolve({ ok: false, ua: null, secChUa: null, secChPlatform: null, secChMobile: null, acceptLanguage: null });
      });
  });
}

function collectSnapshot(done) {
  var nav = self.navigator || {};
  var tz = null;
  var locale = null;
  try {
    var resolved = Intl.DateTimeFormat().resolvedOptions();
    tz = resolved.timeZone || null;
    locale = resolved.locale || null;
  } catch {}

  var offset = null;
  try {
    offset = -new Date().getTimezoneOffset();
  } catch {}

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
        var m = /^([+-])(\d{2}):(\d{2})/.exec(offStr);
        if (m) {
          var sign = m[1] === "-" ? -1 : 1;
          temporalOffset = sign * (Number(m[2]) * 60 + Number(m[3]));
        }
      }
    }
  } catch {}

  var webgl = {
    vendor: null,
    renderer: null,
    unmaskedVendor: null,
    unmaskedRenderer: null,
    via: "none",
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
          webgl.unmaskedVendor =
            String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || "") || null;
          webgl.unmaskedRenderer =
            String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || "") || null;
        }
      }
    } catch {}
  }

  var base = {
    supported: true,
    userAgent: typeof nav.userAgent === "string" ? nav.userAgent : null,
    platform: typeof nav.platform === "string" ? nav.platform : null,
    oscpu: typeof nav.oscpu === "string" ? nav.oscpu : null,
    hardwareConcurrency:
      typeof nav.hardwareConcurrency === "number" ? nav.hardwareConcurrency : null,
    deviceMemory: typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
    languages: Array.isArray(nav.languages)
      ? Array.prototype.slice.call(nav.languages).map(String)
      : [],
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
    workerIntegrity: collectWorkerIntegrity(),
  };

  var echoUrl = (self.location && self.location.origin ? self.location.origin : "") + "/api/network/worker-echo";

  var uaData = nav.userAgentData;
  var readUaData = new Promise(function (resolve) {
    if (!uaData) {
      resolve(null);
      return;
    }

    var mapBrands = function (list) {
      if (!Array.isArray(list)) return [];
      return list.map(function (b) {
        return {
          brand: String((b && b.brand) || ""),
          version: String((b && b.version) || ""),
        };
      });
    };

    var uaSnap = {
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
      resolve(uaSnap);
      return;
    }

    var finished = false;
    var finish = function () {
      if (finished) return;
      finished = true;
      clearTimeout(heTimer);
      resolve(uaSnap);
    };
    var heTimer = setTimeout(finish, 1500);

    try {
      uaData
        .getHighEntropyValues([
          "architecture",
          "bitness",
          "model",
          "platformVersion",
          "fullVersionList",
          "wow64",
          "formFactors",
        ])
        .then(function (high) {
          if (high && typeof high === "object") {
            if (Array.isArray(high.brands)) uaSnap.brands = mapBrands(high.brands);
            if (typeof high.platform === "string") uaSnap.platform = high.platform;
            uaSnap.platformVersion =
              typeof high.platformVersion === "string" ? high.platformVersion : null;
            uaSnap.architecture =
              typeof high.architecture === "string" ? high.architecture : null;
            uaSnap.bitness = typeof high.bitness === "string" ? high.bitness : null;
            uaSnap.model = typeof high.model === "string" ? high.model : null;
            uaSnap.uaFullVersion =
              typeof high.uaFullVersion === "string" ? high.uaFullVersion : null;
            uaSnap.fullVersionList = mapBrands(high.fullVersionList);
            uaSnap.wow64 = typeof high.wow64 === "boolean" ? high.wow64 : null;
            uaSnap.formFactors = Array.isArray(high.formFactors)
              ? high.formFactors.map(String)
              : [];
            uaSnap.allHighEntropyEmpty =
              uaSnap.architecture === "" &&
              uaSnap.model === "" &&
              uaSnap.platformVersion === "" &&
              uaSnap.bitness === "" &&
              uaSnap.fullVersionList.length === 0;
          }
          finish();
        }, finish);
    } catch {
      finish();
    }
  });

  Promise.all([readUaData, collectHttpEcho(echoUrl)]).then(function (res) {
    base.userAgentData = res[0];
    base.httpEcho = res[1];
    done(base);
  });
}

self.addEventListener("message", (event) => {
  var port = event.ports && event.ports[0];
  if (!port) return;
  collectSnapshot(function (result) {
    port.postMessage(result);
  });
});
