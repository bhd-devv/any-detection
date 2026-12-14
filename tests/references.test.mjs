import { test } from "node:test";
import assert from "node:assert/strict";
import {
  checkHttpHeaderOrderConsistency,
  checkNavAcceptConsistency,
  classifyH2Settings,
  classifyQuicStack,
  classifyTcpOptions,
  classifyTlsStack,
  isKnownBrowserCipherHash,
  isLegacyChromeAlps,
  isTcpWScalePlausible,
  tcpFamilyOfClaimedOs,
} from "../src/modules/network/references.ts";

// JA4_r з живих прогонів через Go-проксі (2026-12-13).
const CHROME_157 =
  "t13d1518h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,0029,002b,002d,0033,44cd,ca34,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
const FIREFOX_162 =
  "t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201";

test("TLS-стек: живі Chrome 157 і Firefox 162 з маркерами sigAlgs/certComp", () => {
  const ch = classifyTlsStack(CHROME_157, true, ["2"]);
  const ff = classifyTlsStack(FIREFOX_162, false, ["1", "2", "3"]);
  assert.equal(ch?.stack, "chrome");
  assert.ok(ch?.markers.includes("ML-DSA sigAlgs"));
  assert.ok(ch?.markers.includes("cert_comp=brotli"));
  assert.equal(ff?.stack, "firefox");
  assert.ok(ff?.markers.includes("NSS sigAlgs (0203/0201)"));
  assert.equal(isKnownBrowserCipherHash("chrome", "8daaf6152771"), true);
  assert.equal(isKnownBrowserCipherHash("firefox", "5b57614c22b0"), true);
  assert.equal(isKnownBrowserCipherHash("chrome", "5b57614c22b0"), false);
});

test("TLS-стек: Firefox-розширення з GREASE — не Firefox; без маркерів — невідомий", () => {
  assert.equal(classifyTlsStack(FIREFOX_162, true)?.stack, null);
  assert.equal(classifyTlsStack("t13d0905h2_1301,1302_000a,000d,002b_0403", false)?.stack, null);
  assert.equal(classifyTlsStack(null, null), null);
});

test("HTTP/2 SETTINGS: еталони, варіанти і чужі значення", () => {
  assert.equal(classifyH2Settings("1:65536;2:0;4:6291456;6:262144", "15663105"), "chrome");
  assert.equal(classifyH2Settings("1:65536;2:0;3:1000;4:6291456;6:262144", "15663105"), "chrome");
  assert.equal(classifyH2Settings("1:65536;2:0;4:131072;5:16384", "12517377"), "firefox");
  assert.equal(classifyH2Settings("1:65536;4:131072;5:16384", "12517377"), "firefox");
  assert.equal(classifyH2Settings("1:65536;2:0;4:6291456;6:262144", "12517377"), null);
  assert.equal(classifyH2Settings("2:0;4:4194304;6:10485760", "1073741824"), null);
});

test("TCP-опції за ОС і WScale", () => {
  assert.equal(classifyTcpOptions("2-1-3-1-1-4"), "windows");
  assert.equal(classifyTcpOptions("2-1-3-1-1-8-1-1-4"), "windows");
  assert.equal(classifyTcpOptions("2-4-8-1-3"), "linux");
  assert.equal(classifyTcpOptions("2-1-3-1-1-8-4-0-0"), "macos");
  assert.equal(classifyTcpOptions("mss,sok,ts,nop,ws"), "linux");
  assert.equal(classifyTcpOptions("2-4-1-3"), null);
  assert.equal(tcpFamilyOfClaimedOs("android"), "linux");
  assert.equal(tcpFamilyOfClaimedOs("other"), null);
  assert.equal(isTcpWScalePlausible("windows", 8), true);
  assert.equal(isTcpWScalePlausible("windows", 0), false);
});

test("QUIC stack, порядок HTTP-заголовків і навігаційний Accept", () => {
  assert.equal(
    classifyQuicStack({
      ja4Raw: "q13d0204h3_1301_000a,44cd_0403",
      hasGoogleParam: true,
    }),
    "chrome",
  );
  assert.equal(
    classifyQuicStack({
      ja4Raw: "q13d0205h3_1301_001c,0022_0403",
      hasGoogleParam: false,
    }),
    "firefox",
  );

  // Реальний порядок Chrome: sec-ch-ua-platform -> user-agent -> sec-ch-ua -> accept -> sec-fetch-site
  assert.equal(
    checkHttpHeaderOrderConsistency(
      "chrome",
      "content-length,sec-ch-ua-platform,user-agent,sec-ch-ua,content-type,accept,origin,sec-fetch-site",
    ),
    null,
  );
  assert.ok(
    checkHttpHeaderOrderConsistency("firefox", "user-agent,sec-ch-ua,accept"),
  );
  assert.ok(
    checkHttpHeaderOrderConsistency("firefox", "accept,user-agent,accept-language"),
  );
  assert.equal(
    checkNavAcceptConsistency("firefox", 162, "text/html,application/xhtml+xml,image/avif,image/webp,*/*;q=0.8"),
    null,
  );
  assert.ok(
    checkNavAcceptConsistency("firefox", 162, "text/html,image/avif,image/webp,image/apng"),
  );
});

test("Pass 4 Network References: ALPS версійність та OS-специфічний TCP WScale", () => {
  assert.equal(isLegacyChromeAlps("t13d1517h2_1301_000a,4469,ff01_0403"), true);
  assert.equal(isLegacyChromeAlps(CHROME_157), false);
  assert.equal(isLegacyChromeAlps(FIREFOX_162), false);

  assert.equal(isTcpWScalePlausible("macos", 6), true);
  assert.equal(isTcpWScalePlausible("macos", 12), false);
  assert.equal(isTcpWScalePlausible("windows", 12), true);
  assert.equal(isTcpWScalePlausible("linux", 2), false);
});
