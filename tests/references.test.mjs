import { test } from "node:test";
import assert from "node:assert/strict";
import {
  classifyH2Settings,
  classifyTcpOptions,
  classifyTlsStack,
  tcpFamilyOfClaimedOs,
} from "../src/modules/network/references.ts";

// JA4_r з живих прогонів через Go-проксі (2026-12-13).
const CHROME_157 =
  "t13d1518h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,0029,002b,002d,0033,44cd,ca34,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601";
const FIREFOX_162 =
  "t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201";

test("TLS-стек: живі Chrome 157 і Firefox 162", () => {
  assert.equal(classifyTlsStack(CHROME_157, true)?.stack, "chrome");
  assert.equal(classifyTlsStack(FIREFOX_162, false)?.stack, "firefox");
});

test("TLS-стек: Firefox-розширення з GREASE — не Firefox; без маркерів — невідомий", () => {
  assert.equal(classifyTlsStack(FIREFOX_162, true)?.stack, null);
  assert.equal(classifyTlsStack("t13d0905h2_1301,1302_000a,000d,002b_0403", false)?.stack, null);
  assert.equal(classifyTlsStack(null, null), null);
});

test("HTTP/2 SETTINGS: еталони і чужі значення", () => {
  assert.equal(classifyH2Settings("1:65536;2:0;4:6291456;6:262144", "15663105"), "chrome");
  assert.equal(classifyH2Settings("1:65536;2:0;4:131072;5:16384", "12517377"), "firefox");
  assert.equal(classifyH2Settings("1:65536;2:0;4:6291456;6:262144", "12517377"), null);
  assert.equal(classifyH2Settings("2:0;4:4194304;6:10485760", "1073741824"), null);
});

test("TCP-опції за ОС", () => {
  assert.equal(classifyTcpOptions("2-1-3-1-1-4"), "windows");
  assert.equal(classifyTcpOptions("2-4-8-1-3"), "linux");
  assert.equal(classifyTcpOptions("2-1-3-1-1-8-4-0-0"), "macos");
  assert.equal(classifyTcpOptions("mss,sok,ts,nop,ws"), "linux");
  assert.equal(classifyTcpOptions("2-4-1-3"), null);
  assert.equal(tcpFamilyOfClaimedOs("android"), "linux");
  assert.equal(tcpFamilyOfClaimedOs("other"), null);
});
