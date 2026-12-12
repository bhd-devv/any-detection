import { test } from "node:test";
import assert from "node:assert/strict";
import {
  canonicalizeIp,
  isPrivateOrLoopbackIp,
  sameIp,
  toIsoCountryCode,
  normalizeTlsVersion,
} from "../src/modules/network/canonical.ts";

test("IPv6 у різних записах — одна адреса", () => {
  assert.equal(canonicalizeIp("2001:0DB8:0000:0000:0000:0000:0000:0001")?.ip, "2001:db8::1");
  assert.ok(sameIp("2001:db8::1", "[2001:DB8:0:0::1]"));
  assert.equal(canonicalizeIp("::ffff:8.8.8.8")?.ip, "8.8.8.8");
  assert.equal(canonicalizeIp("::ffff:8.8.8.8")?.family, 4);
  assert.equal(canonicalizeIp("not-an-ip"), null);
  assert.equal(canonicalizeIp("256.1.1.1"), null);
});

test("приватні та loopback", () => {
  assert.ok(isPrivateOrLoopbackIp("10.1.2.3"));
  assert.ok(isPrivateOrLoopbackIp("::1"));
  assert.ok(isPrivateOrLoopbackIp("fe80::1"));
  assert.ok(!isPrivateOrLoopbackIp("8.8.8.8"));
});

test("країни → ISO alpha-2", () => {
  assert.equal(toIsoCountryCode("ua"), "UA");
  assert.equal(toIsoCountryCode("Ukraine"), "UA");
  assert.equal(toIsoCountryCode("UK"), "GB");
  assert.equal(toIsoCountryCode("United States"), "US");
  assert.equal(toIsoCountryCode(""), null);
});

test("версія TLS у будь-якому записі", () => {
  for (const v of [772, "772", "0x0304", "TLSv1.3", "1.3", "TLS 1.3"]) {
    assert.equal(normalizeTlsVersion(v), "TLS 1.3", String(v));
  }
  assert.equal(normalizeTlsVersion(771), "TLS 1.2");
  assert.equal(normalizeTlsVersion("garbage"), null);
});
