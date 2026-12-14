import { test } from "node:test";
import assert from "node:assert/strict";
import { buildScore } from "../src/modules/network/scoring.ts";

const chk = (id, severity, category = "tls") => ({
  id, severity, category, title: id, description: "",
});

test("unknown не штрафує, але зменшує покриття", () => {
  const r = buildScore([chk("a", "ok"), chk("b", "unknown"), chk("c", "unknown")]);
  assert.equal(r.score, 100);
  assert.equal(r.coverage.percent, 33);
  assert.equal(r.lowConfidence, true);
  assert.equal(r.calibrated, false);
});

test("кілька наслідків однієї причини не множать штраф", () => {
  const one = buildScore([chk("x1", "problem", "webrtc")]);
  const many = buildScore([
    chk("x1", "problem", "webrtc"),
    chk("x2", "problem", "webrtc"),
    chk("x3", "problem", "webrtc"),
    chk("x4", "problem", "webrtc"),
    chk("x5", "problem", "webrtc"),
  ]);
  assert.equal(100 - one.score, 18);
  assert.ok(100 - many.score <= 18 + 6);
});

test("бал у межах 0..100", () => {
  const cats = ["tls", "http_protocol", "tcp_ip", "ip_intel", "dns_leak", "webrtc", "canvas_fp", "audio_fp"];
  const r = buildScore(cats.map((c, i) => chk(`p${i}`, "problem", c)));
  assert.equal(r.score, 0);
});

test("випадання цілого шару знижує достовірність навіть за високого загального покриття", () => {
  const checks = [
    chk("tls_x", "unknown", "tls"),
    chk("tcp_x", "unknown", "tcp_ip"),
    chk("ip_x", "unknown", "ip_intel"),
    chk("h_ok", "ok", "http_protocol"),
    ...Array.from({ length: 12 }, (_, i) => chk(`hw${i}`, "ok", "canvas_fp")),
  ];
  const r = buildScore(checks);
  assert.ok(r.coverage.percent >= 60);
  assert.deepEqual(r.coverage.weakLayers, ["network"]);
  assert.equal(r.lowConfidence, true);
});

test("відвертий бот із кількома незалежними автоматизаційними провалами отримує низький бал (< 30)", () => {
  const r = buildScore([
    chk("webdriver_detected", "problem", "automation_cdp"),
    chk("cdp_runtime_detected", "problem", "automation_cdp"),
    chk("cdp_ipc_flooding_disabled", "problem", "automation_cdp"),
    chk("headless_chrome_detected", "problem", "automation_cdp"),
    chk("permissions_mismatch", "problem", "automation_cdp"),
  ]);
  assert.ok(r.score < 30, `Expected score < 30, got ${r.score}`);
});

test("симптоми однієї причини в нових перевірках Pass 2 групуються разом, а різні накопичуються", () => {
  const groupedTz = buildScore([
    chk("temporal_timezone_mismatch", "problem", "headers_js_api"),
    chk("timezone_datestring_mismatch", "problem", "ip_intel"),
    chk("timezone_dst_mismatch", "problem", "ip_intel"),
  ]);
  assert.equal(groupedTz.causes.length, 1);
  assert.equal(groupedTz.causes[0].cause, "timezone_tamper");

  const multiDomain = buildScore([
    chk("temporal_timezone_mismatch", "problem", "headers_js_api"),
    chk("webrtc_sdp_engine_mismatch", "problem", "webrtc"),
    chk("canvas_pixel_trap_tamper", "problem", "canvas_fp"),
    chk("screen_matchmedia_mismatch", "problem", "os_env_engine"),
  ]);
  assert.equal(multiDomain.causes.length, 4);
  assert.equal(multiDomain.score, 100 - 4 * 18);
});

test("Pass 3 cause groups ізолюють незалежні причини та групують похідні", () => {
  const mixed = buildScore([
    chk("worker_http_header_mismatch", "problem", "realm_consistency"),
    chk("firefox_moz_screen_anomaly", "problem", "automation_cdp"),
    chk("permissions_mock_detected", "problem", "automation_cdp"),
    chk("webgl_worker_readpixels_mismatch", "problem", "webgl_webgpu"),
  ]);
  assert.equal(mixed.causes.length, 4);
  assert.equal(mixed.score, 100 - 4 * 18);

  const tlsGroup = buildScore([
    chk("tls_resumption_anomaly", "inaccuracy", "tls"),
    chk("http2_flow_control_mismatch", "inaccuracy", "http_protocol"),
    chk("http_nav_headers_anomaly", "inaccuracy", "http_protocol"),
  ]);
  assert.equal(tlsGroup.causes.length, 1);
  assert.equal(tlsGroup.causes[0].cause, "client_tls_stack");
});

test("Pass 4 cause groups ізолюють незалежні знахідки та об'єднують TLS-похідні", () => {
  const independent = buildScore([
    chk("tls_pq_keyshare_missing", "problem", "tls"),
    chk("webgpu_compute_failed", "problem", "webgl_webgpu"),
    chk("audio_iframe_mismatch", "problem", "audio_fp"),
    chk("behavior_pointer_synthetic", "problem", "behavior_biometrics"),
  ]);
  assert.equal(independent.causes.length, 4);
  assert.equal(independent.score, 100 - 4 * 18);

  const grouped = buildScore([
    chk("tls_pq_keyshare_missing", "problem", "tls"),
    chk("tls_alps_version_mismatch", "inaccuracy", "tls"),
    chk("http2_te_trailers_mismatch", "inaccuracy", "http_protocol"),
  ]);
  assert.equal(grouped.causes.length, 1);
  assert.equal(grouped.causes[0].cause, "client_tls_stack");
});

test("Pass 5 cause groups уніфікують поведінку, IP-маршрут, headers_vs_js та нові групи", () => {
  const behaviorAll = buildScore([
    chk("behavior_untrusted_events", "problem", "behavior_biometrics"),
    chk("behavior_pointer_synthetic", "problem", "behavior_biometrics"),
    chk("behavior_coord_leak", "problem", "behavior_biometrics"),
  ]);
  assert.equal(behaviorAll.causes.length, 1);
  assert.equal(behaviorAll.causes[0].cause, "behavior_biometrics");

  const splitCauses = buildScore([
    chk("headers_vs_js_mismatch", "problem", "headers_js_api"),
    chk("ip_non_residential", "problem", "ip_intel"),
    chk("clock_origin_drift", "problem", "headers_js_api"),
    chk("clientrects_range_mismatch", "problem", "fonts_rects"),
    chk("svg_metrics_tampered", "problem", "fonts_rects"),
  ]);
  assert.equal(splitCauses.causes.length, 5);
  assert.ok(splitCauses.causes.some((c) => c.cause === "ua_platform_identity"));
  assert.ok(splitCauses.causes.some((c) => c.cause === "domrect_tamper"));
  assert.ok(splitCauses.causes.some((c) => c.cause === "svg_tamper"));
});
