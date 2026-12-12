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
