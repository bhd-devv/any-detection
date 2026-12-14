import { test } from "node:test";
import assert from "node:assert/strict";
import {
  VERSION_FEATURES,
  evaluateVersionFeatures,
} from "../src/modules/lieDetection/versionFeatures.ts";

const all = Object.fromEntries(VERSION_FEATURES.map((f) => [f.id, true]));

test("сучасні Chrome і Firefox мають усі фічі", () => {
  assert.equal(evaluateVersionFeatures("chrome", 158, all).missing.length, 0);
  assert.equal(evaluateVersionFeatures("firefox", 162, all).missing.length, 0);
});

test("старе ядро 142 під заявленим Chrome 158 / Firefox 162 виявляється новими фічами", () => {
  const chromeCore142 = Object.fromEntries(
    VERSION_FEATURES.map((f) => [f.id, f.chrome !== null && f.chrome <= 142]),
  );
  const firefoxCore142 = Object.fromEntries(
    VERSION_FEATURES.map((f) => [f.id, f.firefox !== null && f.firefox <= 142]),
  );
  const vChrome = evaluateVersionFeatures("chrome", 158, chromeCore142);
  const vFirefox = evaluateVersionFeatures("firefox", 162, firefoxCore142);
  assert.ok(vChrome.missing.length >= 6);
  assert.ok(vFirefox.missing.length >= 6);
});

test("старе ядро під новим UA: бракує фіч, оцінка версії ядра", () => {
  // Ядро Chromium 120: немає фіч, що з'явились у 121+.
  const core120 = Object.fromEntries(
    VERSION_FEATURES.map((f) => [f.id, f.chrome !== null && f.chrome <= 120]),
  );
  const v = evaluateVersionFeatures("chrome", 140, core120);
  assert.ok(v.missing.length >= 2);
  assert.equal(v.impliedMaxVersion, 120);
});

test("запас у дві версії: фіча, що з'явилась у N, не вимагається від N і N+1", () => {
  const noPromiseTry = { ...all, promise_try: false };
  assert.equal(evaluateVersionFeatures("chrome", 129, noPromiseTry).missing.length, 0);
  assert.equal(evaluateVersionFeatures("chrome", 130, noPromiseTry).missing.length, 1);
});

test("фіча без версії для браузера не порівнюється", () => {
  const noMarginTrim = { ...all, css_margin_trim: false };
  assert.equal(evaluateVersionFeatures("firefox", 162, noMarginTrim).missing.length, 0);
});

test("Pass 3: нові фічі Chrome 156-158 і Firefox 160-161 ловлять старе ядро 155", () => {
  const core155 = Object.fromEntries(
    VERSION_FEATURES.map((f) => [f.id, f.chrome !== null && f.chrome <= 155]),
  );
  const vCh158 = evaluateVersionFeatures("chrome", 158, core155);
  assert.ok(vCh158.missing.some((f) => f.id === "css_random"));

  const ffCore155 = Object.fromEntries(
    VERSION_FEATURES.map((f) => [f.id, f.firefox !== null && f.firefox <= 155]),
  );
  const vFf162 = evaluateVersionFeatures("firefox", 162, ffCore155);
  assert.ok(vFf162.missing.some((f) => f.id === "speech_recognition"));
  assert.ok(vFf162.missing.some((f) => f.id === "webtransport_resp_headers"));
});
