import { test } from "node:test";
import assert from "node:assert/strict";
import {
  VERSION_FEATURES,
  evaluateVersionFeatures,
} from "../src/modules/lieDetection/versionFeatures.ts";

const all = Object.fromEntries(VERSION_FEATURES.map((f) => [f.id, true]));

test("сучасні Chrome і Firefox мають усі фічі", () => {
  assert.equal(evaluateVersionFeatures("chrome", 157, all).missing.length, 0);
  assert.equal(evaluateVersionFeatures("firefox", 162, all).missing.length, 0);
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
  const noAnchor = { ...all, css_anchor: false };
  assert.equal(evaluateVersionFeatures("firefox", 162, noAnchor).missing.length, 0);
});
