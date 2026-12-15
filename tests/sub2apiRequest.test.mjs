import { register } from "node:module";
import { test } from "node:test";
import assert from "node:assert/strict";

register("./register-alias.mjs", import.meta.url);

const { parseReasoningEffort } = await import("../src/lib/env.ts");
const { chatCompletion } = await import("../src/lib/ai/sub2api.ts");

test("parseReasoningEffort: high за замовчуванням, default вимикає", () => {
  assert.equal(parseReasoningEffort(undefined), "high");
  assert.equal(parseReasoningEffort(" Medium "), "medium");
  assert.equal(parseReasoningEffort("xhigh"), "xhigh");
  assert.equal(parseReasoningEffort("default"), null);
  assert.equal(parseReasoningEffort(""), null);
  assert.equal(parseReasoningEffort("bogus"), "high");
});

test("chatCompletion: reasoning_effort є, temperature і ліміту токенів немає", async () => {
  const saved = { ...process.env };
  const realFetch = globalThis.fetch;
  process.env.SUB2API_BASE_URL = "https://gw.example/v1";
  process.env.SUB2API_API_KEY = "test-key";
  process.env.SUB2API_MODEL = "gpt-6.3-astra";
  delete process.env.SUB2API_REASONING_EFFORT;
  let sent;
  globalThis.fetch = async (_url, init) => {
    sent = JSON.parse(init.body);
    return new Response(
      JSON.stringify({ model: "gpt-6.3-astra", choices: [{ message: { content: "ok" } }] }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  try {
    await chatCompletion({ messages: [{ role: "user", content: "hi" }] });
    assert.equal(sent.reasoning_effort, "high");
    assert.equal(sent.model, "gpt-6.3-astra");
    for (const key of ["temperature", "max_tokens", "max_completion_tokens"]) {
      assert.equal(key in sent, false, key);
    }
    process.env.SUB2API_REASONING_EFFORT = "default";
    await chatCompletion({ messages: [{ role: "user", content: "hi" }] });
    assert.equal("reasoning_effort" in sent, false);
  } finally {
    globalThis.fetch = realFetch;
    process.env = saved;
  }
});
