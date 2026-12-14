import { test } from "node:test";
import assert from "node:assert/strict";

const { directAccessRedirectUrl } = await import("../src/lib/directAccess.ts");

const base = {
  pathname: "/",
  search: "",
  host: "inspector.example.com",
  proxySecretHeader: null,
  proxySecret: "s3cret",
  publicPort: "8443",
};

test("запит через Traefik (без секрету) перенаправляється на Go-проксі", () => {
  assert.equal(directAccessRedirectUrl(base), "https://inspector.example.com:8443/");
  assert.equal(
    directAccessRedirectUrl({ ...base, pathname: "/login", search: "?next=%2F", host: "Inspector.Example.com:443" }),
    "https://inspector.example.com:8443/login?next=%2F",
  );
});

test("запит від Go-проксі, healthcheck і локальні адреси не перенаправляються", () => {
  assert.equal(directAccessRedirectUrl({ ...base, proxySecretHeader: "s3cret" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, pathname: "/api/health" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, host: "localhost:3000" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, host: "10.0.0.5:3000" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, host: "evil.com/x" }), null);
});

test("вимкнено без PROXY_PUBLIC_PORT або PROXY_SHARED_SECRET", () => {
  assert.equal(directAccessRedirectUrl({ ...base, publicPort: "" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, proxySecret: "" }), null);
  assert.equal(directAccessRedirectUrl({ ...base, proxySecretHeader: "wrong" }), "https://inspector.example.com:8443/");
});
