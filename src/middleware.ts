import { NextResponse, type NextRequest } from "next/server";
import { SESSION_COOKIE_NAME, verifySessionToken } from "@/lib/auth";
import { directAccessRedirectUrl } from "@/lib/directAccess";

const PUBLIC_PATHS = new Set([
  "/login",
  "/sw-probe.js",
  "/api/health",
  "/api/auth/login",
  "/api/auth/logout",
  // Діагностичний вхід перевіряє DIAG_TOKEN сам і вимкнений без нього.
  "/api/diag/login",
]);

function isPublicPath(pathname: string): boolean {
  if (PUBLIC_PATHS.has(pathname)) {
    return true;
  }
  return pathname.startsWith("/_next/") || pathname === "/favicon.ico";
}

const HOST_RE = /^[a-z0-9.-]+(?::\d{1,5})?$|^\[[0-9a-f:.]+\](?::\d{1,5})?$/i;

/**
 * Редірект на адресу, яку відкрив браузер. У standalone-режимі за Go-проксі
 * request.nextUrl містить внутрішню адресу сервера (localhost:3000), тож
 * хост і протокол беремо з X-Forwarded-Host / Host та X-Forwarded-Proto
 * (Go-проксі виставляє їх сам, клієнтські значення не пропускає).
 */
function redirectTo(request: NextRequest, path: string): NextResponse {
  const fwdHost = request.headers.get("x-forwarded-host")?.split(",")[0]?.trim();
  const host = fwdHost || request.headers.get("host")?.trim() || "";
  const fwdProto = request.headers.get("x-forwarded-proto")?.split(",")[0]?.trim();
  const proto =
    fwdProto === "https" || fwdProto === "http"
      ? fwdProto
      : request.nextUrl.protocol.replace(":", "");
  const target = HOST_RE.test(host)
    ? new URL(path, `${proto}://${host}`)
    : new URL(path, request.nextUrl.origin);
  return NextResponse.redirect(target);
}

export async function middleware(request: NextRequest) {
  const { pathname, search } = request.nextUrl;

  if (pathname.startsWith("/_next/") || pathname === "/favicon.ico") {
    return NextResponse.next();
  }

  const direct = directAccessRedirectUrl({
    pathname,
    search,
    host: request.headers.get("x-forwarded-host") ?? request.headers.get("host"),
    proxySecretHeader: request.headers.get("x-proxy-secret"),
    proxySecret: process.env.PROXY_SHARED_SECRET ?? "",
    publicPort: process.env.PROXY_PUBLIC_PORT ?? "",
  });
  if (direct) {
    return NextResponse.redirect(direct);
  }

  const token = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const session = await verifySessionToken(token);

  if (pathname === "/login") {
    if (session) {
      return redirectTo(request, "/");
    }
    return NextResponse.next();
  }

  if (isPublicPath(pathname)) {
    return NextResponse.next();
  }

  if (session) {
    return NextResponse.next();
  }

  if (pathname.startsWith("/api/")) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const nextTarget = `${pathname}${search}`;
  return redirectTo(
    request,
    nextTarget && nextTarget !== "/"
      ? `/login?next=${encodeURIComponent(nextTarget)}`
      : "/login",
  );
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
