import { NextResponse } from "next/server";
import {
  createSessionToken,
  SESSION_COOKIE_NAME,
  shouldUseSecureCookie,
} from "@/lib/auth";
import { verifyDiagToken } from "@/lib/diag";
import { getAuthConfig } from "@/lib/env";

export const dynamic = "force-dynamic";

/**
 * GET /api/diag/login?token=…&label=… — вхід для автоматичного діагностичного
 * прогону (без форми й без керування браузером). Вимкнено, якщо DIAG_TOKEN не задано.
 */
export async function GET(request: Request) {
  const url = new URL(request.url);
  if (!(await verifyDiagToken(url.searchParams.get("token")))) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  const auth = getAuthConfig();
  if (!auth.configured) {
    return NextResponse.json({ error: "Auth is not configured" }, { status: 503 });
  }

  const target = new URL("/", url);
  target.searchParams.set("diag", "1");
  const label = url.searchParams.get("label");
  if (label) target.searchParams.set("label", label.slice(0, 64));

  // Відносне перенаправлення: за проксі зовнішній origin інший, ніж у Next.
  const response = new NextResponse(null, {
    status: 303,
    headers: { Location: `${target.pathname}${target.search}` },
  });
  response.cookies.set(SESSION_COOKIE_NAME, await createSessionToken(auth.email), {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 60 * 60,
    secure: shouldUseSecureCookie(request.headers, request.url),
  });
  return response;
}
