import { NextResponse } from "next/server";
import { SESSION_COOKIE_NAME, shouldUseSecureCookie } from "@/lib/auth";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const secure = shouldUseSecureCookie(request.headers, request.url);
  const response = NextResponse.json({ ok: true }, { status: 200 });

  response.cookies.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: 0,
    secure,
  });

  return response;
}
