import { NextResponse } from "next/server";
import { z } from "zod";
import {
  createSessionToken,
  SESSION_COOKIE_NAME,
  shouldUseSecureCookie,
  verifyCredentials,
} from "@/lib/auth";
import { getAuthConfig } from "@/lib/env";

export const dynamic = "force-dynamic";

const loginSchema = z.object({
  email: z.string().email("Введіть коректний email."),
  password: z.string().min(1, "Введіть пароль."),
});

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Невалідний JSON у тілі запиту." },
      { status: 400 },
    );
  }

  const parsed = loginSchema.safeParse(body);
  if (!parsed.success) {
    const message = parsed.error.issues[0]?.message ?? "Невалідні дані входу.";
    return NextResponse.json({ error: message }, { status: 400 });
  }

  const verification = await verifyCredentials(
    parsed.data.email,
    parsed.data.password,
  );

  if (!verification.ok) {
    if (verification.reason === "not_configured") {
      return NextResponse.json(
        {
          error:
            "Авторизацію не налаштовано: задайте AUTH_EMAIL, AUTH_PASSWORD та AUTH_SECRET у .env.",
        },
        { status: 503 },
      );
    }

    return NextResponse.json(
      { error: "Невірний email або пароль." },
      { status: 401 },
    );
  }

  const token = await createSessionToken(verification.email);
  const { sessionTtlSeconds } = getAuthConfig();
  const secure = shouldUseSecureCookie(request.headers, request.url);

  const response = NextResponse.json(
    { ok: true, email: verification.email },
    { status: 200 },
  );

  response.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    maxAge: sessionTtlSeconds,
    secure,
  });

  return response;
}
