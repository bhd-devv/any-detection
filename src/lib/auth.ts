import { getAuthConfig } from "@/lib/env";

export const SESSION_COOKIE_NAME = "ad_session";

export interface SessionPayload {
  sub: string;
  iat: number;
  exp: number;
}

export interface VerifiedSession {
  email: string;
  iat: number;
  exp: number;
}

export type VerifyCredentialsResult =
  | { ok: true; email: string }
  | { ok: false; reason: "not_configured" | "invalid_credentials" };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (padded.length % 4)) % 4;
  try {
    const binary = atob(padded + "=".repeat(padLength));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
}

async function signPayload(payloadB64: string, secret: string): Promise<string> {
  const key = await importHmacKey(secret);
  const signature = await globalThis.crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(payloadB64),
  );
  return bytesToBase64Url(new Uint8Array(signature));
}

export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    globalThis.crypto.subtle.digest("SHA-256", textEncoder.encode(a)),
    globalThis.crypto.subtle.digest("SHA-256", textEncoder.encode(b)),
  ]);
  const bytesA = new Uint8Array(hashA);
  const bytesB = new Uint8Array(hashB);

  let diff = 0;
  for (let i = 0; i < bytesA.length; i += 1) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

export async function verifyCredentials(
  email: string,
  password: string,
): Promise<VerifyCredentialsResult> {
  const config = getAuthConfig();
  if (!config.configured) {
    return { ok: false, reason: "not_configured" };
  }

  const normalizedEmail = email.trim().toLowerCase();
  const [emailMatch, passwordMatch] = await Promise.all([
    timingSafeEqualStrings(normalizedEmail, config.email),
    timingSafeEqualStrings(password, config.password),
  ]);

  if (!emailMatch || !passwordMatch) {
    return { ok: false, reason: "invalid_credentials" };
  }

  return { ok: true, email: config.email };
}

export async function createSessionToken(email: string): Promise<string> {
  const config = getAuthConfig();
  if (!config.configured) {
    throw new Error("Auth environment variables are not configured.");
  }

  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    sub: email.trim().toLowerCase(),
    iat: now,
    exp: now + config.sessionTtlSeconds,
  };

  const payloadB64 = bytesToBase64Url(textEncoder.encode(JSON.stringify(payload)));
  const signatureB64 = await signPayload(payloadB64, config.secret);
  return `${payloadB64}.${signatureB64}`;
}

export async function verifySessionToken(
  token: string | undefined | null,
): Promise<VerifiedSession | null> {
  if (!token) {
    return null;
  }

  const config = getAuthConfig();
  if (!config.configured) {
    return null;
  }

  const parts = token.split(".");
  if (parts.length !== 2) {
    return null;
  }

  const [payloadB64, signatureB64] = parts;
  if (!payloadB64 || !signatureB64) {
    return null;
  }

  const expectedSignature = await signPayload(payloadB64, config.secret);
  const signatureValid = await timingSafeEqualStrings(signatureB64, expectedSignature);
  if (!signatureValid) {
    return null;
  }

  const payloadBytes = base64UrlToBytes(payloadB64);
  if (!payloadBytes) {
    return null;
  }

  try {
    const parsed = JSON.parse(textDecoder.decode(payloadBytes)) as Partial<SessionPayload>;
    if (
      typeof parsed.sub !== "string" ||
      typeof parsed.iat !== "number" ||
      typeof parsed.exp !== "number"
    ) {
      return null;
    }

    const now = Math.floor(Date.now() / 1000);
    if (parsed.exp <= now) {
      return null;
    }

    const emailMatches = await timingSafeEqualStrings(
      parsed.sub.trim().toLowerCase(),
      config.email,
    );
    if (!emailMatches) {
      return null;
    }

    return {
      email: parsed.sub,
      iat: parsed.iat,
      exp: parsed.exp,
    };
  } catch {
    return null;
  }
}

export function shouldUseSecureCookie(headers: Headers, url: string): boolean {
  const { cookieSecure } = getAuthConfig();
  if (cookieSecure === "true") {
    return true;
  }
  if (cookieSecure === "false") {
    return false;
  }

  const forwardedProto = headers.get("x-forwarded-proto");
  if (forwardedProto) {
    const firstProto = forwardedProto.split(",")[0]?.trim().toLowerCase();
    if (firstProto === "https") {
      return true;
    }
    if (firstProto === "http") {
      return false;
    }
  }

  return url.startsWith("https://");
}
