import { timingSafeEqualStrings } from "@/lib/auth";

/**
 * Діагностичний режим для живих прогонів у справжніх браузерах.
 * Вмикається лише змінною DIAG_TOKEN (≥ 32 символи) і ніколи — у production-збірці,
 * якщо явно не задано DIAG_ALLOW_PRODUCTION=true.
 */
export function getDiagConfig(): {
  enabled: boolean;
  token: string;
  sinkDir: string | null;
} {
  const token = (process.env.DIAG_TOKEN ?? "").trim();
  const productionBlocked =
    process.env.NODE_ENV === "production" && process.env.DIAG_ALLOW_PRODUCTION !== "true";
  const enabled = token.length >= 32 && !productionBlocked;
  const sinkDir = (process.env.DIAG_SINK_DIR ?? "").trim() || null;
  return { enabled, token, sinkDir };
}

export async function verifyDiagToken(candidate: string | null): Promise<boolean> {
  const { enabled, token } = getDiagConfig();
  if (!enabled || !candidate) return false;
  return timingSafeEqualStrings(candidate, token);
}
