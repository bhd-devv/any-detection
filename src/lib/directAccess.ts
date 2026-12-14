/**
 * Вхід повз Go-проксі.
 *
 * У Coolify домен вказується на сервісі app: Traefik отримує сертифікат і
 * відкриває застосунок на https://домен (443). Але там TLS приймає Traefik,
 * і мережевий шар бачив би його відбиток, а не браузера. Тому такий запит
 * (без X-Proxy-Secret від Go-проксі) перенаправляємо на https://домен:PORT,
 * де TLS приймає сам Go-проксі з тим самим сертифікатом.
 */

const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i;

/** Порівняння без раннього виходу (Edge runtime не має node:crypto). */
function sameSecret(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export interface DirectAccessInput {
  pathname: string;
  search: string;
  /** X-Forwarded-Host або Host. */
  host: string | null;
  proxySecretHeader: string | null;
  proxySecret: string;
  /** Публічний порт Go-проксі (PROXY_PUBLIC_PORT); порожній — вимкнено. */
  publicPort: string;
}

/** URL на Go-проксі, якщо запит прийшов повз нього, інакше null. */
export function directAccessRedirectUrl(input: DirectAccessInput): string | null {
  const port = input.publicPort.trim();
  const secret = input.proxySecret.trim();
  if (!port || !/^\d{1,5}$/.test(port) || !secret) return null;
  // Healthcheck Coolify/Docker ходить напряму на :3000.
  if (input.pathname === "/api/health") return null;
  if (sameSecret((input.proxySecretHeader ?? "").trim(), secret)) return null;

  const rawHost = (input.host ?? "").split(",")[0]?.trim().toLowerCase() ?? "";
  const hostname = rawHost.replace(/:\d+$/, "");
  if (!HOSTNAME_RE.test(hostname) || hostname === "localhost" || /^\d+(\.\d+){3}$/.test(hostname)) {
    return null;
  }
  return `https://${hostname}:${port}${input.pathname}${input.search}`;
}
