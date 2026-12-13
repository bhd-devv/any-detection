import type {
  NetworkCategory,
  NetworkCheck,
  ScoreBreakdown,
} from "@/modules/network/types";

/**
 * Оцінка звіту.
 *
 * Попередня формула (100 − 20 × проблем − 7 × неточностей) змішувала
 * підтверджені суперечності, брак даних та умови мережі: один недоступний
 * сервіс давав три штрафи, а будь-які п'ять критичних карток обнуляли шкалу.
 *
 * Тепер:
 *  - "unknown" (бракує даних / не застосовується / помилка) не штрафує,
 *    а зменшує покриття;
 *  - залежні симптоми однієї причини об'єднуються: у групі причини
 *    рахується найважча знахідка + невелика надбавка за кожну додаткову;
 *  - бал позначається як некалібрований, доки ваги не перевірені на
 *    розмічених контрольних профілях.
 */

const PROBLEM_PENALTY = 18;
const INACCURACY_PENALTY = 4;
const EXTRA_IN_GROUP = 2;
const EXTRA_IN_GROUP_CAP = 6;

/**
 * Явні групи причин. Перевірки, яких тут немає, групуються за категорією.
 * Ідея: одна фізична причина (напр. VPN-тунель або один інжектований
 * Proxy-скрипт) не повинна штрафуватися кілька разів.
 */
const CAUSE_GROUPS: Record<string, string> = {
  // Клієнт не пропонує h2/TLS1.3 — один нестандартний мережевий стек.
  tls_downgrade: "client_tls_stack",
  tls_profile_anomaly: "client_tls_stack",
  http2_downgrade: "client_tls_stack",
  tls_grease_missing: "client_tls_stack",
  // Чужий мережевий стек під UA браузера.
  tls_stack_mismatch: "client_tls_stack",
  tls_stack_unrecognized: "client_tls_stack",
  tls_cipher_set_unusual: "client_tls_stack",
  http2_settings_other_browser: "client_tls_stack",
  http2_settings_unusual: "client_tls_stack",
  http2_pseudo_mismatch: "client_tls_stack",
  // TCP-з'єднання відкрила інша ОС (проксі/VPN-вузол або підміна UA).
  tcp_ttl_os_mismatch: "tcp_os_stack",
  tcp_options_os_mismatch: "tcp_os_stack",
  // Маршрут через проксі/VPN.
  ip_split_mismatch: "ip_route",
  rtt_proxy_gap: "ip_route",
  webrtc_public_leak: "ip_route",
  webrtc_other_family: "ip_route",
  ip_dual_stack: "ip_route",
  tcp_mtu_tunnel: "ip_route",
  tcp_mtu_reduced: "ip_route",
  // Геоузгодженість.
  timezone_offset_mismatch: "geo_consistency",
  timezone_zone_diff: "geo_consistency",
  dns_geo_mismatch: "geo_consistency",
  dns_anycast_mismatch: "geo_consistency",
  // Інжектовані обгортки над нативними API.
  proto_fn_tostring_tamper: "js_prototype_tamper",
  proto_getters_tampered: "js_prototype_tamper",
  proto_methods_tampered: "js_prototype_tamper",
  proto_getters_soft: "js_prototype_tamper",
  proto_methods_soft: "js_prototype_tamper",
  proto_navigator_own_props: "js_prototype_tamper",
  proto_srcdoc_realm_leak: "js_prototype_tamper",
};

const LAYERS: Record<ScoreBreakdown["layer"], NetworkCategory[]> = {
  network: ["tls", "http_protocol", "tcp_ip", "ip_intel", "dns_leak", "webrtc"],
  lie_detection: ["realm_consistency", "prototype_tamper", "headers_js_api"],
  hardware: ["canvas_fp", "webgl_webgpu", "audio_fp", "fonts_rects", "os_env_engine"],
  automation: ["automation_cdp", "behavior_biometrics"],
};

/** Частка перевірених правил, нижче якої шар вважається непокритим. */
const WEAK_LAYER_SHARE = 0.5;

function causeOf(check: NetworkCheck): string {
  return CAUSE_GROUPS[check.id] ?? `category:${check.category}`;
}

function penaltyOf(check: NetworkCheck): number {
  if (check.severity === "problem") return PROBLEM_PENALTY;
  if (check.severity === "inaccuracy") return INACCURACY_PENALTY;
  return 0;
}

export interface ScoreResult {
  score: number;
  calibrated: false;
  coverage: {
    evaluated: number;
    unknown: number;
    total: number;
    percent: number;
    /** Шари, де перевірено менше половини перевірок. */
    weakLayers: Array<ScoreBreakdown["layer"]>;
  };
  causes: Array<{ cause: string; checks: string[]; penalty: number }>;
  layers: ScoreBreakdown[];
  lowConfidence: boolean;
}

export function buildScore(checks: NetworkCheck[]): ScoreResult {
  const byCause = new Map<string, NetworkCheck[]>();
  for (const c of checks) {
    if (penaltyOf(c) === 0) continue;
    const key = causeOf(c);
    const list = byCause.get(key) ?? [];
    list.push(c);
    byCause.set(key, list);
  }

  const causes: ScoreResult["causes"] = [];
  let totalPenalty = 0;
  for (const [cause, list] of byCause) {
    const sorted = [...list].sort((a, b) => penaltyOf(b) - penaltyOf(a));
    const base = penaltyOf(sorted[0]!);
    const extra = Math.min(EXTRA_IN_GROUP_CAP, (sorted.length - 1) * EXTRA_IN_GROUP);
    const penalty = base + extra;
    totalPenalty += penalty;
    causes.push({ cause, checks: sorted.map((c) => c.id), penalty });
  }
  causes.sort((a, b) => b.penalty - a.penalty);

  const unknown = checks.filter((c) => c.severity === "unknown").length;
  const evaluated = checks.length - unknown;
  const percent = checks.length > 0 ? Math.round((evaluated / checks.length) * 100) : 0;

  const layers: ScoreBreakdown[] = (
    Object.keys(LAYERS) as Array<ScoreBreakdown["layer"]>
  ).map((layer) => {
    const inLayer = checks.filter((c) => LAYERS[layer].includes(c.category));
    return {
      layer,
      problems: inLayer.filter((c) => c.severity === "problem").length,
      inaccuracies: inLayer.filter((c) => c.severity === "inaccuracy").length,
      ok: inLayer.filter((c) => c.severity === "ok").length,
      unknown: inLayer.filter((c) => c.severity === "unknown").length,
    };
  });

  // Покриття за кількістю перевірок приховує випадання цілого шару: шари мають
  // різну кількість правил, і без мережевого шару (TLS/TCP/IP) загальний відсоток
  // лишається високим. Тому достовірність оцінюємо ще й по кожному шару.
  const weakLayers = layers
    .filter((l) => {
      const total = l.problems + l.inaccuracies + l.ok + l.unknown;
      return total > 0 && (total - l.unknown) / total < WEAK_LAYER_SHARE;
    })
    .map((l) => l.layer);

  return {
    score: Math.max(0, Math.min(100, 100 - totalPenalty)),
    calibrated: false,
    coverage: { evaluated, unknown, total: checks.length, percent, weakLayers },
    causes,
    layers,
    lowConfidence: percent < 60 || weakLayers.length > 0,
  };
}
