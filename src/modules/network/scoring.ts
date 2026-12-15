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
  // Клієнт не пропонує h2/TLS1.3 або чужий мережевий стек.
  tls_downgrade: "client_tls_stack",
  tls_profile_anomaly: "client_tls_stack",
  http2_downgrade: "client_tls_stack",
  tls_grease_missing: "client_tls_stack",
  tls_stack_mismatch: "client_tls_stack",
  tls_stack_unrecognized: "client_tls_stack",
  tls_cipher_set_unusual: "client_tls_stack",
  tls_no_pq_key_exchange: "client_tls_stack",
  tls_ext_order_static: "client_tls_stack",
  quic_stack_mismatch: "client_tls_stack",
  http2_settings_other_browser: "client_tls_stack",
  http2_settings_unusual: "client_tls_stack",
  http2_pseudo_mismatch: "client_tls_stack",
  http_sec_fetch_missing: "client_tls_stack",
  http_accept_encoding_anomaly: "client_tls_stack",
  http_header_order_browser_mismatch: "client_tls_stack",
  http_nav_accept_mismatch: "client_tls_stack",
  tls_resumption_anomaly: "client_tls_stack",
  http2_flow_control_mismatch: "client_tls_stack",
  http_nav_header_order_mismatch: "client_tls_stack",
  http_nav_headers_anomaly: "client_tls_stack",
  tls_pq_keyshare_missing: "client_tls_stack",
  tls_keyshare_browser_mismatch: "client_tls_stack",
  tls_alps_version_mismatch: "client_tls_stack",
  http2_te_trailers_mismatch: "client_tls_stack",
  http2_hpack_no_huffman: "client_tls_stack",
  http_ja4h_no_lang: "client_tls_stack",
  http_ja4h_sparse_headers: "client_tls_stack",
  http1_despite_h2: "client_tls_stack",
  tls_negotiated_lower: "client_tls_stack",
  tls_pq_legacy_kyber: "client_tls_stack",
  http2_priority_browser_mismatch: "client_tls_stack",
  // TCP-з'єднання відкрила інша ОС (проксі/VPN-вузол або підміна UA).
  tcp_ttl_os_mismatch: "tcp_os_stack",
  tcp_ttl_unusual: "tcp_os_stack",
  tcp_options_os_mismatch: "tcp_os_stack",
  tcp_wscale_unusual: "tcp_os_stack",
  tcp_df_unset: "tcp_os_stack",
  tcp_tsval_zero: "tcp_os_stack",
  // Маршрут через проксі/VPN.
  ip_split_mismatch: "ip_route",
  rtt_proxy_gap: "ip_route",
  rtt_tls_proxy_gap: "ip_route",
  webrtc_public_leak: "ip_route",
  webrtc_synthetic_srflx: "ip_route",
  webrtc_srflx_instant: "ip_route",
  webrtc_iframe_leak: "ip_route",
  webrtc_sdp_engine_mismatch: "engine_identity",
  webrtc_sdp_sctp_mismatch: "engine_identity",
  webrtc_other_family: "ip_route",
  ip_dual_stack: "ip_route",
  tcp_mtu_tunnel: "ip_route",
  tcp_mtu_reduced: "ip_route",
  // Геоузгодженість.
  timezone_offset_mismatch: "geo_consistency",
  timezone_zone_diff: "geo_consistency",
  dns_geo_mismatch: "geo_consistency",
  dns_anycast_mismatch: "geo_consistency",
  // Підміна часового поясу / годинника.
  timezone_offset_inconsistent: "timezone_tamper",
  timezone_dst_mismatch: "timezone_tamper",
  timezone_datestring_mismatch: "timezone_tamper",
  temporal_timezone_mismatch: "timezone_tamper",
  clock_skew_detected: "timezone_tamper",
  clock_origin_drift: "timezone_tamper",
  // Інжектовані обгортки над нативними API.
  proto_fn_tostring_tamper: "js_prototype_tamper",
  proto_getters_tampered: "js_prototype_tamper",
  proto_methods_tampered: "js_prototype_tamper",
  proto_getters_soft: "js_prototype_tamper",
  proto_methods_soft: "js_prototype_tamper",
  proto_navigator_own_props: "js_prototype_tamper",
  proto_srcdoc_realm_leak: "js_prototype_tamper",
  proto_automation_stack_frames: "js_prototype_tamper",
  window_chrome_tampered: "js_prototype_tamper",
  window_chrome_firefox_leak: "engine_identity",
  worker_prototype_tamper: "js_prototype_tamper",
  worker_http_header_mismatch: "worker_http_leak",
  realm_cross_leak: "realm_consistency",
  // Ідентичність UA / Client Hints / платформи.
  headers_ua_ch_mismatch: "ua_platform_identity",
  headers_vs_js_mismatch: "ua_platform_identity",
  headers_uadata_missing: "ua_platform_identity",
  headers_firefox_ch_leak: "ua_platform_identity",
  navigator_platform_mismatch: "ua_platform_identity",
  headers_gpc_mismatch: "ua_platform_identity",
  // Мова та локаль Intl.
  headers_lang_primary_mismatch: "locale_consistency",
  headers_lang_intl_mismatch: "locale_consistency",
  headers_lang_soft_diff: "locale_consistency",
  intl_cross_api_mismatch: "locale_consistency",
  intl_icu_anomaly: "locale_consistency",
  intl_tolocalestring_mismatch: "locale_consistency",
  // Версія рушія.
  version_features_missing: "engine_version_mismatch",
  version_features_newer: "engine_version_mismatch",
  // Canvas / Audio / GPU / WebGL / WebGPU.
  canvas_dynamic_noise: "canvas_tamper",
  canvas_solid_noise: "canvas_tamper",
  canvas_monochrome_chroma_noise: "canvas_tamper",
  canvas_cross_api_mismatch: "canvas_tamper",
  canvas_pixel_trap_tamper: "canvas_tamper",
  canvas_cross_session_drift: "canvas_tamper",
  canvas_textmetrics_noise: "canvas_tamper",
  canvas_colorspace_browser_mismatch: "engine_identity",
  audio_dynamic_noise: "audio_tamper",
  audio_zero_buffer: "audio_tamper",
  audio_copy_channel_mismatch: "audio_tamper",
  audio_analyser_noise: "audio_tamper",
  audio_iframe_mismatch: "audio_tamper",
  audio_hardware_anomaly: "audio_tamper",
  audio_constant_signal_noise: "audio_tamper",
  audio_cross_session_drift: "audio_tamper",
  webgl_software_renderer: "gpu_tamper",
  webgl_os_gpu_mismatch: "gpu_tamper",
  webgl_webgpu_conflict: "gpu_tamper",
  webgl_readpixels_noise: "gpu_tamper",
  webgl_monochrome_chroma_noise: "gpu_tamper",
  webgl_readpixels_dataurl_mismatch: "gpu_tamper",
  webgl_worker_readpixels_mismatch: "gpu_tamper",
  webgl_msaa_zero: "gpu_tamper",
  webgl_cross_session_drift: "gpu_tamper",
  webgl_gl1_gl2_mismatch: "gpu_tamper",
  webgpu_worker_mismatch: "gpu_tamper",
  webgpu_compression_os_mismatch: "gpu_tamper",
  webgl_compression_os_mismatch: "gpu_tamper",
  webgpu_limits_mismatch: "gpu_tamper",
  webgpu_compute_failed: "gpu_tamper",
  webgpu_format_os_mismatch: "gpu_tamper",
  webgpu_adapter_blacklisted: "gpu_tamper",
  webgl_low_limits: "gpu_tamper",
  webgl_debug_info_missing: "gpu_tamper",
  webgl_debug_shaders_os_mismatch: "gpu_tamper",
  webgl_renderer_trash: "gpu_tamper",
  webgl_shading_lang_browser_mismatch: "engine_identity",
  // Оточення ОС, шрифти та рушій (окремі незалежні причини).
  js_engine_mismatch: "engine_identity",
  js_engine_unknown: "engine_identity",
  js_math_engine_mismatch: "engine_identity",
  engine_css_api_mismatch: "engine_identity",
  runtime_env_browser_mismatch: "engine_identity",
  features_node_buffer: "engine_identity",
  features_engine_conflict: "engine_identity",
  wasm_arch_mismatch: "os_environment_mismatch",
  eme_playready_chrome_leak: "engine_identity",
  eme_widevine_missing: "os_environment_mismatch",
  platform_bitmask_os_mismatch: "os_environment_mismatch",
  voices_os_mismatch: "os_environment_mismatch",
  voices_uri_os_mismatch: "os_environment_mismatch",
  voices_firefox_default_anomaly: "os_environment_mismatch",
  css_system_font_os_mismatch: "os_environment_mismatch",
  css_system_color_os_mismatch: "os_environment_mismatch",
  scrollbar_os_mismatch: "os_environment_mismatch",
  fonts_os_mismatch: "os_environment_mismatch",
  fonts_win11_version_mismatch: "os_environment_mismatch",
  fonts_fontface_os_mismatch: "os_environment_mismatch",
  fonts_os_version_mismatch: "os_environment_mismatch",
  fonts_cross_os_pack_gap: "os_environment_mismatch",
  fonts_macos_sip_group_hidden: "os_environment_mismatch",
  fonts_linux_noto_split: "os_environment_mismatch",
  fonts_multiscript_empty: "os_environment_mismatch",
  form_controls_os_mismatch: "os_environment_mismatch",
  emoji_render_anomaly: "os_environment_mismatch",
  fonts_canvas_dom_mismatch: "fonts_dom_tamper",
  fonts_fontface_tamper: "fonts_dom_tamper",
  clientrects_noise: "domrect_tamper",
  clientrects_twin_noise: "domrect_tamper",
  clientrects_range_mismatch: "domrect_tamper",
  clientrects_cross_session_drift: "domrect_tamper",
  svg_metrics_tampered: "svg_tamper",
  svg_cross_session_drift: "svg_tamper",
  screen_geometry_invalid: "screen_input_geometry",
  screen_window_exceeds_screen: "screen_input_geometry",
  screen_synthetic_window_preset: "screen_input_geometry",
  screen_headless_like: "screen_input_geometry",
  screen_matchmedia_mismatch: "screen_input_geometry",
  screen_availtop_os_mismatch: "screen_input_geometry",
  env_trash_values: "screen_input_geometry",
  screen_isextended_browser_leak: "engine_identity",
  css_media_env_anomaly: "screen_input_geometry",
  input_mobile_desktop_mismatch: "screen_input_geometry",
  input_desktop_touch_mismatch: "screen_input_geometry",
  codecs_all_blocked: "hardware_media_env",
  codecs_chromium_no_proprietary: "hardware_media_env",
  codecs_rtc_empty: "hardware_media_env",
  codecs_webrtc_profile_anomaly: "hardware_media_env",
  codecs_webcodecs_no_hw: "hardware_media_env",
  media_devices_empty: "hardware_media_env",
  media_devices_mock_groupid: "hardware_media_env",
  hardware_cores_unusual: "hardware_media_env",
  hardware_cores_bench_mismatch: "hardware_media_env",
  hardware_cores_underreported: "hardware_media_env",
  hardware_device_memory_invalid: "hardware_media_env",
  storage_quota_low: "hardware_media_env",
  keyboard_layout_empty: "hardware_media_env",
  keyboard_layout_lang_mismatch: "hardware_media_env",
  media_capabilities_software: "hardware_media_env",
  resistance_privacy_mode: "privacy_extensions",
  extensions_proxy_detected: "privacy_extensions",
  // Автоматизація: окремі незалежні причини не повинні зливатися в одну стелю.
  webdriver_detected: "automation_webdriver",
  cdp_binding_globals: "automation_webdriver",
  cdp_runtime_detected: "automation_cdp_runtime",
  cdp_inspection_observed: "automation_cdp_runtime",
  cdp_sourceurl_bare_file: "automation_cdp_runtime",
  cdp_document_interception: "automation_cdp_flags",
  cdp_ipc_flooding_disabled: "automation_cdp_flags",
  nav_timing_anomaly: "automation_cdp_flags",
  headless_chrome_detected: "automation_headless",
  headless_env_hints: "automation_headless",
  plugins_nonstandard_list: "automation_headless",
  plugins_pdf_contradiction: "automation_headless",
  plugins_cross_integrity_lies: "automation_headless",
  headless_uadata_blank: "automation_headless",
  headless_worker_ua: "automation_headless",
  headless_like_rating_high: "automation_headless",
  stealth_iframe_proxy: "automation_stealth",
  stealth_chrome_runtime_mock: "automation_stealth",
  stealth_chrome_key_order: "automation_stealth",
  raf_vsync_anomaly: "automation_headless",
  mobile_emulation_detected: "automation_headless",
  mobile_emulation_hint: "automation_headless",
  permissions_mismatch: "automation_permissions",
  permissions_unavailable: "automation_permissions",
  permissions_mock_detected: "automation_permissions",
  permissions_browser_matrix_mismatch: "automation_permissions",
  firefox_automation_detected: "automation_firefox",
  firefox_moz_screen_leak: "automation_firefox",
  firefox_moz_screen_anomaly: "automation_firefox",
  behavior_untrusted_events: "behavior_biometrics",
  behavior_coord_leak: "behavior_biometrics",
  behavior_zero_movement: "behavior_biometrics",
  behavior_robotic_keys: "behavior_biometrics",
  behavior_robotic_mouse_linear: "behavior_biometrics",
  behavior_robotic_mouse_timer: "behavior_biometrics",
  behavior_unfocused_click: "behavior_biometrics",
  behavior_pointer_synthetic: "behavior_biometrics",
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
