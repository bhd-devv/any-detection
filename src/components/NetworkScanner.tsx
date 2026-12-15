"use client";

import { useEffect, useRef, useState, type MouseEvent } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  Download,
  Globe,
  HelpCircle,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { canonicalizeIp } from "@/modules/network/canonical";
import { BehaviorTracker } from "@/modules/automation/behaviorTracker";
import { runAutomationProbes } from "@/modules/automation/clientProbes";
import { runHardwareProbes } from "@/modules/hardware/clientProbes";
import { runLieDetectionProbes } from "@/modules/lieDetection/clientProbes";
import { runClientNetworkProbes } from "@/modules/network/clientProbes";
import type {
  AiReviewResult,
  CheckSeverity,
  DnsLeakSession,
  NetworkAnalysisReport,
  NetworkCategory,
  NetworkCheck,
  PreviousFingerprintSnapshot,
} from "@/modules/network/types";

type LayerFilter =
  | "all"
  | "network"
  | "lie_detection"
  | "hardware"
  | "automation";

const LIE_DETECTION_CATEGORIES = new Set<NetworkCategory>([
  "realm_consistency",
  "prototype_tamper",
  "headers_js_api",
]);

const HARDWARE_CATEGORIES = new Set<NetworkCategory>([
  "canvas_fp",
  "webgl_webgpu",
  "audio_fp",
  "fonts_rects",
  "os_env_engine",
]);

const AUTOMATION_CATEGORIES = new Set<NetworkCategory>([
  "automation_cdp",
  "behavior_biometrics",
]);

function filterChecksByLayer(
  checks: NetworkCheck[],
  filter: LayerFilter,
): NetworkCheck[] {
  if (filter === "all") return checks;
  if (filter === "lie_detection") {
    return checks.filter((c) => LIE_DETECTION_CATEGORIES.has(c.category));
  }
  if (filter === "hardware") {
    return checks.filter((c) => HARDWARE_CATEGORIES.has(c.category));
  }
  if (filter === "automation") {
    return checks.filter((c) => AUTOMATION_CATEGORIES.has(c.category));
  }
  return checks.filter(
    (c) =>
      !LIE_DETECTION_CATEGORIES.has(c.category) &&
      !HARDWARE_CATEGORIES.has(c.category) &&
      !AUTOMATION_CATEGORIES.has(c.category),
  );
}

interface NetworkScannerProps {
  aiConfigured: boolean;
  aiModel: string;
}

const VERDICT_LABELS: Record<
  AiReviewResult["verdict"],
  { label: string; style: string }
> = {
  real_browser: {
    label: "Реальний браузер",
    style: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  },
  privacy_browser: {
    label: "Приватний браузер",
    style: "border-sky-500/30 bg-sky-500/10 text-sky-300",
  },
  suspicious_proxy: {
    label: "Підозрілий проксі / VPN",
    style: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  },
  antidetect: {
    label: "Ознаки антидетекту",
    style: "border-rose-500/30 bg-rose-500/10 text-rose-300",
  },
  insufficient_data: {
    label: "Недостатньо даних",
    style: "border-zinc-600/40 bg-zinc-700/20 text-zinc-300",
  },
};

const LAYER_LABELS: Record<LayerFilter, string> = {
  all: "усіх шарах",
  network: "шарі 2A (мережа)",
  lie_detection: "шарі 2B (Lie Detection)",
  hardware: "шарі 2C (графіка та залізо)",
  automation: "шарі 2D (автоматизація)",
};

const SCORE_LAYER_LABELS: Record<string, string> = {
  network: "2A (мережа)",
  lie_detection: "2B (Lie Detection)",
  hardware: "2C (графіка та залізо)",
  automation: "2D (автоматизація)",
};

type BlockKey = "network" | "lieDetection" | "hardware" | "automation";
type BlockState = "pending" | "done" | "error" | "timeout";

const BLOCK_LABELS: Record<BlockKey, string> = {
  network: "Мережа",
  lieDetection: "Lie Detection",
  hardware: "Графіка/залізо",
  automation: "Автоматизація",
};

const BLOCK_TIMEOUT_MS = 25_000;

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout")), ms);
    promise.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

const VERSION_LIKE_KEY = /version|brand|agent|^ua|platform/i;
const IP_TOKEN = /[0-9a-fA-F:.]{3,}/g;

/**
 * Знеособлення: IP-адреси → стабільні мітки (відношення «той самий / інший» зберігаються).
 * Спершу збираємо значення, які повністю є IP (крім полів версій — «131.0.0.0» у
 * версії бренду не адреса), потім замінюємо лише ці точні адреси в усіх рядках.
 */
function deidentify<T>(value: T): T {
  const known = new Set<string>();
  const collect = (v: unknown, key: string) => {
    if (typeof v === "string") {
      if (!VERSION_LIKE_KEY.test(key)) {
        const c = canonicalizeIp(v);
        if (c) known.add(c.ip);
      }
    } else if (Array.isArray(v)) {
      v.forEach((x) => collect(x, key));
    } else if (v && typeof v === "object") {
      for (const [k, x] of Object.entries(v)) collect(x, k);
    }
  };
  collect(value, "");

  const labels = new Map<string, string>();
  const label = (ip: string) => {
    let l = labels.get(ip);
    if (!l) {
      l = `IP-${labels.size + 1}`;
      labels.set(ip, l);
    }
    return l;
  };
  const scrub = (str: string) =>
    str.replace(IP_TOKEN, (token) => {
      const c = canonicalizeIp(token);
      if (c && known.has(c.ip)) return label(c.ip);
      // IPv4 з портом: 203.0.113.5:443
      const withPort = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$/.exec(token);
      const p = withPort ? canonicalizeIp(withPort[1]) : null;
      return p && known.has(p.ip) ? `${label(p.ip)}:${withPort![2]}` : token;
    });

  const walk = (v: unknown): unknown => {
    if (typeof v === "string") return scrub(v);
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === "object") {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]));
    }
    return v;
  };
  return walk(value) as T;
}

interface StoredRun {
  runId: string;
  timestamp: string;
  rulesVersion: string;
  score: number;
  severities: Record<string, CheckSeverity>;
  fingerprints?: PreviousFingerprintSnapshot;
}

const HISTORY_KEY = "antidetect.runs.v1";

function loadHistory(): StoredRun[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    const arr = raw ? (JSON.parse(raw) as StoredRun[]) : [];
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function toStoredRun(report: NetworkAnalysisReport): StoredRun {
  const severities: Record<string, CheckSeverity> = {};
  for (const group of [
    report.grouped.problems,
    report.grouped.inaccuracies,
    report.grouped.ok,
    report.grouped.unknown ?? [],
  ]) {
    for (const c of group) severities[c.id] = c.severity;
  }
  const hw = report.raw.hardware;
  const ua = report.raw.lieDetection?.navigatorUserAgent ?? "";
  const fingerprints: PreviousFingerprintSnapshot | undefined = hw
    ? {
        userAgent: ua,
        webglRenderer: hw.webgl.unmaskedRenderer ?? hw.webgl.renderer ?? null,
        dpr: hw.osEnv.screen.devicePixelRatio,
        canvasHash: hw.canvas.complexHash1 ?? null,
        audioHash: hw.audio.hash1 ?? null,
        webglReadPixelsHash: hw.webgl.readPixelsProbe?.hash1 ?? null,
        clientRectsHash: hw.fontsAndRects.clientRects.hash ?? null,
        svgHash: hw.svgMetrics.svgHash ?? null,
        canvasRobustQ16: hw.canvas.robustQ16Hash ?? null,
        canvasAlphaMask: hw.canvas.alphaMaskHash ?? null,
        webglRobustQ16: hw.webgl.readPixelsProbe?.robustQ16Hash ?? null,
      }
    : undefined;
  return {
    runId: report.runId ?? report.timestamp,
    timestamp: report.timestamp,
    rulesVersion: report.rulesVersion,
    score: report.score,
    severities,
    fingerprints,
  };
}

function diffRuns(prev: StoredRun, next: StoredRun) {
  const ids = new Set([...Object.keys(prev.severities), ...Object.keys(next.severities)]);
  const changes: Array<{ id: string; from: string; to: string }> = [];
  for (const id of ids) {
    const a = prev.severities[id] ?? "—";
    const b = next.severities[id] ?? "—";
    if (a !== b) changes.push({ id, from: a, to: b });
  }
  return changes;
}

const SECTION_META: Record<
  CheckSeverity,
  {
    title: string;
    subtitle: string;
    emptyText: string;
    containerClass: string;
    badgeClass: string;
    cardClass: string;
  }
> = {
  problem: {
    title: "1. Проблеми",
    subtitle: "Критичні розбіжності або очевидні ознаки підміни/витоку",
    emptyText: "Критичних проблем не виявлено",
    containerClass: "border-rose-500/30 bg-rose-500/[0.04]",
    badgeClass: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    cardClass: "border-rose-500/20 bg-zinc-950/70",
  },
  inaccuracy: {
    title: "2. Неточності",
    subtitle: "Підозрілі дрібниці, неповні проби або нетипові налаштування",
    emptyText: "Неточностей не зафіксовано",
    containerClass: "border-amber-500/30 bg-amber-500/[0.04]",
    badgeClass: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    cardClass: "border-amber-500/20 bg-zinc-950/70",
  },
  ok: {
    title: "3. Збіги",
    subtitle: "Дані зібрано й порівняно — суперечностей не знайдено",
    emptyText: "Жодної підтвердженої перевірки",
    containerClass: "border-emerald-500/25 bg-emerald-500/[0.03]",
    badgeClass: "border-emerald-500/35 bg-emerald-500/15 text-emerald-300",
    cardClass: "border-emerald-500/15 bg-zinc-950/70",
  },
  unknown: {
    title: "4. Бракує даних / не застосовується",
    subtitle: "Перевірку не виконано: джерело недоступне, помилка вимірювання або правило не стосується цього рушія. На бал не впливає, зменшує покриття.",
    emptyText: "Усі перевірки отримали потрібні дані",
    containerClass: "border-zinc-700/60 bg-zinc-900/30",
    badgeClass: "border-zinc-600/50 bg-zinc-800/60 text-zinc-300",
    cardClass: "border-zinc-800 bg-zinc-950/70",
  },
};

function CheckIcon({ severity }: { severity: CheckSeverity }) {
  if (severity === "problem") {
    return <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />;
  }
  if (severity === "inaccuracy") {
    return <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />;
  }
  if (severity === "unknown") {
    return <HelpCircle className="h-4 w-4 shrink-0 text-zinc-400" />;
  }
  return <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />;
}

function ChecksSection({
  severity,
  checks,
  layerLabel,
}: {
  severity: CheckSeverity;
  checks: NetworkCheck[];
  layerLabel: string;
}) {
  const meta = SECTION_META[severity];

  return (
    <section className={`rounded-2xl border p-5 ${meta.containerClass}`}>
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-zinc-100">
            <CheckIcon severity={severity} />
            {meta.title}
          </h3>
          <p className="mt-0.5 text-xs text-zinc-400">{meta.subtitle}</p>
        </div>
        <span
          className={`rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium ${meta.badgeClass}`}
        >
          {checks.length}
        </span>
      </div>

      {checks.length === 0 ? (
        <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/50 px-4 py-3 text-xs text-zinc-400">
          {meta.emptyText} у {layerLabel}.
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {checks.map((check) => (
            <article
              key={check.id}
              className={`flex flex-col justify-between rounded-xl border p-4 ${meta.cardClass}`}
            >
              <div>
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="rounded-md border border-zinc-800 bg-zinc-900 px-2 py-0.5 text-[11px] font-medium text-zinc-300">
                    {check.categoryLabel}
                  </span>
                  <CheckIcon severity={check.severity} />
                </div>
                <h4 className="text-sm font-medium text-zinc-100">
                  {check.title}
                </h4>
                <p className="mt-1.5 text-xs leading-relaxed text-zinc-400">
                  {check.summary}
                </p>
              </div>

              {check.details.length > 0 && (
                <dl className="mt-3 space-y-1 border-t border-zinc-800/80 pt-2.5 text-[11px]">
                  {check.details.map((item, idx) => (
                    <div
                      key={`${check.id}-${idx}-${item.label}`}
                      className="flex items-start justify-between gap-3"
                    >
                      <dt className="shrink-0 text-zinc-500">{item.label}:</dt>
                      <dd className="break-all text-right font-mono text-zinc-300">
                        {item.value}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

export function NetworkScanner({ aiConfigured, aiModel }: NetworkScannerProps) {
  const [scanning, setScanning] = useState(false);
  const [stage, setStage] = useState<string | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [report, setReport] = useState<NetworkAnalysisReport | null>(null);
  const [reportIsStale, setReportIsStale] = useState(false);
  const [completedAt, setCompletedAt] = useState<string | null>(null);
  const [blockStates, setBlockStates] = useState<Partial<Record<BlockKey, BlockState>>>({});
  const [runDiff, setRunDiff] = useState<{
    prev: StoredRun;
    changes: Array<{ id: string; from: string; to: string }>;
  } | null>(null);
  const [layerFilter, setLayerFilter] = useState<LayerFilter>("all");

  const [aiLoading, setAiLoading] = useState(false);
  const [aiReview, setAiReview] = useState<AiReviewResult | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);

  const trackerRef = useRef<BehaviorTracker | null>(null);
  const [liveStats, setLiveStats] = useState({
    pointsCount: 0,
    elapsedSeconds: 0,
    untrustedCount: 0,
  });

  // Діагностичний режим (?diag=1, лише коли сервер має DIAG_TOKEN): сканування
  // стартує саме, без кліку й без автоматизації браузера, а звіт зберігається
  // на сервері — для прогонів у справжніх Chrome і Firefox.
  const diagModeRef = useRef(false);
  useEffect(() => {
    if (new URLSearchParams(window.location.search).get("diag") !== "1") return;
    diagModeRef.current = true;
    const timer = setTimeout(() => void runScan(), 1500);
    return () => clearTimeout(timer);
    // runScan навмисно не в залежностях: запуск рівно один раз після монтування.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function sendDiagReport(nextReport: NetworkAnalysisReport) {
    const label = new URLSearchParams(window.location.search).get("label") ?? "";
    await fetch(`/api/diag/report?label=${encodeURIComponent(label)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(nextReport),
    }).catch(() => undefined);
  }

  useEffect(() => {
    const tracker = new BehaviorTracker();
    tracker.attach();
    trackerRef.current = tracker;

    const interval = setInterval(() => {
      setLiveStats(tracker.getLiveStats());
    }, 500);

    return () => {
      clearInterval(interval);
      tracker.detach();
      trackerRef.current = null;
    };
  }, []);

  async function requestAiReview(targetReport: NetworkAnalysisReport) {
    setAiLoading(true);
    setAiError(null);
    try {
      // Бал і лічильники не передаються: сервер рахує їх з самих перевірок.
      const res = await fetch("/api/network/ai-review", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          meta: {
            ipType: targetReport.meta.ipType,
            countryCode: targetReport.meta.countryCode,
            protocol: targetReport.meta.protocol,
            claimedBrowser: targetReport.meta.claimedBrowser,
            claimedOs: targetReport.meta.claimedOs,
          },
          grouped: targetReport.grouped,
        }),
      });
      const data = (await res.json().catch(() => null)) as {
        ok?: boolean;
        review?: AiReviewResult;
        error?: string;
      } | null;

      if (!res.ok || !data?.ok || !data.review) {
        setAiError(data?.error ?? "Не вдалося отримати AI-оцінку.");
        return;
      }
      setAiReview(data.review);
    } catch {
      setAiError("Помилка мережі під час запиту до AI-сервісу.");
    } finally {
      setAiLoading(false);
    }
  }

  async function handleRunCheck(event: MouseEvent<HTMLButtonElement>) {
    const tracker = trackerRef.current;
    if (tracker) {
      tracker.recordTriggerClick({
        isTrusted: event.nativeEvent.isTrusted,
        clientX: event.clientX,
        clientY: event.clientY,
        pageX: event.pageX,
        pageY: event.pageY,
        screenX: event.screenX,
        screenY: event.screenY,
        detail: event.detail,
        pointerType: (event.nativeEvent as Partial<PointerEvent>).pointerType,
      });
    }
    await runScan();
  }

  async function runScan() {
    const tracker = trackerRef.current;
    const behaviorSnapshot =
      tracker?.snapshot() ??
      new BehaviorTracker().snapshot();
    // Наступне сканування отримає власну вибірку подій.
    tracker?.reset();

    setScanning(true);
    setScanError(null);
    setAiReview(null);
    setAiError(null);
    setBlockStates({
      network: "pending",
      lieDetection: "pending",
      hardware: "pending",
      automation: "pending",
    });
    setStage("Ініціалізація конфігурації та DNS-проби...");

    try {
      const [configRes, dnsInitRes] = await Promise.all([
        fetch("/api/network/config", { cache: "no-store" }),
        fetch("/api/network/dns/init", { method: "POST", cache: "no-store" }),
      ]);

      if (!configRes.ok) {
        throw new Error(`Помилка отримання конфігурації (HTTP ${configRes.status}).`);
      }

      const configData = (await configRes.json()) as { tlsProbeUrl: string };
      const dnsSession = dnsInitRes.ok
        ? ((await dnsInitRes.json()) as DnsLeakSession)
        : null;

      setStage("Збір сигналів у браузері...");
      // Кожен блок має власний граничний час і статус: помилка чи зависання
      // одного блоку не позбавляє результатів решти.
      const track = <T,>(key: BlockKey, p: Promise<T>) =>
        withTimeout(p, BLOCK_TIMEOUT_MS).then(
          (v) => {
            setBlockStates((s) => ({ ...s, [key]: "done" }));
            return v;
          },
          (e: unknown) => {
            setBlockStates((s) => ({
              ...s,
              [key]: e instanceof Error && e.message === "timeout" ? "timeout" : "error",
            }));
            throw e;
          },
        );

      const previousFingerprints = diagModeRef.current
        ? null
        : (loadHistory()[0]?.fingerprints ?? null);

      const [networkRes, lieRes, hwRes, autoRes] = await Promise.allSettled([
        track(
          "network",
          runClientNetworkProbes({
            tlsProbeUrl: configData.tlsProbeUrl,
            dnsSession,
            previousFingerprints,
          }),
        ),
        track("lieDetection", runLieDetectionProbes()),
        track("hardware", runHardwareProbes()),
        track("automation", runAutomationProbes(behaviorSnapshot)),
      ]);

      if (networkRes.status !== "fulfilled") {
        throw new Error(
          "Мережевий блок не завершився — без нього звіт неможливий. Інші блоки збережено не буде.",
        );
      }

      setStage("Аналіз на сервері...");
      const analyzeRes = await fetch("/api/network/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...networkRes.value,
          lieDetection: lieRes.status === "fulfilled" ? lieRes.value : undefined,
          hardware: hwRes.status === "fulfilled" ? hwRes.value : undefined,
          automation: autoRes.status === "fulfilled" ? autoRes.value : undefined,
        }),
      });

      if (!analyzeRes.ok) {
        const errData = (await analyzeRes.json().catch(() => null)) as {
          error?: string;
        } | null;
        throw new Error(
          errData?.error ?? `Сервер аналізу повернув HTTP ${analyzeRes.status}.`,
        );
      }

      const nextReport = (await analyzeRes.json()) as NetworkAnalysisReport;

      // Порівняння з попереднім запуском за стабільними ID правил.
      const nextStored = toStoredRun(nextReport);
      const history = loadHistory();
      const prev = history[0];
      setRunDiff(prev ? { prev, changes: diffRuns(prev, nextStored) } : null);
      try {
        window.localStorage.setItem(
          HISTORY_KEY,
          JSON.stringify([nextStored, ...history].slice(0, 10)),
        );
      } catch {
        // сховище недоступне — порівняння працює лише в межах сесії
      }

      setReport(nextReport);
      if (diagModeRef.current) void sendDiagReport(nextReport);
      setReportIsStale(false);
      setCompletedAt(new Date().toISOString());
      setStage(null);
    } catch (error) {
      setScanError(
        error instanceof Error
          ? error.message
          : "Не вдалося виконати перевірку мережевого рівня.",
      );
      // Попередній звіт лишається, але явно позначається як застарілий.
      setReportIsStale(true);
      setStage(null);
    } finally {
      setScanning(false);
    }
  }

  function exportReport() {
    if (!report) return;
    const payload = deidentify({
      exportedAt: new Date().toISOString(),
      runId: report.runId ?? null,
      buildVersion: report.buildVersion ?? null,
      rulesVersion: report.rulesVersion,
      timestamp: report.timestamp,
      score: report.score,
      scoring: report.scoring,
      summary: report.summary,
      meta: report.meta,
      requestContext: report.requestContext ?? null,
      checks: report.grouped,
      raw: report.raw,
    });
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `antidetect-report-${report.runId ?? report.timestamp}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <section className="rounded-2xl border border-zinc-800/90 bg-zinc-900/50 p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div>
            <h2 className="text-base font-semibold tracking-tight text-zinc-100">
              Комплексна перевірка (2A: Мережа + 2B: Lie Detection + 2C: Залізо + 2D: Поведінка)
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-zinc-400">
              Аналізує TLS (<code className="font-mono">JA3/JA4</code>), HTTP/2/3,
              TCP/IP (<code className="font-mono">TTL/MTU</code>), IP/DNS/WebRTC,{" "}
              <code className="font-mono">Main vs Iframe / Workers</code>,
              прототипи/<code className="font-mono">Proxy</code>,{" "}
              <code className="font-mono">Canvas/Audio</code> шум,{" "}
              <code className="font-mono">WebGL/WebGPU</code>, шрифти,{" "}
              <code className="font-mono">ClientRects</code>,{" "}
              <code className="font-mono">WebDriver/CDP</code> та біометрію взаємодії.
            </p>
            <div className="mt-2 inline-flex items-center gap-2 rounded-lg border border-zinc-800/90 bg-zinc-950/60 px-2.5 py-1 text-[11px] text-zinc-400">
              <Activity className="h-3.5 w-3.5 text-emerald-400" />
              <span className="font-mono">
                Поведінка: {liveStats.pointsCount} точок • {liveStats.elapsedSeconds}с
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleRunCheck}
            disabled={scanning}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-emerald-500 px-5 py-3 text-sm font-semibold text-zinc-950 shadow-lg shadow-emerald-500/10 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {scanning ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : report ? (
              <RefreshCw className="h-4 w-4" />
            ) : (
              <Play className="h-4 w-4" />
            )}
            {scanning
              ? "Перевіряємо..."
              : report
                ? "Повторити перевірку"
                : "Перевірити"}
          </button>
        </div>

        {stage && (
          <div className="mt-4 space-y-2 rounded-xl border border-zinc-800 bg-zinc-950/70 px-4 py-2.5 text-xs text-zinc-300">
            <div className="flex items-center gap-2">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400" />
              <span>{stage}</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(Object.keys(BLOCK_LABELS) as BlockKey[]).map((key) => {
                const st = blockStates[key];
                if (!st) return null;
                const cls =
                  st === "done"
                    ? "border-emerald-500/30 text-emerald-300"
                    : st === "pending"
                      ? "border-zinc-700 text-zinc-400"
                      : "border-rose-500/30 text-rose-300";
                const label =
                  st === "done"
                    ? "готово"
                    : st === "pending"
                      ? "збір…"
                      : st === "timeout"
                        ? "таймаут"
                        : "помилка";
                return (
                  <span key={key} className={`rounded-md border px-2 py-0.5 ${cls}`}>
                    {BLOCK_LABELS[key]}: {label}
                  </span>
                );
              })}
            </div>
          </div>
        )}

        {scanError && (
          <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            {scanError}
            {report && reportIsStale && (
              <span className="mt-1 block text-rose-300/80">
                Нижче показано останній успішний запуск ({new Date(report.timestamp).toLocaleString()}).
              </span>
            )}
          </div>
        )}
        {!scanning && completedAt && !reportIsStale && (
          <p className="mt-3 text-[11px] text-zinc-500">
            Сканування завершено {new Date(completedAt).toLocaleString()}
            {report?.runId ? ` • run ${report.runId.slice(0, 8)}` : ""} • правила {report?.rulesVersion}
          </p>
        )}
      </section>

      {report && (
        <>
          {/* Overview + AI Verdict */}
          <section className="grid gap-4 lg:grid-cols-3">
            <div className="rounded-2xl border border-zinc-800/90 bg-zinc-900/50 p-5 lg:col-span-2">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <span className="text-xs font-medium uppercase tracking-wider text-zinc-400">
                    Попередній індекс (не калібровано)
                  </span>
                  <div className="mt-1 flex items-baseline gap-2">
                    <span
                      className={`font-mono text-3xl font-bold ${
                        report.score >= 80
                          ? "text-emerald-400"
                          : report.score >= 50
                            ? "text-amber-400"
                            : "text-rose-400"
                      }`}
                    >
                      {report.score}
                    </span>
                    <span className="text-xs text-zinc-500">/ 100</span>
                  </div>
                  {report.scoring && (
                    <p className="mt-1 text-[11px] text-zinc-500">
                      Покриття: {report.scoring.coverage.evaluated} з{" "}
                      {report.scoring.coverage.total} перевірок (
                      {report.scoring.coverage.percent}%)
                      {report.scoring.lowConfidence && (
                        <span className="text-amber-400">
                          {" "}
                          • низька достовірність:{" "}
                          {report.scoring.coverage.weakLayers?.length
                            ? `бракує даних у шарі ${report.scoring.coverage.weakLayers
                                .map((l) => SCORE_LAYER_LABELS[l])
                                .join(", ")}`
                            : "багато даних бракує"}
                        </span>
                      )}
                    </p>
                  )}
                </div>

                <div className="flex flex-wrap gap-2 text-xs">
                  <span className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 font-medium text-rose-300">
                    Проблеми: {report.summary.problems}
                  </span>
                  <span className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-1.5 font-medium text-amber-300">
                    Неточності: {report.summary.inaccuracies}
                  </span>
                  <span className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 font-medium text-emerald-300">
                    Збіги: {report.summary.ok}
                  </span>
                  <span className="rounded-lg border border-zinc-600/50 bg-zinc-800/50 px-3 py-1.5 font-medium text-zinc-300">
                    Бракує даних: {report.summary.unknown ?? 0}
                  </span>
                  <button
                    type="button"
                    onClick={exportReport}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-3 py-1.5 font-medium text-zinc-200 hover:bg-zinc-700"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Експорт (знеособлений)
                  </button>
                </div>
              </div>

              <div className="mt-4 grid gap-2 border-t border-zinc-800/80 pt-4 text-xs sm:grid-cols-2 md:grid-cols-4">
                <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                  <div className="text-[11px] text-zinc-500">Публічний IP</div>
                  <div className="mt-0.5 truncate font-mono text-zinc-200">
                    {report.meta.httpIp ?? report.meta.probeIp ?? "—"}
                  </div>
                </div>
                <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                  <div className="text-[11px] text-zinc-500">Тип / Країна</div>
                  <div className="mt-0.5 truncate font-mono text-zinc-200">
                    {report.meta.ipType}
                    {report.meta.countryCode ? ` • ${report.meta.countryCode}` : ""}
                  </div>
                </div>
                <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                  <div className="text-[11px] text-zinc-500">ASN / Провайдер</div>
                  <div className="mt-0.5 truncate font-mono text-zinc-200">
                    {report.meta.asn ?? report.meta.isp ?? "—"}
                  </div>
                </div>
                <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-2.5">
                  <div className="text-[11px] text-zinc-500">Протокол / ОС</div>
                  <div className="mt-0.5 truncate font-mono text-zinc-200">
                    {report.meta.protocol ?? "—"} • {report.meta.claimedOs}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-2xl border border-zinc-800/90 bg-zinc-900/50 p-5">
              <div className="flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-zinc-400">
                  <Bot className="h-3.5 w-3.5 text-emerald-400" />
                  AI-оцінка ({aiModel})
                </span>
                {aiReview && (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                      VERDICT_LABELS[aiReview.verdict].style
                    }`}
                  >
                    {VERDICT_LABELS[aiReview.verdict].label}
                  </span>
                )}
              </div>

              {!aiConfigured ? (
                <p className="mt-3 text-xs leading-relaxed text-zinc-400">
                  Задайте <code className="font-mono">SUB2API_BASE_URL</code> та{" "}
                  <code className="font-mono">SUB2API_API_KEY</code> у змінних
                  оточення, щоб автоматично отримувати вердикт моделі{" "}
                  <code className="font-mono">{aiModel}</code>.
                </p>
              ) : !aiReview && !aiLoading && !aiError ? (
                <div className="mt-3 space-y-2 text-xs text-zinc-400">
                  <p>
                    AI-оцінка запускається вручну. Модель отримає перевірки звіту
                    (IP-адреси замінено мітками IP-A, IP-B…, бал і лічильники
                    перераховуються на сервері) — дані буде передано оператору
                    AI-сервісу.
                  </p>
                  <button
                    type="button"
                    onClick={() => requestAiReview(report)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-700"
                  >
                    <Sparkles className="h-3 w-3" />
                    Отримати AI-оцінку
                  </button>
                </div>
              ) : aiLoading ? (
                <div className="mt-4 flex items-center gap-2 text-xs text-zinc-400">
                  <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
                  <span>Аналіз характеристик через {aiModel}...</span>
                </div>
              ) : aiError ? (
                <div className="mt-3 space-y-2">
                  <p className="text-xs text-rose-300">{aiError}</p>
                  <button
                    type="button"
                    onClick={() => requestAiReview(report)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-700 bg-zinc-800 px-2.5 py-1 text-xs text-zinc-200 hover:bg-zinc-700"
                  >
                    <Sparkles className="h-3 w-3" />
                    Повторити AI-оцінку
                  </button>
                </div>
              ) : aiReview ? (
                <div className="mt-3 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between text-zinc-400">
                    <span>AI Trust Score:</span>
                    <div className="flex items-center gap-2">
                      {aiReview.schemaMode && (
                        <span className="rounded border border-zinc-800 bg-zinc-950 px-1.5 py-0.5 font-mono text-[10px] text-zinc-500">
                          {aiReview.schemaMode}
                        </span>
                      )}
                      <span className="font-mono text-sm font-semibold text-zinc-100">
                        {aiReview.trustScore}/100
                      </span>
                    </div>
                  </div>
                  {aiReview.categoryScores && (
                    <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                      <div className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-2 py-1">
                        <span className="text-zinc-500">Мережа</span>
                        <span className="font-mono text-zinc-200">
                          {aiReview.categoryScores.network}
                        </span>
                      </div>
                      <div className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-2 py-1">
                        <span className="text-zinc-500">Lie Detect</span>
                        <span className="font-mono text-zinc-200">
                          {aiReview.categoryScores.lieDetection}
                        </span>
                      </div>
                      <div className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-2 py-1">
                        <span className="text-zinc-500">Залізо</span>
                        <span className="font-mono text-zinc-200">
                          {aiReview.categoryScores.hardware}
                        </span>
                      </div>
                      <div className="flex items-center justify-between rounded-lg border border-zinc-800/80 bg-zinc-950/60 px-2 py-1">
                        <span className="text-zinc-500">Поведінка</span>
                        <span className="font-mono text-zinc-200">
                          {aiReview.categoryScores.automation}
                        </span>
                      </div>
                    </div>
                  )}
                  <p className="leading-relaxed text-zinc-300">
                    {aiReview.summary}
                  </p>
                  {aiReview.topRisks.length > 0 && (
                    <ul className="space-y-1 border-t border-zinc-800/80 pt-2 text-[11px] text-rose-300/90">
                      {aiReview.topRisks.slice(0, 3).map((risk, idx) => (
                        <li key={idx}>
                          ⚠ {risk.text}{" "}
                          <span className="font-mono text-[10px] text-zinc-500">
                            {risk.verified
                              ? `[${risk.evidence.join(", ")}]`
                              : "[без посилання на перевірки]"}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {aiReview.recommendations.length > 0 && (
                    <ul className="space-y-1 border-t border-zinc-800/80 pt-2 text-[11px] text-zinc-400">
                      {aiReview.recommendations.slice(0, 3).map((rec, idx) => (
                        <li key={idx}>• {rec}</li>
                      ))}
                    </ul>
                  )}
                </div>
              ) : null}
            </div>
          </section>

          {/* Layer filter strip */}
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                { id: "all", label: "Усі перевірки" },
                { id: "network", label: "2A: Мережа" },
                { id: "lie_detection", label: "2B: Lie Detection" },
                { id: "hardware", label: "2C: Графіка та залізо" },
                { id: "automation", label: "2D: Автоматизація та поведінка" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setLayerFilter(tab.id)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                  layerFilter === tab.id
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-zinc-800 bg-zinc-900/60 text-zinc-400 hover:border-zinc-700 hover:text-zinc-200"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Strictly ordered: 1. Проблеми -> 2. Неточності -> 3. Все окей */}
          {runDiff && (
            <details className="rounded-2xl border border-zinc-800/80 bg-zinc-900/30 p-4 text-xs text-zinc-300">
              <summary className="cursor-pointer list-none font-medium">
                Порівняння з попереднім запуском ({new Date(runDiff.prev.timestamp).toLocaleString()}, бал{" "}
                {runDiff.prev.score} → {report.score}) — змін: {runDiff.changes.length}
                {runDiff.prev.rulesVersion !== report.rulesVersion && " • інша версія правил"}
              </summary>
              {runDiff.changes.length > 0 ? (
                <ul className="mt-2 space-y-0.5 font-mono text-[11px]">
                  {runDiff.changes.map((c) => (
                    <li key={c.id}>
                      {c.id}: {c.from} → {c.to}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="mt-2 text-zinc-500">Результати правил ідентичні.</p>
              )}
            </details>
          )}

          <ChecksSection
            severity="problem"
            layerLabel={LAYER_LABELS[layerFilter]}
            checks={filterChecksByLayer(report.grouped.problems, layerFilter)}
          />
          <ChecksSection
            severity="inaccuracy"
            layerLabel={LAYER_LABELS[layerFilter]}
            checks={filterChecksByLayer(report.grouped.inaccuracies, layerFilter)}
          />
          <ChecksSection
            severity="ok"
            layerLabel={LAYER_LABELS[layerFilter]}
            checks={filterChecksByLayer(report.grouped.ok, layerFilter)}
          />
          <ChecksSection
            severity="unknown"
            layerLabel={LAYER_LABELS[layerFilter]}
            checks={filterChecksByLayer(report.grouped.unknown ?? [], layerFilter)}
          />

          {/* Raw Technical JSON */}
          <details className="rounded-2xl border border-zinc-800/80 bg-zinc-900/30 p-4">
            <summary className="flex cursor-pointer list-none items-center justify-between text-xs font-medium text-zinc-300">
              <span className="inline-flex items-center gap-2">
                <Globe className="h-3.5 w-3.5 text-zinc-500" />
                Технічний JSON-звіт (повний: контекст, правила, сирі дані)
              </span>
              <ChevronDown className="h-4 w-4 text-zinc-500" />
            </summary>
            <pre className="mt-3 max-h-96 overflow-auto rounded-xl border border-zinc-800 bg-zinc-950 p-4 font-mono text-[11px] leading-relaxed text-zinc-300">
              {JSON.stringify(
                {
                  runId: report.runId,
                  timestamp: report.timestamp,
                  rulesVersion: report.rulesVersion,
                  buildVersion: report.buildVersion,
                  scoring: report.scoring,
                  requestContext: report.requestContext,
                  raw: report.raw,
                },
                null,
                2,
              )}
            </pre>
          </details>
        </>
      )}
    </div>
  );
}
