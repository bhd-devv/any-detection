import { NextResponse } from "next/server";
import { z } from "zod";
import {
  chatCompletion,
  type ChatCompletionResult,
  type ResponseFormat,
  Sub2ApiError,
} from "@/lib/ai/sub2api";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

const MAX_CHECKS_PER_GROUP = 40;
const MAX_TEXT = 300;

const checkSchema = z.object({
  id: z.string().max(128),
  categoryLabel: z.string().max(200),
  title: z.string().max(400),
  severity: z.enum(["problem", "inaccuracy", "ok", "unknown"]),
  summary: z.string().max(4000),
  details: z
    .array(z.object({ label: z.string().max(200), value: z.string().max(4000) }))
    .max(40),
});

// Клієнтські бал і лічильники ігноруються: усе перераховується з самих
// перевірок, щоб модель не отримала суперечливі дані.
const aiRequestSchema = z.object({
  meta: z.object({
    ipType: z.string().max(32),
    countryCode: z.string().max(8).nullable().optional(),
    protocol: z.string().max(32).nullable(),
    claimedBrowser: z.string().max(64),
    claimedOs: z.string().max(32),
  }),
  grouped: z.object({
    problems: z.array(checkSchema).max(200),
    inaccuracies: z.array(checkSchema).max(200),
    ok: z.array(checkSchema).max(400),
    unknown: z.array(checkSchema).max(400).optional(),
  }),
});

const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_RE = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b|\b[0-9a-f]{1,4}::(?:[0-9a-f]{1,4}:?)*\b/gi;

/**
 * Замінює IP-адреси на стабільні мітки (IP-A, IP-B...), зберігаючи
 * відношення «та сама / інша адреса» без передачі самих адрес оператору.
 */
function makeIpMasker() {
  const labels = new Map<string, string>();
  const label = (ip: string) => {
    const key = ip.toLowerCase();
    let l = labels.get(key);
    if (!l) {
      l = `IP-${String.fromCharCode(65 + (labels.size % 26))}${labels.size >= 26 ? labels.size : ""}`;
      labels.set(key, l);
    }
    return l;
  };
  return (text: string) =>
    text.replace(IPV4_RE, (m) => label(m)).replace(IPV6_RE, (m) => (m.includes(":") && m.length > 4 ? label(m) : m));
}

function clip(text: string, max = MAX_TEXT): string {
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

const categoryScoresSchema = z.object({
  network: z.number().min(0).max(100),
  lieDetection: z.number().min(0).max(100),
  hardware: z.number().min(0).max(100),
  automation: z.number().min(0).max(100),
});

const aiResponseSchema = z.object({
  verdict: z.enum([
    "real_browser",
    "privacy_browser",
    "antidetect",
    "suspicious_proxy",
    "insufficient_data",
  ]),
  trustScore: z.number().min(0).max(100),
  categoryScores: categoryScoresSchema.optional(),
  summary: z.string().max(2000),
  topRisks: z
    .array(z.object({ text: z.string().max(500), evidence: z.array(z.string()).max(10) }))
    .max(10),
  recommendations: z.array(z.string().max(500)).max(10),
});

const AI_REVIEW_JSON_SCHEMA: Record<string, unknown> = {
  type: "object",
  additionalProperties: false,
  required: [
    "verdict",
    "trustScore",
    "categoryScores",
    "summary",
    "topRisks",
    "recommendations",
  ],
  properties: {
    verdict: {
      type: "string",
      enum: [
        "real_browser",
        "privacy_browser",
        "antidetect",
        "suspicious_proxy",
        "insufficient_data",
      ],
    },
    trustScore: {
      type: "integer",
      minimum: 0,
      maximum: 100,
    },
    categoryScores: {
      type: "object",
      additionalProperties: false,
      required: ["network", "lieDetection", "hardware", "automation"],
      properties: {
        network: { type: "integer", minimum: 0, maximum: 100 },
        lieDetection: { type: "integer", minimum: 0, maximum: 100 },
        hardware: { type: "integer", minimum: 0, maximum: 100 },
        automation: { type: "integer", minimum: 0, maximum: 100 },
      },
    },
    summary: { type: "string" },
    topRisks: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["text", "evidence"],
        properties: {
          text: { type: "string" },
          evidence: { type: "array", items: { type: "string" } },
        },
      },
    },
    recommendations: {
      type: "array",
      items: { type: "string" },
    },
  },
};

function extractJsonObject(raw: string): unknown {
  const cleaned = raw
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  try {
    return JSON.parse(cleaned);
  } catch {
    const start = cleaned.indexOf("{");
    const end = cleaned.lastIndexOf("}");
    if (start >= 0 && end > start) {
      return JSON.parse(cleaned.slice(start, end + 1));
    }
    throw new Error("Invalid JSON");
  }
}

type SchemaMode = "strict_json_schema" | "json_object" | "prompt_json";

async function callWithStrictSchemaFallback(
  messages: Array<{ role: "system" | "user" | "assistant"; content: string }>,
): Promise<{ result: ChatCompletionResult; schemaMode: SchemaMode }> {
  const attempts: Array<{
    schemaMode: SchemaMode;
    responseFormat?: ResponseFormat;
  }> = [
    {
      schemaMode: "strict_json_schema",
      responseFormat: {
        type: "json_schema",
        json_schema: {
          name: "antidetect_assessment",
          strict: true,
          schema: AI_REVIEW_JSON_SCHEMA,
        },
      },
    },
    {
      schemaMode: "json_object",
      responseFormat: { type: "json_object" },
    },
    {
      schemaMode: "prompt_json",
      responseFormat: undefined,
    },
  ];

  let lastError: unknown;
  for (let i = 0; i < attempts.length; i += 1) {
    const attempt = attempts[i];
    try {
      const result = await chatCompletion({
        messages,
        temperature: 0.2,
        maxTokens: 900,
        responseFormat: attempt.responseFormat,
      });
      return { result, schemaMode: attempt.schemaMode };
    } catch (error) {
      lastError = error;
      const isSchemaRejected =
        error instanceof Sub2ApiError &&
        (error.status === 400 || error.status === 422);
      if (!isSchemaRejected || i === attempts.length - 1) {
        throw error;
      }
    }
  }

  throw lastError;
}

export async function POST(request: Request) {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, error: "Невалідний JSON у запиті." },
      { status: 400 },
    );
  }

  const parsed = aiRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { ok: false, error: "Некоректні дані звіту для AI-аналізу." },
      { status: 400 },
    );
  }

  const mask = makeIpMasker();
  const { grouped, meta } = parsed.data;
  const toFact = (c: z.infer<typeof checkSchema>) => ({
    id: c.id,
    category: c.categoryLabel,
    title: mask(clip(c.title, 200)),
    summary: mask(clip(c.summary)),
    details: c.details.slice(0, 8).map((d) => ({
      label: clip(d.label, 80),
      value: mask(clip(d.value, 160)),
    })),
  });
  const unknownChecks = grouped.unknown ?? [];
  const compactReport = {
    note: "IP-адреси замінено мітками IP-A, IP-B...: однакова мітка = та сама адреса.",
    counts: {
      problems: grouped.problems.length,
      inaccuracies: grouped.inaccuracies.length,
      ok: grouped.ok.length,
      unknown: unknownChecks.length,
    },
    meta: {
      ipType: meta.ipType,
      countryCode: meta.countryCode ?? null,
      protocol: meta.protocol,
      claimedBrowser: meta.claimedBrowser,
      claimedOs: meta.claimedOs,
    },
    problems: grouped.problems.slice(0, MAX_CHECKS_PER_GROUP).map(toFact),
    inaccuracies: grouped.inaccuracies.slice(0, MAX_CHECKS_PER_GROUP).map(toFact),
    ok: grouped.ok.slice(0, 80).map((c) => ({ id: c.id, title: clip(c.title, 120) })),
    missingData: unknownChecks.slice(0, 60).map((c) => ({ id: c.id, title: clip(c.title, 120) })),
  };
  const knownIds = new Set(
    [...grouped.problems, ...grouped.inaccuracies, ...grouped.ok, ...unknownChecks].map(
      (c) => c.id,
    ),
  );

  try {
    const { result, schemaMode } = await callWithStrictSchemaFallback([
      {
        role: "system",
        content:
          "Ти — експерт з аналізу мережевого та клієнтського фінгерпринтингу: 2A (TLS JA3/JA4/JA4_r та TLS GREASE, HTTP/2 Akamai FP, JA4H порядок HTTP-заголовків, TCP/IP SYN JA4T/TCP Options/WScale/p0f/TTL/MTU, IP/DNS/WebRTC leaks, MaxMind/IPQS), 2B (Lie Detection: Main Thread vs Iframe vs Behemoth подвійний iframe vs Web Worker/SharedWorker включно з OffscreenCanvas WebGL, webdriver і userAgentData у Worker, підміна прототипів, data-descriptor на прототипі, Proxy циклічний __proto__, Object.create(fn).toString(), Reflect.ownKeys, srcdoc iframe leak, розбіжність HTTP User-Agent/Sec-CH-UA*/Accept-Language з navigator.userAgentData/languages/Intl), 2C (Графіка, аудіо, шрифти та залізо: шум у Canvas 2D, софтовий або невідповідний WebGL/WebGL2/WebGPU рендерер, шум в OfflineAudioContext, copyFromChannel та AnalyserNode, системні шрифти, шум ClientRects, SVG Emoji + shift-svg, CSS System Colors/Fonts, Blink getPlatformEstimate OS bitmask та browserFeatures, mediaCodecs H.264/AAC/WebRTC, keyboard.getLayoutMap, speechSynthesis.getVoices, геометрія screen/outerWidth, Math/toSourceError/JS Engine V8/SpiderMonkey, reduceTimerPrecision (Firefox RFP)/Extensions, MediaDevices та CSS Media Queries) і 2D (Автоматизація та поведінка: navigator.webdriver включно з видаленим геттером/writable/ownProps, артефакти Playwright/Puppeteer/Selenium/BotD, exposeFunctionLeak/pwInitScripts/cdpBindingGlobals, CDP Runtime.enable для Chrome 137+ через Error.prepareStackTrace/Error.name count, sourceUrlLeak/documentInterception Patchright/ipcFloodingProtection, chrome-headless-shell/PluginArray/ActiveText OS leak/mobileEmulation, розбіжність Notification.permission vs permissions.query, event.isTrusted, Input.cordinatesLeak pageX===screenX, лінійність/мікрорухи/прискорення миші та інтервали натискань). Оцінюй, чи виглядає підключення як реальний браузер, чи як антидетект/проксі/бот. Кожна теза в topRisks ОБОВ'ЯЗКОВО містить evidence — масив id перевірок зі звіту, на яких вона ґрунтується; не вигадуй фактів поза звітом. Якщо доказів замало (багато missingData, мало перевірених фактів) — verdict \"insufficient_data\". Відповідай ВИКЛЮЧНО валідним JSON за схемою з полями verdict, trustScore, categoryScores {network, lieDetection, hardware, automation}, summary (українською, 2-3 речення), topRisks (масив {text, evidence}), recommendations (масив).",
      },
      {
        role: "user",
        content: `Проаналізуй комплексний звіт та винеси оцінку:\n${JSON.stringify(compactReport)}`,
      },
    ]);

    let parsedJson: unknown = null;
    try {
      parsedJson = extractJsonObject(result.content);
    } catch {
      parsedJson = null;
    }

    const parsedAi = aiResponseSchema.safeParse(parsedJson);
    if (!parsedAi.success) {
      // Невалідна відповідь моделі — явна помилка формату. Вердикт не
      // підставляється: звіт правил лишається окремим і незмінним.
      return NextResponse.json(
        {
          ok: false,
          code: parsedJson === null ? "ai_invalid_json" : "ai_schema_mismatch",
          error:
            parsedJson === null
              ? "Модель повернула невалідний JSON — AI-вердикт недоступний."
              : `Відповідь моделі не відповідає схемі (${parsedAi.error.issues[0]?.path.join(".") || "корінь"}) — AI-вердикт недоступний.`,
          schemaMode,
          model: result.model,
        },
        { status: 502 },
      );
    }

    const topRisks = parsedAi.data.topRisks.map((r) => {
      const evidence = r.evidence.filter((id) => knownIds.has(id));
      return { text: r.text, evidence, verified: evidence.length > 0 };
    });

    return NextResponse.json(
      {
        ok: true,
        review: {
          ...parsedAi.data,
          topRisks,
          schemaMode,
          model: result.model,
          latencyMs: result.latencyMs,
        },
      },
      { status: 200 },
    );
  } catch (error) {
    if (error instanceof Sub2ApiError) {
      return NextResponse.json(
        { ok: false, code: error.code, error: error.message },
        { status: error.status },
      );
    }
    return NextResponse.json(
      { ok: false, error: "Помилка AI-оцінки мережевих сигналів." },
      { status: 500 },
    );
  }
}
