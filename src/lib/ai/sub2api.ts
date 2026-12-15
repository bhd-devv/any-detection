import { getAiConfig } from "@/lib/env";

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export type ResponseFormat =
  | { type: "json_object" }
  | { type: "json_schema"; json_schema: Record<string, unknown> };

export interface ChatCompletionOptions {
  messages: ChatMessage[];
  model?: string;
  responseFormat?: ResponseFormat;
}

export interface TokenUsage {
  promptTokens?: number;
  completionTokens?: number;
  totalTokens?: number;
}

export interface ChatCompletionResult {
  content: string;
  model: string;
  usage: TokenUsage | null;
  latencyMs: number;
  rawId: string | null;
}

export interface AiPublicStatus {
  configured: boolean;
  model: string;
  endpointHost: string | null;
}

export class Sub2ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: string;

  constructor(message: string, status: number, code: string, details?: string) {
    super(message);
    this.name = "Sub2ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function normalizeChatCompletionsUrl(baseUrl: string): string {
  const trimmed = baseUrl.trim().replace(/\/+$/, "");
  if (trimmed.endsWith("/chat/completions")) {
    return trimmed;
  }
  if (trimmed.endsWith("/v1")) {
    return `${trimmed}/chat/completions`;
  }
  return `${trimmed}/v1/chat/completions`;
}

export function getAiPublicStatus(): AiPublicStatus {
  const config = getAiConfig();
  let endpointHost: string | null = null;

  if (config.baseUrl) {
    try {
      endpointHost = new URL(config.baseUrl).host;
    } catch {
      endpointHost = null;
    }
  }

  return {
    configured: config.configured,
    model: config.model,
    endpointHost,
  };
}

interface OpenAiLikeResponse {
  id?: string;
  model?: string;
  choices?: Array<{
    message?: {
      content?: string | null;
    };
  }>;
  usage?: {
    prompt_tokens?: number;
    completion_tokens?: number;
    total_tokens?: number;
  };
  error?: {
    message?: string;
    type?: string;
    code?: string;
  };
}

export async function chatCompletion(
  options: ChatCompletionOptions,
): Promise<ChatCompletionResult> {
  const config = getAiConfig();
  if (!config.configured) {
    throw new Sub2ApiError(
      "sub2api не налаштовано: задайте SUB2API_BASE_URL та SUB2API_API_KEY у змінних оточення.",
      503,
      "SUB2API_NOT_CONFIGURED",
    );
  }

  let endpointUrl: string;
  try {
    endpointUrl = normalizeChatCompletionsUrl(config.baseUrl);
    new URL(endpointUrl);
  } catch {
    throw new Sub2ApiError(
      "Невалідний SUB2API_BASE_URL у змінних оточення.",
      500,
      "SUB2API_INVALID_URL",
    );
  }

  const targetModel = options.model?.trim() || config.model;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), config.timeoutMs);
  const startedAt = Date.now();

  try {
    const body: Record<string, unknown> = {
      model: targetModel,
      messages: options.messages,
      stream: false,
    };

    // temperature і ліміт токенів не передаються: моделі з міркуваннями
    // відхиляють temperature, а ліміт обрізав би міркування разом з відповіддю.
    if (config.reasoningEffort) {
      body.reasoning_effort = config.reasoningEffort;
    }
    if (options.responseFormat) {
      body.response_format = options.responseFormat;
    }

    const response = await fetch(endpointUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${config.apiKey}`,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
      cache: "no-store",
    });

    const latencyMs = Date.now() - startedAt;
    const rawText = await response.text();

    let parsed: OpenAiLikeResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as OpenAiLikeResponse;
    } catch {
      parsed = null;
    }

    if (!response.ok) {
      const upstreamMessage =
        parsed?.error?.message || rawText.slice(0, 300) || response.statusText;
      throw new Sub2ApiError(
        `sub2api повернув HTTP ${response.status}: ${upstreamMessage}`,
        response.status >= 400 && response.status < 600 ? response.status : 502,
        parsed?.error?.code || "SUB2API_UPSTREAM_ERROR",
        upstreamMessage,
      );
    }

    const content = parsed?.choices?.[0]?.message?.content;
    if (typeof content !== "string") {
      throw new Sub2ApiError(
        "sub2api повернув несподіваний формат відповіді (відсутній choices[0].message.content).",
        502,
        "SUB2API_INVALID_RESPONSE",
      );
    }

    const usage: TokenUsage | null = parsed?.usage
      ? {
          promptTokens: parsed.usage.prompt_tokens,
          completionTokens: parsed.usage.completion_tokens,
          totalTokens: parsed.usage.total_tokens,
        }
      : null;

    return {
      content,
      model: parsed?.model || targetModel,
      usage,
      latencyMs,
      rawId: parsed?.id ?? null,
    };
  } catch (error) {
    if (error instanceof Sub2ApiError) {
      throw error;
    }
    if (error instanceof Error && error.name === "AbortError") {
      throw new Sub2ApiError(
        `Таймаут запиту до sub2api (${config.timeoutMs} мс).`,
        504,
        "SUB2API_TIMEOUT",
      );
    }
    const safeMessage =
      error instanceof Error ? error.message : "Невідома мережева помилка";
    throw new Sub2ApiError(
      `Помилка з'єднання з sub2api: ${safeMessage}`,
      502,
      "SUB2API_NETWORK_ERROR",
    );
  } finally {
    clearTimeout(timeoutId);
  }
}
