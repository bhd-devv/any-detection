"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Bot, Loader2, LogOut, Sparkles } from "lucide-react";

interface AiPingResult {
  ok: boolean;
  model?: string;
  latencyMs?: number;
  reply?: string;
  error?: string;
  code?: string;
}

export function LogoutButton() {
  const router = useRouter();
  const [loading, setLoading] = useState(false);

  async function handleLogout() {
    setLoading(true);
    try {
      await fetch("/api/auth/logout", { method: "POST" });
      router.replace("/login");
      router.refresh();
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      type="button"
      onClick={handleLogout}
      disabled={loading}
      className="inline-flex items-center gap-2 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs font-medium text-zinc-300 transition hover:border-zinc-700 hover:bg-zinc-800 hover:text-zinc-100 disabled:opacity-60"
    >
      <LogOut className="h-3.5 w-3.5" />
      {loading ? "Вихід..." : "Вийти"}
    </button>
  );
}

export function AiPingPanel({ configured }: { configured: boolean }) {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AiPingResult | null>(null);

  async function handlePing() {
    setLoading(true);
    setResult(null);

    try {
      const response = await fetch("/api/ai/ping", { method: "POST" });
      const data = (await response.json().catch(() => null)) as AiPingResult | null;
      if (!data) {
        setResult({
          ok: false,
          error: `Сервер повернув HTTP ${response.status} без JSON.`,
        });
        return;
      }
      setResult(data);
    } catch {
      setResult({
        ok: false,
        error: "Помилка мережі при зверненні до /api/ai/ping.",
      });
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="mt-4 space-y-3">
      <button
        type="button"
        onClick={handlePing}
        disabled={loading}
        className="inline-flex w-full items-center justify-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2 text-xs font-medium text-emerald-300 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-60"
      >
        {loading ? (
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <Sparkles className="h-3.5 w-3.5" />
        )}
        {loading
          ? "Надсилаємо запит до sub2api..."
          : configured
            ? "Перевірити AI (sub2api)"
            : "Тест AI (перевірити конфіг)"}
      </button>

      {result && (
        <div
          className={`rounded-xl border px-3.5 py-3 text-xs leading-relaxed ${
            result.ok
              ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-200"
              : "border-rose-500/30 bg-rose-500/5 text-rose-200"
          }`}
        >
          {result.ok ? (
            <div className="space-y-1">
              <div className="flex items-center justify-between font-mono text-[11px] text-emerald-400">
                <span className="inline-flex items-center gap-1.5">
                  <Bot className="h-3.5 w-3.5" />
                  {result.model}
                </span>
                <span>{result.latencyMs} мс</span>
              </div>
              <p className="text-zinc-200">{result.reply}</p>
            </div>
          ) : (
            <div className="space-y-1">
              <div className="font-mono text-[11px] text-rose-400">
                {result.code ?? "ERROR"}
              </div>
              <p>{result.error}</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
