import { headers } from "next/headers";
import { redirect } from "next/navigation";
import { Cpu, Globe, ShieldCheck } from "lucide-react";
import { AiPingPanel, LogoutButton } from "@/components/DashboardClient";
import { NetworkScanner } from "@/components/NetworkScanner";
import { getAiPublicStatus } from "@/lib/ai/sub2api";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const session = await getServerSession();
  if (!session) {
    redirect("/login");
  }

  const aiStatus = getAiPublicStatus();
  const reqHeaders = await headers();
  const host =
    reqHeaders.get("x-forwarded-host")?.split(",")[0]?.trim() ||
    reqHeaders.get("host") ||
    "localhost:3000";
  const proto =
    reqHeaders.get("x-forwarded-proto")?.split(",")[0]?.trim() || "http";

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100">
      <header className="border-b border-zinc-800/80 bg-zinc-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-sm font-semibold tracking-tight text-zinc-100">
                Antidetect Inspector
              </h1>
              <p className="text-xs text-zinc-500">
                Аналізатор мережевого та браузерного фінгерпринту
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden rounded-lg border border-zinc-800 bg-zinc-900/80 px-3 py-1.5 font-mono text-xs text-zinc-300 sm:inline-block">
              {session.email}
            </span>
            <LogoutButton />
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">
        <NetworkScanner
          aiConfigured={aiStatus.configured}
          aiModel={aiStatus.model}
        />

        <details className="rounded-2xl border border-zinc-800/80 bg-zinc-900/30 p-5">
          <summary className="cursor-pointer text-xs font-medium uppercase tracking-wider text-zinc-400">
            Стан системи та інтеграцій (Auth / sub2api / Coolify Runtime)
          </summary>

          <div className="mt-4 grid gap-4 md:grid-cols-3">
            <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-400">
                  Авторизація
                </span>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                  Активна
                </span>
              </div>
              <div className="mt-2 font-mono text-xs text-zinc-200">
                {session.email}
              </div>
            </div>

            <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-400">
                  AI Gateway (sub2api)
                </span>
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] ${
                    aiStatus.configured
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {aiStatus.configured ? "Налаштовано" : "Очікує ENV"}
                </span>
              </div>
              <div className="mt-2 flex items-center justify-between text-xs text-zinc-400">
                <span className="inline-flex items-center gap-1 font-mono text-zinc-200">
                  <Cpu className="h-3.5 w-3.5 text-emerald-400" />
                  {aiStatus.model}
                </span>
                <span className="font-mono text-zinc-400">
                  {aiStatus.endpointHost ?? "не задано"}
                </span>
              </div>
              <AiPingPanel configured={aiStatus.configured} />
            </div>

            <div className="rounded-xl border border-zinc-800/90 bg-zinc-950/60 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-zinc-400">
                  Deploy / Runtime
                </span>
                <Globe className="h-4 w-4 text-zinc-500" />
              </div>
              <div className="mt-2 space-y-1 text-xs text-zinc-400">
                <div className="flex justify-between">
                  <span>Хост:</span>
                  <span className="font-mono text-zinc-200">{host}</span>
                </div>
                <div className="flex justify-between">
                  <span>Протокол:</span>
                  <span className="font-mono text-zinc-300">{proto}</span>
                </div>
              </div>
            </div>
          </div>
        </details>
      </main>
    </div>
  );
}
