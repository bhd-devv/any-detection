import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { NextResponse } from "next/server";
import { getDiagConfig } from "@/lib/diag";

export const dynamic = "force-dynamic";

const MAX_BYTES = 2_000_000;

/** POST /api/diag/report — зберігає звіт діагностичного прогону у DIAG_SINK_DIR. */
export async function POST(request: Request) {
  const { enabled, sinkDir } = getDiagConfig();
  if (!enabled || !sinkDir) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  const text = await request.text();
  if (text.length > MAX_BYTES) {
    return NextResponse.json({ error: "Too large" }, { status: 413 });
  }
  let report: unknown;
  try {
    report = JSON.parse(text);
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const rawLabel = new URL(request.url).searchParams.get("label") ?? "";
  const label = rawLabel.replace(/[^a-z0-9_-]/gi, "").slice(0, 40) || "run";
  const file = path.join(sinkDir, `${label}-${Date.now()}.json`);
  await mkdir(sinkDir, { recursive: true });
  await writeFile(
    file,
    JSON.stringify(
      { label, userAgent: request.headers.get("user-agent"), report },
      null,
      2,
    ),
  );
  return NextResponse.json({ ok: true, file: path.basename(file) });
}
