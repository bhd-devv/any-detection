import { NextResponse } from "next/server";
import { chatCompletion, Sub2ApiError } from "@/lib/ai/sub2api";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function POST() {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const result = await chatCompletion({
      messages: [
        {
          role: "system",
          content: "You are a concise health-check responder. Keep replies to one short sentence.",
        },
        {
          role: "user",
          content: "Reply with a short confirmation that you are online.",
        },
      ],
      temperature: 0,
      maxTokens: 32,
    });

    return NextResponse.json(
      {
        ok: true,
        model: result.model,
        latencyMs: result.latencyMs,
        reply: result.content,
        usage: result.usage,
      },
      { status: 200 },
    );
  } catch (error) {
    if (error instanceof Sub2ApiError) {
      return NextResponse.json(
        {
          ok: false,
          code: error.code,
          error: error.message,
        },
        { status: error.status },
      );
    }

    return NextResponse.json(
      {
        ok: false,
        code: "INTERNAL_ERROR",
        error: "Неочікувана помилка під час перевірки AI.",
      },
      { status: 500 },
    );
  }
}
