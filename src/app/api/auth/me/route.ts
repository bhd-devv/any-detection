import { NextResponse } from "next/server";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  return NextResponse.json(
    {
      authenticated: true,
      email: session.email,
      expiresAt: new Date(session.exp * 1000).toISOString(),
    },
    { status: 200 },
  );
}
