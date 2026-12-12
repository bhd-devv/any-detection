import { NextResponse } from "next/server";
import { getServerSession } from "@/lib/session";
import { initDnsLeakSession } from "@/modules/network/dnsLeak";

export const dynamic = "force-dynamic";

export async function POST() {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const dnsSession = await initDnsLeakSession();
  return NextResponse.json(dnsSession, { status: 200 });
}
