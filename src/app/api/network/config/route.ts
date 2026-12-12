import { NextResponse } from "next/server";
import { getNetworkProbeConfig } from "@/lib/env";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function GET() {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const config = getNetworkProbeConfig();
  return NextResponse.json(
    {
      tlsProbeUrl: config.tlsProbeUrl,
      hasCustomDnsProbe: config.hasCustomDnsProbe,
    },
    { status: 200 },
  );
}
