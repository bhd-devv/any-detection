import { NextRequest, NextResponse } from "next/server";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  const session = await getServerSession();
  if (!session) {
    return NextResponse.json(
      { error: "Unauthorized" },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    );
  }

  const h = request.headers;
  return NextResponse.json(
    {
      ua: h.get("user-agent"),
      secChUa: h.get("sec-ch-ua"),
      secChPlatform: h.get("sec-ch-ua-platform"),
      secChMobile: h.get("sec-ch-ua-mobile"),
      secChPlatformVersion: h.get("sec-ch-ua-platform-version"),
      secChArch: h.get("sec-ch-ua-arch"),
      secChBitness: h.get("sec-ch-ua-bitness"),
      secChModel: h.get("sec-ch-ua-model"),
      secChFullVersionList: h.get("sec-ch-ua-full-version-list"),
      secChWow64: h.get("sec-ch-ua-wow64"),
      secChFormFactors: h.get("sec-ch-ua-form-factors"),
      acceptLanguage: h.get("accept-language"),
      secFetchDest: h.get("sec-fetch-dest"),
    },
    {
      headers: { "Cache-Control": "no-store" },
    },
  );
}
