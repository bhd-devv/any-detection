import { redirect } from "next/navigation";
import { LoginForm } from "@/components/LoginForm";
import { getAuthConfig } from "@/lib/env";
import { getServerSession } from "@/lib/session";

export const dynamic = "force-dynamic";

function sanitizeNextPath(rawNext: string | undefined): string {
  if (!rawNext) return "/";
  if (!rawNext.startsWith("/") || rawNext.startsWith("//")) {
    return "/";
  }
  return rawNext;
}

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string }>;
}) {
  const session = await getServerSession();
  if (session) {
    redirect("/");
  }

  const params = await searchParams;
  const nextPath = sanitizeNextPath(params.next);
  const { configured } = getAuthConfig();

  return (
    <main className="flex min-h-screen items-center justify-center bg-zinc-950 px-4 py-12">
      <LoginForm nextPath={nextPath} authConfigured={configured} />
    </main>
  );
}
