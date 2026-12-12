import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Antidetect Inspector",
  description:
    "Перевірка узгодженості браузерного профілю: мережа (TLS/HTTP/TCP/IP/DNS/WebRTC), Lie Detection, графіка та автоматизація.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="uk" className="dark">
      <body className="min-h-screen bg-zinc-950 text-zinc-100 antialiased selection:bg-emerald-500/30 selection:text-emerald-200">
        {children}
      </body>
    </html>
  );
}
