import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "VibeShield",
  description: "Agentic security for vibe-coded web applications",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full bg-canvas text-ink">
        {children}
      </body>
    </html>
  );
}
