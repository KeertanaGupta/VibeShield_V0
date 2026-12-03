"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import type { ReactNode } from "react";

import { api } from "@/lib/api";
import { useRequireUser } from "@/lib/hooks";
import type { User } from "@/lib/types";
import { Bug, Grid, Logout, Radar, Settings, Shield } from "./icons";

const NAV = [
  { href: "/projects/", label: "Overview", icon: Grid, match: ["/projects"] },
  { href: "/scans/", label: "Scans", icon: Radar, match: ["/scans"] },
  { href: "/findings/", label: "Findings", icon: Bug, match: ["/findings"] },
  { href: "/settings/", label: "Settings", icon: Settings, match: ["/settings"] },
];

function Brand() {
  return (
    <Link href="/projects/" className="flex items-center gap-2.5">
      <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-lime-300 text-forest-900">
        <Shield className="h-5 w-5" />
      </span>
      <span className="text-[17px] font-semibold tracking-tight text-white">VibeShield</span>
    </Link>
  );
}

function initials(user: User) {
  return user.username.slice(0, 2).toUpperCase();
}

/** Authenticated page frame: sidebar navigation + content once the session is confirmed. */
export default function Shell({ children }: { children: (user: User) => ReactNode }) {
  const user = useRequireUser();
  const pathname = usePathname() ?? "";
  const router = useRouter();

  async function logout() {
    await api("/api/auth/logout/", { method: "POST" }).catch(() => undefined);
    router.replace("/login/");
  }

  const links = NAV.map((item) => {
    const active = item.match.some((m) => pathname.startsWith(m));
    const Icon = item.icon;
    return (
      <Link
        key={item.href}
        href={item.href}
        className={`flex items-center gap-3 rounded-xl px-3 py-2 text-sm font-medium transition ${
          active ? "bg-lime-300 text-forest-950" : "text-emerald-50/75 hover:bg-white/10 hover:text-white"
        }`}
      >
        <Icon className="h-[18px] w-[18px]" />
        {item.label}
      </Link>
    );
  });

  return (
    <div className="flex min-h-screen w-full">
      {/* Sidebar (desktop) */}
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col bg-forest-900 px-4 py-5 lg:flex">
        <Brand />
        <p className="mt-6 px-3 text-[11px] font-semibold uppercase tracking-wider text-emerald-50/40">Workspace</p>
        <nav className="mt-2 flex flex-col gap-1">{links}</nav>
        <div className="mt-auto rounded-2xl bg-white/5 p-3">
          {user && (
            <div className="flex items-center gap-3">
              <span className="flex h-9 w-9 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">
                {initials(user)}
              </span>
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium text-white">{user.username}</div>
                <div className="truncate text-xs text-emerald-50/50">
                  {user.github_username ? `@${user.github_username}` : "GitHub not linked"}
                </div>
              </div>
              <button onClick={logout} title="Log out" className="rounded-lg p-1.5 text-emerald-50/60 hover:bg-white/10 hover:text-white">
                <Logout />
              </button>
            </div>
          )}
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar (mobile / tablet) */}
        <header className="sticky top-0 z-10 flex items-center gap-3 bg-forest-900 px-4 py-3 lg:hidden">
          <Brand />
          <nav className="ml-auto flex gap-1">
            {NAV.map((item) => {
              const Icon = item.icon;
              const active = item.match.some((m) => pathname.startsWith(m));
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  title={item.label}
                  className={`rounded-lg p-2 ${active ? "bg-lime-300 text-forest-950" : "text-emerald-50/75"}`}
                >
                  <Icon />
                </Link>
              );
            })}
            <button onClick={logout} title="Log out" className="rounded-lg p-2 text-emerald-50/75">
              <Logout />
            </button>
          </nav>
        </header>
        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-8 sm:py-8">
          {user ? children(user) : <p className="text-sm text-muted">Loading…</p>}
        </main>
      </div>
    </div>
  );
}
