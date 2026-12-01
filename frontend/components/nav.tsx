"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";

import { api } from "@/lib/api";
import type { User } from "@/lib/types";

export default function Nav({ user }: { user: User | null }) {
  const router = useRouter();

  async function logout() {
    await api("/api/auth/logout/", { method: "POST" }).catch(() => undefined);
    router.replace("/login/");
  }

  return (
    <nav className="border-b border-zinc-200 bg-white dark:border-zinc-800 dark:bg-zinc-900">
      <div className="mx-auto flex max-w-6xl items-center gap-6 px-4 py-3">
        <Link href="/projects/" className="font-semibold tracking-tight">
          VibeShield
        </Link>
        <Link href="/projects/" className="text-sm text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100">
          Projects
        </Link>
        <div className="ml-auto flex items-center gap-3 text-sm">
          {user && (
            <>
              <span className="text-zinc-500">
                {user.username}
                {user.github_username ? ` · @${user.github_username}` : ""}
              </span>
              <button onClick={logout} className="text-zinc-600 hover:underline dark:text-zinc-400">
                Log out
              </button>
            </>
          )}
        </div>
      </div>
    </nav>
  );
}
