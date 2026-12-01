"use client";

import type { ReactNode } from "react";

import { useRequireUser } from "@/lib/hooks";
import type { User } from "@/lib/types";
import Nav from "./nav";

/** Authenticated page frame: nav bar + content once the session is confirmed. */
export default function Shell({ children }: { children: (user: User) => ReactNode }) {
  const user = useRequireUser();
  return (
    <>
      <Nav user={user} />
      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-8">
        {user ? children(user) : <p className="text-sm text-zinc-500">Loading…</p>}
      </main>
    </>
  );
}
