"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

import { api } from "@/lib/api";

export default function Home() {
  const router = useRouter();
  useEffect(() => {
    api("/api/auth/me/")
      .then(() => router.replace("/projects/"))
      .catch(() => router.replace("/login/"));
  }, [router]);
  return <p className="p-8 text-sm text-zinc-500">Loading…</p>;
}
