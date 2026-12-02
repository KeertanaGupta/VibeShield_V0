"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { api, ApiError } from "@/lib/api";
import { CheckCircle, Shield } from "./icons";
import { Button, ErrorText, Input, Label } from "./ui";

const POINTS = [
  "Finds security bugs in your vibe-coded app",
  "Proves them with real attacks in an isolated sandbox",
  "Writes and tests the fix, then opens a pull request after you approve",
];

export default function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const [form, setForm] = useState({ username: "", password: "", email: "", github_username: "" });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = mode === "login" ? { username: form.username, password: form.password } : form;
      await api(`/api/auth/${mode}/`, { method: "POST", json: payload });
      router.replace("/projects/");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  const set = (key: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [key]: e.target.value });

  return (
    <main className="grid min-h-screen lg:grid-cols-2">
      <section className="relative hidden flex-col justify-between overflow-hidden bg-forest-900 p-12 text-white lg:flex">
        <div className="pointer-events-none absolute -bottom-24 -right-24 h-96 w-96 rounded-full bg-lime-300/10 blur-3xl" />
        <div className="flex items-center gap-2.5">
          <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-lime-300 text-forest-900">
            <Shield className="h-5 w-5" />
          </span>
          <span className="text-lg font-semibold">VibeShield</span>
        </div>
        <div>
          <h1 className="max-w-md text-4xl font-semibold leading-tight">Ship your vibe-coded app without the security holes.</h1>
          <ul className="mt-8 flex flex-col gap-3">
            {POINTS.map((point) => (
              <li key={point} className="flex items-start gap-3 text-emerald-50/80">
                <CheckCircle className="mt-0.5 h-5 w-5 shrink-0 text-lime-300" />
                {point}
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-emerald-50/40">Six AI agents · isolated sandbox · you approve every change</p>
      </section>

      <section className="flex items-center justify-center px-4 py-12">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-forest-900 text-lime-300">
              <Shield className="h-5 w-5" />
            </span>
            <span className="text-lg font-semibold">VibeShield</span>
          </div>
          <h2 className="text-2xl font-semibold tracking-tight">{mode === "login" ? "Welcome back" : "Create your account"}</h2>
          <p className="mb-6 mt-1 text-sm text-muted">{mode === "login" ? "Log in to see your projects." : "It takes less than a minute."}</p>
          <form onSubmit={submit} className="flex flex-col gap-4">
            <div>
              <Label>Username</Label>
              <Input autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} value={form.username} onChange={set("username")} required />
            </div>
            {mode === "signup" && (
              <>
                <div>
                  <Label>Email (optional)</Label>
                  <Input type="email" autoComplete="email" value={form.email} onChange={set("email")} />
                </div>
                <div>
                  <Label>GitHub username</Label>
                  <Input value={form.github_username} onChange={set("github_username")} placeholder="needed to connect your repositories" />
                </div>
              </>
            )}
            <div>
              <Label>Password</Label>
              <Input
                type="password"
                autoComplete={mode === "login" ? "current-password" : "new-password"}
                value={form.password}
                onChange={set("password")}
                required
              />
            </div>
            <ErrorText error={error} />
            <Button type="submit" disabled={busy} className="w-full py-2.5">
              {busy ? "Please wait…" : mode === "login" ? "Log in" : "Create account"}
            </Button>
          </form>
          <p className="mt-6 text-center text-sm text-muted">
            {mode === "login" ? (
              <>
                No account?{" "}
                <Link className="font-medium text-forest-700 hover:underline" href="/signup/">
                  Sign up
                </Link>
              </>
            ) : (
              <>
                Have an account?{" "}
                <Link className="font-medium text-forest-700 hover:underline" href="/login/">
                  Log in
                </Link>
              </>
            )}
          </p>
        </div>
      </section>
    </main>
  );
}
