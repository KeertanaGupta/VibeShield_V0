"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { api, ApiError } from "@/lib/api";
import { Button, Card, ErrorText, Input, Label } from "./ui";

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
      const payload =
        mode === "login" ? { username: form.username, password: form.password } : form;
      await api(`/api/auth/${mode}/`, { method: "POST", json: payload });
      router.replace("/projects/");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  const set = (key: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm({ ...form, [key]: e.target.value });

  return (
    <main className="mx-auto flex w-full max-w-sm flex-1 flex-col justify-center px-4 py-16">
      <h1 className="mb-1 text-2xl font-semibold tracking-tight">VibeShield</h1>
      <p className="mb-6 text-sm text-zinc-500">
        {mode === "login" ? "Log in to your account" : "Create an account"}
      </p>
      <Card>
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
                <Input value={form.github_username} onChange={set("github_username")} placeholder="needed to connect repositories" />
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
          <Button type="submit" disabled={busy}>
            {busy ? "Please wait…" : mode === "login" ? "Log in" : "Sign up"}
          </Button>
        </form>
      </Card>
      <p className="mt-4 text-center text-sm text-zinc-500">
        {mode === "login" ? (
          <>
            No account? <Link className="underline" href="/signup/">Sign up</Link>
          </>
        ) : (
          <>
            Have an account? <Link className="underline" href="/login/">Log in</Link>
          </>
        )}
      </p>
    </main>
  );
}
