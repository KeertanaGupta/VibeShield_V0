"use client";

import { useState } from "react";

import { CheckCircle, Github } from "@/components/icons";
import Shell from "@/components/shell";
import { Button, Card, CardTitle, ErrorText, Input, Label, Notice, PageHeader } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { User } from "@/lib/types";

type TokenStatus = {
  connected: boolean;
  source: "saved" | "env" | null;
  github_login: string | null;
  token_last4: string | null;
  verified_at: string | null;
};

const TOKEN_URL = "https://github.com/settings/personal-access-tokens/new";

/** D-051: each user saves their own GitHub token once; it is checked and stored encrypted. */
function GitHubCard({ user }: { user: User }) {
  const { data: status, reload } = usePoll<TokenStatus>("/api/auth/github-token/", 60000, false);
  const [token, setToken] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await api<TokenStatus>("/api/auth/github-token/", { method: "PUT", json: { token } });
      setToken("");
      setEditing(false);
      setNotice(`Saved. VibeShield now uses your token for @${saved.github_login}'s repositories.`);
      reload();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not save the token.");
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!window.confirm("Remove your saved GitHub token? You will not be able to connect or scan GitHub repositories until you add one again.")) return;
    setBusy(true);
    setError(null);
    try {
      await api("/api/auth/github-token/", { method: "DELETE" });
      setNotice("Your token was removed.");
      reload();
    } finally {
      setBusy(false);
    }
  }

  const saved = status?.source === "saved";
  return (
    <Card>
      <CardTitle>GitHub connection</CardTitle>
      <p className="mb-4 text-sm text-muted">
        VibeShield uses <strong>your own</strong> GitHub token to check that you can push to a repository, to clone it for a
        scan, and to open a pull request after you approve a fix. It is checked with GitHub, stored encrypted, and never
        shown again.
      </p>

      {saved && !editing && (
        <div className="flex flex-wrap items-center gap-4 rounded-xl bg-lime-200/40 p-4">
          <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-forest-900 text-white">
            <Github className="h-6 w-6" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 font-semibold">
              Connected as @{status?.github_login}
              <CheckCircle className="h-4 w-4 text-forest-700" />
            </div>
            <div className="text-sm text-muted">Token ending …{status?.token_last4}</div>
          </div>
          <Button variant="secondary" onClick={() => setEditing(true)} disabled={busy}>
            Replace token
          </Button>
          <Button variant="ghost" onClick={remove} disabled={busy}>
            Remove
          </Button>
        </div>
      )}

      {(!saved || editing) && (
        <>
          {!saved && (
            <Notice tone="info">
              {status?.source === "env"
                ? "No personal token saved. The server's own token is used, which only works for its owner's GitHub account."
                : "No GitHub token saved yet. Add one to connect your repositories."}
            </Notice>
          )}
          <ol className="my-4 flex flex-col gap-2 text-sm">
            <li className="flex gap-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">1</span>
              <span>
                Open{" "}
                <a className="font-medium text-forest-700 underline" href={TOKEN_URL} target="_blank" rel="noreferrer">
                  GitHub → Fine-grained personal access tokens
                </a>{" "}
                while signed in as <strong>@{user.github_username || "your account"}</strong>.
              </span>
            </li>
            <li className="flex gap-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">2</span>
              <span>
                Under <strong>Repository access</strong>, choose <em>Only select repositories</em> and pick the repositories
                you want to scan.
              </span>
            </li>
            <li className="flex gap-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">3</span>
              <span>
                Under <strong>Permissions → Repository</strong>, set <em>Contents: Read and write</em> and{" "}
                <em>Pull requests: Read and write</em> (Metadata: Read is added automatically).
              </span>
            </li>
            <li className="flex gap-3">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">4</span>
              <span>Generate the token, copy it, paste it below and press Save.</span>
            </li>
          </ol>
          <form onSubmit={save} className="flex flex-col gap-3">
            <div>
              <Label>GitHub token</Label>
              <Input
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="github_pat_…"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                required
              />
            </div>
            <ErrorText error={error} />
            <div className="flex gap-2">
              <Button type="submit" disabled={busy || !token}>
                {busy ? "Checking with GitHub…" : "Save token"}
              </Button>
              {editing && (
                <Button type="button" variant="secondary" onClick={() => { setEditing(false); setToken(""); setError(null); }}>
                  Cancel
                </Button>
              )}
            </div>
          </form>
        </>
      )}
      {notice && <div className="mt-4"><Notice>✓ {notice}</Notice></div>}
    </Card>
  );
}

export default function SettingsPage() {
  return (
    <Shell>
      {(user) => (
        <>
          <PageHeader title="Settings" subtitle={`Signed in as ${user.username}`} />
          <div className="max-w-3xl">
            <GitHubCard user={user} />
          </div>
        </>
      )}
    </Shell>
  );
}
