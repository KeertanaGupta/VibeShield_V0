"use client";

import { useState } from "react";

import { api, ApiError } from "@/lib/api";
import type { Project } from "@/lib/types";
import { Button, Card, ErrorText, Input, Label } from "./ui";

const CATEGORIES = [
  ["broken_access_control", "Broken access control"],
  ["injection", "Injection"],
  ["exposed_secret", "Exposed secrets"],
  ["auth_weakness", "Authentication weaknesses"],
  ["vulnerable_dependency", "Vulnerable dependencies"],
] as const;
const SERVICES = ["postgres", "mysql", "mongo", "redis", "ollama"] as const;

type TestUser = { username: string; password: string; role: string };
type Settings = {
  enabled_categories: string[];
  start_mode: string;
  app_root: string;
  build_command: string;
  start_command: string;
  setup_commands: string[];
  services: string[];
  env: Record<string, string>;
  app_port: number;
  health_path: string;
  test_accounts: {
    login_path: string;
    login_mode: "auto" | "token" | "cookie";
    login_format: "json" | "form";
    username_field: string;
    password_field: string;
    token_field: string;
    scheme: string;
    users: TestUser[];
  };
  app_overrides: Record<string, Record<string, unknown>>;
  llm_token_budget: number;
  remediation_max_attempts: number;
};

const select =
  "w-full rounded-xl border border-line bg-white px-3.5 py-2 text-sm outline-none focus:border-forest-500 focus:ring-2 focus:ring-lime-300";
const area =
  "w-full rounded-xl border border-line bg-white p-3 font-mono text-xs outline-none focus:border-forest-500 focus:ring-2 focus:ring-lime-300";

function envToText(env: Record<string, string>) {
  return Object.entries(env)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

function textToEnv(text: string): Record<string, string> {
  const env: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || !trimmed.includes("=")) continue;
    const [key, ...rest] = trimmed.split("=");
    env[key.trim()] = rest.join("=").trim();
  }
  return env;
}

/** How the sandbox builds, starts and logs in to the app (D-038). Test values only. */
export default function ScanSettingsForm({ project, onSaved }: { project: Project; onSaved: () => void }) {
  const initial = project.scan_settings as unknown as Settings;
  const [s, setS] = useState<Settings>(initial);
  const [envText, setEnvText] = useState(envToText(initial.env ?? {}));
  const [setupText, setSetupText] = useState((initial.setup_commands ?? []).join("\n"));
  const [overridesText, setOverridesText] = useState(
    Object.keys(initial.app_overrides ?? {}).length ? JSON.stringify(initial.app_overrides, null, 2) : "",
  );
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  const acc = s.test_accounts;
  const setAcc = (patch: Partial<Settings["test_accounts"]>) => setS({ ...s, test_accounts: { ...acc, ...patch } });
  const setUser = (i: number, patch: Partial<TestUser>) =>
    setAcc({ users: acc.users.map((u, j) => (j === i ? { ...u, ...patch } : u)) });
  const toggle = (list: string[], value: string) =>
    list.includes(value) ? list.filter((v) => v !== value) : [...list, value];

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setSaved(false);
    let app_overrides: Settings["app_overrides"] = {};
    try {
      app_overrides = overridesText.trim() ? JSON.parse(overridesText) : {};
    } catch {
      setError("Per-app settings must be valid JSON.");
      setBusy(false);
      return;
    }
    try {
      const scan_settings = {
        ...s,
        app_overrides,
        env: textToEnv(envText),
        setup_commands: setupText.split("\n").map((l) => l.trim()).filter(Boolean),
        test_accounts: { ...acc, users: acc.users.filter((u) => u.username && u.password) },
      };
      await api(`/api/projects/${project.id}/`, { method: "PATCH", json: { scan_settings } });
      setSaved(true);
      onSaved();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not save the settings.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <details>
        <summary className="cursor-pointer select-none text-[15px] font-semibold text-ink marker:text-muted">Advanced settings (optional)</summary>
        <p className="mb-4 mt-2 text-sm text-muted">
          You don&apos;t need these. VibeShield works out how to install, start and log in to your app, and creates its
          own throwaway test accounts. Only change something here if a scan reports that your app could not be started.
          Use <strong>test values only</strong>, never production credentials.
        </p>
      <form onSubmit={save} className="flex flex-col gap-5 text-sm">
        <fieldset className="grid gap-3 sm:grid-cols-2">
          <div className="sm:col-span-2">
            <Label>App folder (monorepos)</Label>
            <Input value={s.app_root ?? ""} placeholder="auto-detect the backend (e.g. backend, apps/api)" onChange={(e) => setS({ ...s, app_root: e.target.value })} />
            <p className="mt-1 text-xs text-muted">
              The app the sandbox builds and runs. Every app in the repository is still scanned, and a fix to any app is
              tested in that app.
            </p>
          </div>
          <div>
            <Label>Build command (optional)</Label>
            <Input value={s.build_command} placeholder="npm run build" onChange={(e) => setS({ ...s, build_command: e.target.value })} />
          </div>
          <div>
            <Label>Start command</Label>
            <Input value={s.start_command} onChange={(e) => setS({ ...s, start_command: e.target.value })} />
          </div>
          <div>
            <Label>App port</Label>
            <Input type="number" value={s.app_port} onChange={(e) => setS({ ...s, app_port: Number(e.target.value) })} />
          </div>
          <div>
            <Label>Health-check path</Label>
            <Input value={s.health_path} onChange={(e) => setS({ ...s, health_path: e.target.value })} />
          </div>
        </fieldset>

        <div>
          <Label>Services the app needs</Label>
          <div className="flex flex-wrap gap-4">
            {SERVICES.map((svc) => (
              <label key={svc} className="flex items-center gap-1.5">
                <input type="checkbox" checked={s.services.includes(svc)} onChange={() => setS({ ...s, services: toggle(s.services, svc) })} />
                {svc}
              </label>
            ))}
          </div>
          <p className="mt-1 text-xs text-muted">
            Started next to the app with test credentials; the app gets DATABASE_URL / REDIS_URL etc. automatically.
            &quot;ollama&quot; is an offline stand-in on localhost:11434 (also OLLAMA_HOST) with fixed replies, so apps
            that call a local LLM can start and be tested.
          </p>
        </div>

        <div>
          <Label>Setup commands (one per line, run after services start — e.g. migrations, seed data)</Label>
          <textarea className={area} rows={2} value={setupText} placeholder="npm run migrate" onChange={(e) => setSetupText(e.target.value)} />
        </div>

        <div>
          <Label>Environment variables (KEY=value, test values only)</Label>
          <textarea className={area} rows={3} value={envText} placeholder={"SESSION_SECRET=test-only\nDB_HOST={postgres}"} onChange={(e) => setEnvText(e.target.value)} />
          <p className="mt-1 text-xs text-muted">{"{postgres}, {mysql}, {mongo}, {redis} are replaced with the service's hostname."}</p>
        </div>

        <div>
          <Label>Per-app settings (monorepos with several backends, optional JSON)</Label>
          <textarea
            className={area}
            rows={4}
            value={overridesText}
            placeholder={
              '{\n  "api": {"start_command": "uvicorn main:app --host 0.0.0.0 --port 8000", "app_port": 8000,\n' +
              '          "test_accounts": {"login_path": "/token", "login_format": "form", "token_field": "access_token", "users": []}}\n}'
            }
            onChange={(e) => setOverridesText(e.target.value)}
          />
          <p className="mt-1 text-xs text-muted">
            A finding is tested in the app that contains it. Keys are app folders; each may set start_command,
            build_command, setup_commands, env, app_port, health_path and test_accounts. Anything not set is inferred.
          </p>
        </div>

        <fieldset className="grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-3 font-medium">Test-account login</div>
          <div>
            <Label>Login path</Label>
            <Input value={acc.login_path} onChange={(e) => setAcc({ login_path: e.target.value })} />
          </div>
          <div>
            <Label>Session type</Label>
            <select className={select} value={acc.login_mode} onChange={(e) => setAcc({ login_mode: e.target.value as "auto" | "token" | "cookie" })}>
              <option value="auto">Automatic (recommended)</option>
              <option value="token">Token in response (Bearer)</option>
              <option value="cookie">Session cookie</option>
            </select>
          </div>
          <div>
            <Label>Body format</Label>
            <select className={select} value={acc.login_format} onChange={(e) => setAcc({ login_format: e.target.value as "json" | "form" })}>
              <option value="json">JSON</option>
              <option value="form">Form (urlencoded)</option>
            </select>
          </div>
          <div>
            <Label>Username field</Label>
            <Input value={acc.username_field} onChange={(e) => setAcc({ username_field: e.target.value })} />
          </div>
          <div>
            <Label>Password field</Label>
            <Input value={acc.password_field} onChange={(e) => setAcc({ password_field: e.target.value })} />
          </div>
          {acc.login_mode === "token" && (
            <div>
              <Label>Token field in response</Label>
              <Input value={acc.token_field} onChange={(e) => setAcc({ token_field: e.target.value })} />
            </div>
          )}
        </fieldset>

        <div>
          <Label>Test users (leave empty: VibeShield creates two test accounts itself)</Label>
          <div className="flex flex-col gap-2">
            {acc.users.map((u, i) => (
              <div key={i} className="grid grid-cols-[1fr_1fr_7rem_auto] gap-2">
                <Input value={u.username} placeholder="username / email" onChange={(e) => setUser(i, { username: e.target.value })} />
                <Input value={u.password} placeholder="test password" onChange={(e) => setUser(i, { password: e.target.value })} />
                <select className={select} value={u.role} onChange={(e) => setUser(i, { role: e.target.value })}>
                  <option value="user">user</option>
                  <option value="admin">admin</option>
                </select>
                <Button type="button" variant="secondary" onClick={() => setAcc({ users: acc.users.filter((_, j) => j !== i) })}>
                  Remove
                </Button>
              </div>
            ))}
            {acc.users.length < 5 && (
              <div>
                <Button type="button" variant="secondary" onClick={() => setAcc({ users: [...acc.users, { username: "", password: "", role: "user" }] })}>
                  Add test user
                </Button>
              </div>
            )}
          </div>
        </div>

        <div>
          <Label>Categories to scan</Label>
          <div className="flex flex-wrap gap-4">
            {CATEGORIES.map(([value, label]) => (
              <label key={value} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={s.enabled_categories.includes(value)}
                  onChange={() => setS({ ...s, enabled_categories: toggle(s.enabled_categories, value) })}
                />
                {label}
              </label>
            ))}
          </div>
        </div>

        <ErrorText error={error} />
        {saved && <p className="text-sm text-forest-700">Saved. The next scan uses these settings.</p>}
        <div>
          <Button type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save settings"}
          </Button>
        </div>
      </form>
      </details>
    </Card>
  );
}
