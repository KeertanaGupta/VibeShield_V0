"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { Suspense, useState } from "react";

import { Arrow, Book, CheckCircle, Github, Radar, Shield } from "@/components/icons";
import ScanSettingsForm from "@/components/scan-settings-form";
import Shell from "@/components/shell";
import { Button, Card, CardTitle, EmptyState, ErrorText, Input, Label, Notice, PageHeader, StatusBadge, timeAgo } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { Benchmark, Project, Scan } from "@/lib/types";

function ProviderTile({ active, onClick, icon, title, hint }: { active: boolean; onClick: () => void; icon: React.ReactNode; title: string; hint: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex flex-1 items-center gap-3 rounded-xl border p-3 text-left transition ${
        active ? "border-forest-600 bg-lime-200/40 ring-2 ring-lime-300" : "border-line bg-white hover:bg-canvas"
      }`}
    >
      <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-white text-ink ring-1 ring-line">{icon}</span>
      <span>
        <span className="block text-sm font-semibold">{title}</span>
        <span className="block text-xs text-muted">{hint}</span>
      </span>
      {active && <CheckCircle className="ml-auto h-5 w-5 text-forest-600" />}
    </button>
  );
}

function ConnectRepository({ project, onDone }: { project: Project; onDone: () => void }) {
  const [provider, setProvider] = useState<"github" | "local">("github");
  const [repository, setRepository] = useState("");
  const [benchmark, setBenchmark] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { data: benchmarks } = usePoll<Benchmark[]>("/api/benchmarks/", 60000, false);

  async function connect(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api(`/api/projects/${project.id}/repository/`, {
        method: "POST",
        json: provider === "github" ? { provider, repository } : { provider, benchmark },
      });
      onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not connect the repository.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardTitle>{project.repository ? "Change repository" : "Connect a repository"}</CardTitle>
      <form onSubmit={connect} className="flex flex-col gap-4">
        <div className="flex flex-col gap-2 sm:flex-row">
          <ProviderTile active={provider === "github"} onClick={() => setProvider("github")} icon={<Github className="h-5 w-5" />} title="GitHub" hint="A repository you own" />
          <ProviderTile active={provider === "local"} onClick={() => setProvider("local")} icon={<Book className="h-5 w-5" />} title="Practice app" hint="Built-in vulnerable demo" />
        </div>
        {provider === "github" ? (
          <div>
            <Label>Repository</Label>
            <Input value={repository} onChange={(e) => setRepository(e.target.value)} placeholder="your-name/your-app" required />
            <p className="mt-1.5 text-xs text-muted">
              Uses your own GitHub token from{" "}
              <Link href="/settings/" className="font-medium text-forest-700 underline">
                Settings → GitHub
              </Link>
              . Only repositories it can push to are accepted.
            </p>
          </div>
        ) : (
          <div>
            <Label>Practice app</Label>
            <select
              className="w-full rounded-xl border border-line bg-white px-3.5 py-2 text-sm outline-none focus:border-forest-500 focus:ring-2 focus:ring-lime-300"
              value={benchmark}
              onChange={(e) => setBenchmark(e.target.value)}
              required
            >
              <option value="">Choose…</option>
              {benchmarks?.map((b) => (
                <option key={b.name} value={b.name}>
                  {b.title}
                </option>
              ))}
            </select>
          </div>
        )}
        <ErrorText error={error} />
        <div>
          <Button type="submit" disabled={busy}>
            {busy ? "Checking access…" : "Connect"}
          </Button>
        </div>
      </form>
    </Card>
  );
}

function scanSummary(scan: Scan) {
  const c = scan.finding_counts ?? {};
  const total = Object.values(c).reduce((a, b) => a + b, 0);
  const bits = [`${total} finding${total === 1 ? "" : "s"}`];
  if (c.fixed) bits.push(`${c.fixed} to review`);
  if (c.pr_opened) bits.push(`${c.pr_opened} PR`);
  return bits.join(" · ");
}

function ProjectDetail({ id }: { id: string }) {
  const router = useRouter();
  const { data: project, reload, error } = usePoll<Project>(`/api/projects/${id}/`, 10000);
  const { data: scans } = usePoll<Scan[]>(`/api/scans/?project=${id}`, 5000);
  const [scanError, setScanError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [changing, setChanging] = useState(false);
  const [starting, setStarting] = useState(false);

  async function startScan() {
    setScanError(null);
    setStarting(true);
    try {
      const scan = await api<Scan>("/api/scans/", { method: "POST", json: { project: Number(id) } });
      router.push(`/scans/${scan.id}/`);
    } catch (e) {
      setScanError(e instanceof ApiError ? e.message : "Could not start the scan.");
      setStarting(false);
    }
  }

  function connected() {
    setChanging(false);
    setNotice("Repository connected. Press “Start scan”, no setup needed.");
    reload();
  }

  if (error) return <ErrorText error={error.message} />;
  if (!project) return <p className="text-sm text-muted">Loading…</p>;
  const repo = project.repository;
  const ready = Boolean(repo?.authorized_at);

  return (
    <>
      <PageHeader
        title={project.name}
        crumbs={[{ label: "Overview", href: "/projects/" }, { label: project.name }]}
        subtitle={repo ? `${repo.owner}/${repo.name}` : "No repository connected yet"}
      >
        {ready && (
          <Button onClick={startScan} disabled={starting}>
            <Radar /> {starting ? "Starting…" : "Start scan"}
          </Button>
        )}
      </PageHeader>

      <div className="mb-4 flex flex-col gap-3">
        {notice && <Notice>✓ {notice}</Notice>}
        <ErrorText error={scanError} />
      </div>

      <div className="grid gap-5 lg:grid-cols-5">
        <div className="flex min-w-0 flex-col gap-5 lg:col-span-3">
          {repo && !changing && (
            <Card>
              <div className="flex flex-wrap items-center gap-4">
                <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-forest-900 text-white">
                  {repo.provider === "github" ? <Github className="h-6 w-6" /> : <Book className="h-6 w-6" />}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-lg font-semibold">{repo.name}</span>
                    {ready && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-700 ring-1 ring-emerald-200">
                        <CheckCircle className="h-3.5 w-3.5" /> Connected
                      </span>
                    )}
                  </div>
                  <div className="text-sm text-muted">
                    {repo.owner} · branch {repo.default_branch || "main"} · {repo.provider === "github" ? "GitHub" : "practice app"}
                  </div>
                </div>
                <button className="text-sm text-muted underline-offset-2 hover:text-ink hover:underline" onClick={() => setChanging(true)}>
                  Change
                </button>
              </div>
              {ready && (
                <div className="mt-5 flex flex-wrap items-center gap-4 rounded-xl bg-lime-200/35 p-4">
                  <Shield className="h-6 w-6 text-forest-700" />
                  <div className="min-w-0 flex-1 text-sm">
                    <div className="font-medium">Ready to scan</div>
                    <div className="text-muted">VibeShield installs, runs and tests your app in an isolated sandbox. Nothing to configure.</div>
                  </div>
                  <Button onClick={startScan} disabled={starting}>
                    {starting ? "Starting…" : "Start scan"} <Arrow />
                  </Button>
                </div>
              )}
            </Card>
          )}
          {(!repo || changing) && <ConnectRepository project={project} onDone={connected} />}
          <SecurityMemory id={id} />
        </div>

        <Card className="min-w-0 lg:col-span-2">
          <CardTitle>Scan history</CardTitle>
          {scans?.length ? (
            <ul className="flex flex-col gap-2">
              {scans.map((scan) => (
                <li key={scan.id}>
                  <Link href={`/scans/${scan.id}/`} className="flex items-center gap-3 rounded-xl border border-line p-3 transition hover:border-forest-500/50 hover:bg-lime-200/20">
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-medium">Scan #{scan.id}</div>
                      <div className="truncate text-xs text-muted">
                        {timeAgo(scan.created_at)} · {scanSummary(scan)}
                      </div>
                    </div>
                    <StatusBadge status={scan.status} />
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState icon={<Radar className="h-5 w-5" />} title="No scans yet">
              {ready ? "Press Start scan to run the first one." : "Connect a repository first."}
            </EmptyState>
          )}
        </Card>
      </div>

      <div className="mt-5">
        <ScanSettingsForm key={project.id} project={project} onSaved={reload} />
      </div>
    </>
  );
}

type SecurityRules = {
  rules: { id: number; title: string; rule: string; example: string; category: string; cwe_id: string }[];
  files: string[];
  preview: string;
};

/** Feature 19: rules learned from verified fixes, shipped to AI assistants inside approved PRs. */
function SecurityMemory({ id }: { id: string }) {
  const { data } = usePoll<SecurityRules>(`/api/projects/${id}/security-rules/`, 15000);
  if (!data) return null;
  return (
    <Card>
      <CardTitle>AI security memory</CardTitle>
      <p className="mb-3 text-sm text-muted">
        Rules learned from verified fixes. Approved pull requests add them to {data.files.join(", ")} so AI coding
        assistants don&apos;t repeat the mistake.
      </p>
      {data.rules.length ? (
        <ol className="flex flex-col gap-2">
          {data.rules.map((rule, i) => (
            <li key={rule.id} className="flex gap-3 rounded-xl bg-canvas p-3 text-sm">
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-lime-300 text-xs font-bold text-forest-900">{i + 1}</span>
              <div>
                <div className="font-medium">{rule.title}</div>
                <p className="text-muted">{rule.rule}</p>
              </div>
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-sm text-muted">No rules yet. They appear when a fix is verified.</p>
      )}
    </Card>
  );
}

function ProjectPageContent() {
  const params = useParams<{ id: string }>();
  return <Shell>{() => <ProjectDetail id={params.id} />}</Shell>;
}

export default function ProjectPage() {
  // useParams() is runtime data: keep it inside a Suspense boundary (Next.js 16 cacheComponents).
  return (
    <Suspense fallback={<p className="p-8 text-sm text-muted">Loading…</p>}>
      <ProjectPageContent />
    </Suspense>
  );
}
