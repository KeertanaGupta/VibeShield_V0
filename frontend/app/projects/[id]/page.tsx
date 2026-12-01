"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { Suspense, useState } from "react";

import Shell from "@/components/shell";
import { Button, Card, ErrorText, Input, Label, PageHeader, StatusBadge, timeAgo } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { Benchmark, Project, Scan } from "@/lib/types";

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
      <h2 className="mb-3 font-medium">{project.repository ? "Change repository" : "Connect a repository"}</h2>
      <form onSubmit={connect} className="flex flex-col gap-3">
        <div className="flex gap-4 text-sm">
          <label className="flex items-center gap-1.5">
            <input type="radio" checked={provider === "github"} onChange={() => setProvider("github")} /> GitHub
          </label>
          <label className="flex items-center gap-1.5">
            <input type="radio" checked={provider === "local"} onChange={() => setProvider("local")} /> Benchmark app
          </label>
        </div>
        {provider === "github" ? (
          <div>
            <Label>Repository (owner/name or URL)</Label>
            <Input value={repository} onChange={(e) => setRepository(e.target.value)} placeholder="you/your-app" required />
            <p className="mt-1 text-xs text-zinc-500">
              Only repositories your GitHub account can push to are accepted. VibeShield checks this with the token in
              <code className="mx-1">.env</code>.
            </p>
          </div>
        ) : (
          <div>
            <Label>Benchmark app (intentionally vulnerable, local only)</Label>
            <select
              className="w-full rounded-md border border-zinc-300 bg-white px-3 py-1.5 text-sm dark:border-zinc-700 dark:bg-zinc-950"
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

function ProjectDetail({ id }: { id: string }) {
  const router = useRouter();
  const { data: project, reload, error } = usePoll<Project>(`/api/projects/${id}/`, 10000);
  const { data: scans } = usePoll<Scan[]>(`/api/scans/?project=${id}`, 5000);
  const [scanError, setScanError] = useState<string | null>(null);

  async function startScan() {
    setScanError(null);
    try {
      const scan = await api<Scan>("/api/scans/", { method: "POST", json: { project: Number(id) } });
      router.push(`/scans/${scan.id}/`);
    } catch (e) {
      setScanError(e instanceof ApiError ? e.message : "Could not start the scan.");
    }
  }

  if (error) return <ErrorText error={error.message} />;
  if (!project) return <p className="text-sm text-zinc-500">Loading…</p>;
  const repo = project.repository;

  return (
    <>
      <PageHeader title={project.name} back={{ href: "/projects/", label: "Projects" }}>
        <Button onClick={startScan} disabled={!repo?.authorized_at}>
          Start scan
        </Button>
      </PageHeader>
      <ErrorText error={scanError} />
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="flex flex-col gap-4">
          <Card>
            <h2 className="mb-2 font-medium">Repository</h2>
            {repo ? (
              <dl className="grid grid-cols-[8rem_1fr] gap-y-1 text-sm">
                <dt className="text-zinc-500">Source</dt>
                <dd>{repo.provider === "local" ? "Benchmark app" : "GitHub"}</dd>
                <dt className="text-zinc-500">Name</dt>
                <dd>
                  {repo.owner}/{repo.name}
                </dd>
                <dt className="text-zinc-500">Branch</dt>
                <dd>{repo.default_branch}</dd>
                <dt className="text-zinc-500">Authorized</dt>
                <dd>{repo.authorized_at ? `yes (${String(repo.authorization_evidence.method ?? "")})` : "no"}</dd>
              </dl>
            ) : (
              <p className="text-sm text-zinc-500">None yet.</p>
            )}
          </Card>
          <ConnectRepository project={project} onDone={reload} />
        </div>
        <Card>
          <h2 className="mb-2 font-medium">Scans</h2>
          {scans?.length ? (
            <ul className="divide-y divide-zinc-200 dark:divide-zinc-800">
              {scans.map((scan) => (
                <li key={scan.id}>
                  <Link href={`/scans/${scan.id}/`} className="flex items-center justify-between py-2 text-sm hover:underline">
                    <span>
                      Scan #{scan.id} · {timeAgo(scan.created_at)}
                    </span>
                    <StatusBadge status={scan.status} />
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-zinc-500">No scans yet.</p>
          )}
        </Card>
      </div>
      <SecurityMemory id={id} />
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
    <Card className="mt-4">
      <h2 className="font-medium">AI security memory</h2>
      <p className="mb-3 text-sm text-zinc-500">
        Rules learned from verified fixes. On approval they are written into {data.files.map((f) => f).join(", ")} (a
        VibeShield-managed section) so AI coding assistants do not repeat the mistake.
      </p>
      {data.rules.length ? (
        <ol className="list-decimal space-y-2 pl-5 text-sm">
          {data.rules.map((rule) => (
            <li key={rule.id}>
              <span className="font-medium">{rule.title}</span>{" "}
              <span className="text-xs text-zinc-500">
                {rule.category.replaceAll("_", " ")} · {rule.cwe_id}
              </span>
              <p>{rule.rule}</p>
              {rule.example && <p className="text-xs text-zinc-500">{rule.example}</p>}
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-sm text-zinc-500">No rules yet — they appear when a fix is verified.</p>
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
    <Suspense fallback={<p className="p-8 text-sm text-zinc-500">Loading…</p>}>
      <ProjectPageContent />
    </Suspense>
  );
}
