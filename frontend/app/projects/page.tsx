"use client";

import Link from "next/link";
import { useState } from "react";

import FindingTable from "@/components/finding-table";
import { Arrow, Bug, Folder, Github, GitPR, Plus, Radar, Wrench } from "@/components/icons";
import Pipeline, { progressPercent } from "@/components/pipeline";
import Shell from "@/components/shell";
import { Button, Card, CardTitle, EmptyState, ErrorText, Input, PageHeader, StatTile, StatusBadge, timeAgo } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { AgentTask, FindingSummary, Project, Scan, User } from "@/lib/types";

function greeting() {
  const hour = new Date().getHours();
  return hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";
}

function NewProject({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function create(event: React.FormEvent) {
    event.preventDefault();
    setError(null);
    try {
      await api("/api/projects/", { method: "POST", json: { name } });
      setName("");
      onCreated();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not create project.");
    }
  }

  return (
    <form onSubmit={create} className="flex h-full flex-col justify-center gap-3 rounded-2xl border border-dashed border-forest-500/40 bg-lime-200/25 p-5">
      <div className="flex items-center gap-2 font-medium text-forest-800">
        <Plus /> New project
      </div>
      <div className="flex gap-2">
        <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. my-app" required />
        <Button type="submit">Create</Button>
      </div>
      <ErrorText error={error} />
    </form>
  );
}

function LatestScan({ scan }: { scan: Scan }) {
  const running = ["queued", "running"].includes(scan.status);
  const { data: tasks } = usePoll<AgentTask[]>(`/api/scans/${scan.id}/tasks/`, 4000, running);
  const percent = progressPercent(tasks, scan);
  return (
    <section className="relative overflow-hidden rounded-2xl bg-forest-900 p-6 text-white">
      <div className="pointer-events-none absolute -right-16 -top-16 h-56 w-56 rounded-full bg-lime-300/10 blur-2xl" />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="text-xs text-emerald-50/60">
            {scan.project_name} · {scan.repository}
          </div>
          <h2 className="mt-1 text-xl font-semibold">
            {running ? "Security scan in progress" : scan.status === "awaiting_review" ? "Scan finished: fixes are waiting for you" : "Latest scan"}
          </h2>
          <p className="mt-1 text-sm text-emerald-50/60">
            {running ? "Six agents are mapping, testing and fixing your app in an isolated sandbox." : `Scan #${scan.id} · ${timeAgo(scan.created_at)}`}
          </p>
        </div>
        <div className="text-right">
          {(running || scan.status === "awaiting_review" || scan.status === "completed") && (
            <div className="text-3xl font-semibold">{Math.round(percent)}%</div>
          )}
          <StatusBadge status={scan.status} />
        </div>
      </div>
      <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-white/10">
        <div
          className={`h-full rounded-full transition-all duration-700 ${["cancelled", "failed"].includes(scan.status) ? "bg-white/30" : "bg-lime-400"}`}
          style={{ width: `${["cancelled", "failed"].includes(scan.status) ? 100 : percent}%` }}
        />
      </div>
      <div className="mt-6">
        <Pipeline tasks={tasks} scan={scan} dark />
      </div>
      <Link href={`/scans/${scan.id}/`} className="mt-5 inline-flex items-center gap-2 rounded-xl bg-lime-300 px-4 py-2 text-sm font-semibold text-forest-950 hover:bg-lime-400">
        Open scan <Arrow />
      </Link>
    </section>
  );
}

function Overview({ user }: { user: User }) {
  const { data: projects, reload } = usePoll<Project[]>("/api/projects/", 10000);
  const { data: scans } = usePoll<Scan[]>("/api/scans/", 6000);
  const { data: findings } = usePoll<FindingSummary[]>("/api/findings/", 8000);

  const count = (statuses: string[]) => (findings ?? []).filter((f) => statuses.includes(f.status)).length;
  const needsReview = count(["fixed"]);
  const latest = scans?.[0];
  const attention = (findings ?? []).filter((f) => ["fixed", "manual_fix", "fix_failed", "regressed"].includes(f.status));

  return (
    <>
      <PageHeader title={`${greeting()}, ${user.username}`} subtitle="Your vibe-coded apps are under watch." />

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Projects" value={projects?.length ?? "–"} icon={<Folder />} />
        <StatTile label="Needs your review" value={needsReview} icon={<Bug />} tone={needsReview ? "attention" : "neutral"} hint="Verified fixes to approve" />
        <StatTile label="Manual fixes" value={count(["manual_fix", "fix_failed"])} icon={<Wrench />} hint="With step-by-step guidance" />
        <StatTile label="Pull requests opened" value={count(["pr_opened"])} icon={<GitPR />} tone="good" />
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-5">
        <div className="min-w-0 lg:col-span-3">
          {latest ? (
            <LatestScan scan={latest} />
          ) : (
            <Card className="h-full">
              <EmptyState icon={<Radar className="h-5 w-5" />} title="No scans yet">
                Create a project, connect a GitHub repository and press <strong>Start scan</strong>. No setup needed.
              </EmptyState>
            </Card>
          )}
        </div>
        <Card className="min-w-0 lg:col-span-2">
          <CardTitle action={<Link href="/findings/" className="text-xs font-medium text-forest-700 hover:underline">View all</Link>}>
            What needs you
          </CardTitle>
          {attention.length ? (
            <ul className="flex flex-col gap-2">
              {attention.slice(0, 5).map((f) => (
                <li key={f.id}>
                  <Link href={`/findings/${f.id}/`} className="flex items-center gap-3 rounded-xl border border-line p-3 transition hover:border-forest-500/50 hover:bg-lime-200/20">
                    <span className={`h-2 w-2 shrink-0 rounded-full ${f.status === "fixed" ? "bg-amber-400" : "bg-sky-400"}`} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{f.title}</div>
                      <div className="text-xs text-muted">
                        {f.project_name} · {f.status === "fixed" ? "Approve or reject the fix" : "Follow the fix guidance"}
                      </div>
                    </div>
                    <Arrow className="h-4 w-4 text-zinc-300" />
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-muted">Nothing needs you right now.</p>
          )}
        </Card>
      </div>

      <h2 className="mb-3 mt-8 text-[15px] font-semibold">Projects</h2>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <NewProject onCreated={reload} />
        {projects?.map((project) => (
          <Link key={project.id} href={`/projects/${project.id}/`} className="group">
            <div className="flex h-full flex-col rounded-2xl border border-line bg-white p-5 transition group-hover:border-forest-500/50 group-hover:shadow-sm">
              <div className="flex items-start justify-between gap-2">
                <h3 className="font-semibold">{project.name}</h3>
                {project.last_scan && <StatusBadge status={project.last_scan.status} />}
              </div>
              <p className="mt-2 flex items-center gap-1.5 truncate text-sm text-muted">
                {project.repository?.provider === "github" && <Github className="h-3.5 w-3.5" />}
                {project.repository
                  ? `${project.repository.owner}/${project.repository.name}`
                  : "No repository connected"}
              </p>
              <p className="mt-auto pt-4 text-xs text-zinc-400">
                {project.last_scan ? `Last scan ${timeAgo(project.last_scan.created_at)}` : "Never scanned"}
              </p>
            </div>
          </Link>
        ))}
      </div>

      {findings && findings.length > 0 && (
        <Card className="mt-8">
          <CardTitle>Latest findings across projects</CardTitle>
          <FindingTable findings={findings} showProject />
        </Card>
      )}
    </>
  );
}

export default function ProjectsPage() {
  return <Shell>{(user) => <Overview user={user} />}</Shell>;
}
