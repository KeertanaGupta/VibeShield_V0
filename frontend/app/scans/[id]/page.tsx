"use client";

import { useParams } from "next/navigation";
import { Suspense } from "react";

import FindingTable from "@/components/finding-table";
import { Bug, CheckCircle, Clock, Download, GitPR, Wrench } from "@/components/icons";
import Pipeline, { STAGES, progressPercent, stageStates } from "@/components/pipeline";
import Shell from "@/components/shell";
import { Button, Card, CardTitle, ErrorText, PageHeader, ProgressRing, StatTile, StatusBadge, duration, timeAgo } from "@/components/ui";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { AgentTask, Finding, Scan } from "@/lib/types";

const ACTIVE = new Set(["queued", "running"]);

const TASK_TEXT: Record<string, string> = {
  PREPARE_REPOSITORY: "Cloning the repository",
  MAP_APPLICATION: "Mapping the app: frameworks, routes, dependencies",
  RUN_STATIC_SCANS: "Running Semgrep, gitleaks and osv-scanner",
  ANALYZE_FINDINGS: "Sorting and de-duplicating scanner results",
  INVESTIGATE_FINDING: "Investigating a finding in the code",
  VALIDATE_FINDING: "Trying the attack in the sandbox",
  GENERATE_PATCH: "Writing a fix",
  RUN_TESTS: "Testing the fix: app start, your tests, attack replay",
  RECORD_VERIFICATION: "Recording the verification result",
  HUMAN_REVIEW: "Waiting for your approval",
  CREATE_PULL_REQUEST: "Opening a pull request",
};

function clock(iso: string | null) {
  return iso ? new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "--:--:--";
}

function AgentsPanel({ tasks, scan }: { tasks: AgentTask[]; scan: Scan }) {
  const states = stageStates(tasks, scan);
  const agents = STAGES.filter((s) => s.key !== "review" && s.key !== "pr"); // the six agents
  return (
    <ul className="flex flex-col gap-2">
      {agents.map((stage) => {
        const own = tasks.filter((t) => stage.types.includes(t.type));
        const first = own.map((t) => t.started_at).filter(Boolean).sort()[0] ?? null;
        const last = own.map((t) => t.finished_at).filter(Boolean).sort().at(-1) ?? null;
        const state = states[stage.key];
        const label =
          state === "running" ? "Running" : state === "done" ? "Completed" : state === "skipped" ? "Not needed" : state === "waiting" ? "Waiting" : "Queued";
        const color =
          state === "running" ? "text-amber-600" : state === "done" ? "text-emerald-700" : "text-zinc-400";
        return (
          <li key={stage.key} className="flex items-center gap-3 rounded-xl border border-line px-3 py-2.5">
            <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${state === "done" ? "bg-lime-200 text-forest-800" : state === "running" ? "bg-amber-50 text-amber-600" : "bg-canvas text-zinc-400"}`}>
              {state === "done" ? <CheckCircle /> : <Clock />}
            </span>
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium">{stage.agent}</div>
              <div className="truncate text-xs text-muted">
                {own.length ? `${own.length} task${own.length === 1 ? "" : "s"}` : "No tasks"}
                {first ? ` · ${duration(first, state === "running" ? null : last)}` : ""}
              </div>
            </div>
            <span className={`text-xs font-medium ${color}`}>{label}</span>
          </li>
        );
      })}
    </ul>
  );
}

function ActivityLog({ tasks }: { tasks: AgentTask[] }) {
  const recent = [...tasks].sort((a, b) => b.id - a.id).slice(0, 14);
  return (
    <div className="max-h-80 overflow-auto rounded-xl bg-forest-950 p-4 font-mono text-xs leading-6 text-emerald-50/80">
      {recent.length ? (
        recent.map((t) => (
          <div key={t.id} className="flex gap-3">
            <span className="text-emerald-50/35">[{clock(t.started_at ?? t.created_at)}]</span>
            <span className="min-w-0 flex-1 truncate">
              {TASK_TEXT[t.type] ?? t.type}
              {t.finding ? <span className="text-emerald-50/40"> (F-{t.finding})</span> : null}
            </span>
            <span
              className={
                t.status === "completed"
                  ? "text-lime-300"
                  : t.status === "running" || t.status === "queued"
                    ? "text-amber-300"
                    : t.status === "waiting_approval"
                      ? "text-amber-200"
                      : t.status === "failed"
                        ? "text-red-300"
                        : "text-emerald-50/40"
              }
            >
              {t.status === "waiting_approval" ? "your turn" : t.status}
            </span>
          </div>
        ))
      ) : (
        <span className="text-emerald-50/40">Starting…</span>
      )}
    </div>
  );
}

function ScanDetail({ id }: { id: string }) {
  const { data: scan, reload } = usePoll<Scan>(`/api/scans/${id}/`, 3000);
  const active = scan ? ACTIVE.has(scan.status) : true;
  const { data: findings } = usePoll<Finding[]>(`/api/scans/${id}/findings/`, 3000, active);
  const { data: tasks } = usePoll<AgentTask[]>(`/api/scans/${id}/tasks/`, 3000, active);

  async function cancel() {
    await api(`/api/scans/${id}/cancel/`, { method: "POST" });
    reload();
  }

  if (!scan) return <p className="text-sm text-muted">Loading…</p>;
  const counts = scan.finding_counts ?? {};
  const current = [...(tasks ?? [])].reverse().find((t) => t.status === "running" || t.status === "queued");
  const percent = progressPercent(tasks, scan);

  return (
    <>
      <PageHeader
        crumbs={[{ label: "Scans", href: "/scans/" }, { label: scan.project_name, href: `/projects/${scan.project}/` }, { label: `#${scan.id}` }]}
        title={<span className="flex flex-wrap items-center gap-3">Security scan #{scan.id} <StatusBadge status={scan.status} /></span>}
        subtitle={
          <>
            {scan.repository}
            {scan.commit_sha && <span className="font-mono"> @ {scan.commit_sha.slice(0, 8)}</span>} · started {timeAgo(scan.started_at)} · {duration(scan.started_at, scan.finished_at)}
          </>
        }
      >
        {active ? (
          <Button variant="secondary" onClick={cancel}>
            Cancel scan
          </Button>
        ) : (
          <>
            <a className="inline-flex items-center gap-2 rounded-xl bg-forest-800 px-4 py-2 text-sm font-medium text-white hover:bg-forest-700" href={`/api/scans/${id}/report/?output=pdf`}>
              <Download /> Report (PDF)
            </a>
            <a className="rounded-xl border border-line bg-white px-3 py-2 text-sm hover:bg-canvas" href={`/api/scans/${id}/report/`} target="_blank" rel="noreferrer">
              HTML
            </a>
            <a className="rounded-xl border border-line bg-white px-3 py-2 text-sm hover:bg-canvas" href={`/api/scans/${id}/report/?output=json&download=1`}>
              JSON
            </a>
          </>
        )}
      </PageHeader>

      <Card>
        <div className="flex flex-col gap-6 md:flex-row md:items-center">
          <div className="min-w-0 flex-1">
            <Pipeline tasks={tasks} scan={scan} />
            <div className="mt-5 flex items-center gap-3 rounded-xl bg-canvas px-4 py-3 text-sm">
              <Clock className="h-4 w-4 text-muted" />
              <span className="text-muted">{active ? "Now:" : "Result:"}</span>
              <span className="font-medium">
                {active
                  ? current
                    ? TASK_TEXT[current.type] ?? current.type
                    : "Starting…"
                  : scan.status === "awaiting_review"
                    ? `${counts.fixed ?? 0} verified fix${counts.fixed === 1 ? "" : "es"} waiting for your approval`
                    : scan.status === "completed"
                      ? "Finished"
                      : scan.status === "cancelled"
                        ? "Cancelled"
                        : "Stopped"}
              </span>
            </div>
          </div>
          <div className="flex justify-center">
            <ProgressRing percent={percent} label={active ? "running" : "done"} />
          </div>
        </div>
        {scan.error?.message && <div className="mt-4"><ErrorText error={scan.error.message} /></div>}
      </Card>

      <div className="mt-5 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Ready for your review" value={counts.fixed ?? 0} icon={<Bug />} tone={counts.fixed ? "attention" : "neutral"} />
        <StatTile label="Manual fix needed" value={(counts.manual_fix ?? 0) + (counts.fix_failed ?? 0)} icon={<Wrench />} />
        <StatTile label="Pull requests opened" value={(counts.pr_opened ?? 0) + (counts.approved ?? 0)} icon={<GitPR />} tone="good" />
        <StatTile label="Dismissed as not real" value={(counts.rejected ?? 0) + (counts.unvalidated ?? 0)} icon={<CheckCircle />} />
      </div>

      <Card className="mt-5">
        <CardTitle>Findings</CardTitle>
        <FindingTable findings={findings} emptyText={active ? "No findings yet. The agents are still working." : "No findings. Nice!"} />
      </Card>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <Card className="min-w-0">
          <CardTitle>Agents</CardTitle>
          <AgentsPanel tasks={tasks ?? []} scan={scan} />
        </Card>
        <Card className="min-w-0">
          <CardTitle>Live activity</CardTitle>
          <ActivityLog tasks={tasks ?? []} />
        </Card>
      </div>
    </>
  );
}

function ScanPageContent() {
  const params = useParams<{ id: string }>();
  return <Shell>{() => <ScanDetail id={params.id} />}</Shell>;
}

export default function ScanPage() {
  // useParams() is runtime data: keep it inside a Suspense boundary (Next.js 16 cacheComponents).
  return (
    <Suspense fallback={<p className="p-8 text-sm text-muted">Loading…</p>}>
      <ScanPageContent />
    </Suspense>
  );
}
