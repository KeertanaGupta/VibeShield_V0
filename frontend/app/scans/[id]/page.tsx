"use client";

import Link from "next/link";
import { Suspense } from "react";
import { useParams } from "next/navigation";

import Shell from "@/components/shell";
import { Button, Card, PageHeader, Severity, StatusBadge, timeAgo } from "@/components/ui";
import { api } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { AgentTask, Finding, Scan } from "@/lib/types";

const PHASES = ["preparing", "mapping", "detecting", "processing_findings", "done"];
const ACTIVE = new Set(["queued", "running"]);

function PhaseBar({ scan }: { scan: Scan }) {
  const current = PHASES.indexOf(scan.phase);
  return (
    <ol className="flex flex-wrap gap-2 text-xs">
      {PHASES.map((phase, index) => (
        <li
          key={phase}
          className={`rounded px-2 py-1 ${
            index < current || scan.phase === "done"
              ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300"
              : index === current
                ? "bg-blue-100 text-blue-800 dark:bg-blue-950 dark:text-blue-300"
                : "bg-zinc-100 text-zinc-500 dark:bg-zinc-800"
          }`}
        >
          {phase.replaceAll("_", " ")}
        </li>
      ))}
    </ol>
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

  if (!scan) return <p className="text-sm text-zinc-500">Loading…</p>;

  return (
    <>
      <PageHeader title={`Scan #${scan.id}`} back={{ href: `/projects/${scan.project}/`, label: scan.project_name }}>
        {active ? (
          <Button variant="secondary" onClick={cancel}>
            Cancel scan
          </Button>
        ) : (
          <>
            {/* Feature 17: proof-backed reports */}
            <a className="rounded-md border border-zinc-300 px-3 py-1.5 text-sm dark:border-zinc-700" href={`/api/scans/${id}/report/`} target="_blank" rel="noreferrer">
              Report (HTML)
            </a>
            <a className="rounded-md border border-zinc-300 px-3 py-1.5 text-sm dark:border-zinc-700" href={`/api/scans/${id}/report/?output=pdf`}>
              PDF
            </a>
            <a className="rounded-md border border-zinc-300 px-3 py-1.5 text-sm dark:border-zinc-700" href={`/api/scans/${id}/report/?output=json&download=1`}>
              JSON
            </a>
          </>
        )}
      </PageHeader>

      <div className="flex flex-col gap-4">
        <Card>
          <div className="mb-3 flex flex-wrap items-center gap-3">
            <StatusBadge status={scan.status} />
            <span className="text-sm text-zinc-500">
              {scan.repository} {scan.commit_sha && `@ ${scan.commit_sha.slice(0, 10)}`}
            </span>
            <span className="ml-auto text-xs text-zinc-400">
              started {timeAgo(scan.started_at)} · {scan.llm_tokens_used.toLocaleString()} LLM tokens
            </span>
          </div>
          <PhaseBar scan={scan} />
          {scan.error?.message && <p className="mt-3 text-sm text-red-600">{scan.error.message}</p>}
        </Card>

        <Card>
          <h2 className="mb-3 font-medium">Findings</h2>
          {findings?.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-zinc-500">
                  <tr>
                    <th className="py-1 pr-3">Severity</th>
                    <th className="py-1 pr-3">Finding</th>
                    <th className="py-1 pr-3">Location</th>
                    <th className="py-1 pr-3">OWASP / CWE</th>
                    <th className="py-1 pr-3">Confidence</th>
                    <th className="py-1">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800">
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td className="py-2 pr-3">
                        <Severity level={f.severity} />
                      </td>
                      <td className="py-2 pr-3">
                        <Link href={`/findings/${f.id}/`} className="hover:underline">
                          {f.title}
                        </Link>
                        <div className="text-xs text-zinc-500">{f.category.replaceAll("_", " ")}</div>
                      </td>
                      <td className="py-2 pr-3 font-mono text-xs">
                        {f.route ? `${f.http_method} ${f.route}` : `${f.file_path}${f.start_line ? `:${f.start_line}` : ""}`}
                      </td>
                      <td className="py-2 pr-3 text-xs">
                        {f.owasp_category} {f.cwe_id}
                      </td>
                      <td className="py-2 pr-3 text-xs">{Math.round(f.confidence * 100)}%</td>
                      <td className="py-2">
                        <StatusBadge status={f.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-sm text-zinc-500">{active ? "No findings yet…" : "No findings."}</p>
          )}
        </Card>

        <Card>
          <h2 className="mb-3 font-medium">Agent activity</h2>
          <ul className="divide-y divide-zinc-200 text-sm dark:divide-zinc-800">
            {tasks?.map((task) => (
              <li key={task.id} className="flex flex-wrap items-center gap-3 py-2">
                <span className="w-14 font-mono text-xs text-zinc-400">T-{task.id}</span>
                <span className="font-medium">{task.type}</span>
                <span className="text-xs text-zinc-500">{task.agent ?? "system"}</span>
                {task.finding && <span className="text-xs text-zinc-500">F-{task.finding}</span>}
                <span className="text-xs text-zinc-400">
                  attempt {task.attempt}/{task.max_attempts}
                  {task.runs.length > 0 && ` · ${task.runs.reduce((n, r) => n + r.prompt_tokens + r.completion_tokens, 0)} tokens`}
                </span>
                <span className="ml-auto">
                  <StatusBadge status={task.status} />
                </span>
                {task.error?.message && <p className="w-full text-xs text-red-600">{task.error.message}</p>}
              </li>
            ))}
          </ul>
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
    <Suspense fallback={<p className="p-8 text-sm text-zinc-500">Loading…</p>}>
      <ScanPageContent />
    </Suspense>
  );
}
