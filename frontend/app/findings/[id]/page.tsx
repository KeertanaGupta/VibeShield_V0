"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Suspense, useState } from "react";

import DiffView from "@/components/diff-view";
import Shell from "@/components/shell";
import { Button, Card, ErrorText, PageHeader, Severity, StatusBadge } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { Evidence, FindingDetail } from "@/lib/types";

const TERMINAL = new Set(["rejected", "unvalidated", "fix_failed", "patch_rejected", "pr_opened", "error"]);

function ProofCard({ finding }: { finding: FindingDetail }) {
  const proof = finding.proof;
  if (!proof) return null;
  const request = proof.exploit_request;
  return (
    <Card>
      <h2 className="mb-3 font-medium">Proof</h2>
      {request ? (
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="sm:col-span-3 font-mono text-sm">
            {request.method} {request.path}{" "}
            <span className="text-zinc-500">as {request.as_user ?? "anonymous"}</span>
          </div>
          <Stat label="Before the fix" value={proof.status_before} bad />
          <Stat label="After the fix" value={proof.status_after} />
          <div className="text-sm text-zinc-500">
            Reproduced in an isolated sandbox, then replayed against the patched app.
          </div>
        </div>
      ) : proof.regression ? (
        <p className="text-sm">{String(proof.regression.after ?? "")}</p>
      ) : (
        <p className="text-sm text-zinc-500">No runtime exploit (static evidence).</p>
      )}
    </Card>
  );
}

function Stat({ label, value, bad }: { label: string; value: number | null; bad?: boolean }) {
  const color = value == null ? "text-zinc-400" : bad ? "text-red-600" : "text-emerald-600";
  return (
    <div className="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
      <div className="text-xs text-zinc-500">{label}</div>
      <div className={`text-2xl font-semibold ${color}`}>{value ?? "—"}</div>
    </div>
  );
}

function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <Card>
      <h2 className="mb-3 font-medium">Evidence</h2>
      <ul className="divide-y divide-zinc-200 text-sm dark:divide-zinc-800">
        {evidence.map((e) => (
          <li key={e.id} className="py-2">
            <button className="flex w-full items-start gap-3 text-left" onClick={() => setOpen(open === e.id ? null : e.id)}>
              <span
                className={`mt-0.5 w-16 shrink-0 text-xs font-semibold uppercase ${
                  e.supports === "for" ? "text-red-600" : e.supports === "against" ? "text-emerald-600" : "text-zinc-400"
                }`}
              >
                {e.supports}
              </span>
              <span className="w-28 shrink-0 text-xs text-zinc-500">{e.kind.replaceAll("_", " ")}</span>
              <span>{e.content.summary ?? ""}</span>
            </button>
            {open === e.id && (
              <pre className="mt-2 max-h-80 overflow-auto rounded bg-zinc-100 p-2 text-xs dark:bg-zinc-950">
                {JSON.stringify(e.content, null, 2)}
              </pre>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

function Review({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function decide(decision: "approved" | "rejected") {
    setBusy(true);
    setError(null);
    try {
      await api(`/api/findings/${finding.id}/review/`, { method: "POST", json: { decision, comment } });
      onDone();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Review failed.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="border-amber-300 dark:border-amber-800">
      <h2 className="mb-1 font-medium">Human review</h2>
      <p className="mb-3 text-sm text-zinc-500">
        The fix was verified in the sandbox. Approve to open a pull request; nothing is pushed before you approve.
      </p>
      <textarea
        className="mb-3 w-full rounded-md border border-zinc-300 bg-white p-2 text-sm dark:border-zinc-700 dark:bg-zinc-950"
        rows={2}
        placeholder="Optional comment"
        value={comment}
        onChange={(e) => setComment(e.target.value)}
      />
      <div className="flex gap-2">
        <Button onClick={() => decide("approved")} disabled={busy}>
          Approve &amp; open PR
        </Button>
        <Button variant="secondary" onClick={() => decide("rejected")} disabled={busy}>
          Reject
        </Button>
      </div>
      <ErrorText error={error} />
    </Card>
  );
}

function FindingView({ id }: { id: string }) {
  const { data: finding, reload } = usePoll<FindingDetail>(`/api/findings/${id}/`, 4000);
  if (!finding) return <p className="text-sm text-zinc-500">Loading…</p>;
  const patch = finding.patches.at(-1);
  const tests = finding.test_runs.filter((t) => !patch || t.patch === patch.id);
  const pr = finding.pull_requests.at(-1);

  return (
    <>
      <PageHeader title={finding.title} back={{ href: `/scans/${finding.scan}/`, label: `Scan #${finding.scan}` }} />
      <div className="mb-4 flex flex-wrap items-center gap-3 text-sm">
        <Severity level={finding.severity} />
        <StatusBadge status={finding.status} />
        <span className="text-zinc-500">{finding.category.replaceAll("_", " ")}</span>
        <span>
          {finding.owasp_category} · {finding.cwe_id}
        </span>
        <span className="font-mono text-xs">
          {finding.route ? `${finding.http_method} ${finding.route} · ` : ""}
          {finding.file_path}
          {finding.start_line ? `:${finding.start_line}` : ""}
        </span>
        <span className="text-zinc-500">confidence {Math.round(finding.confidence * 100)}%</span>
      </div>

      <div className="flex flex-col gap-4">
        {finding.review_pending && <Review finding={finding} onDone={reload} />}
        {pr && (
          <Card>
            <h2 className="mb-1 font-medium">Pull request</h2>
            {pr.url ? (
              <a className="text-sm text-sky-600 underline" href={pr.url} target="_blank" rel="noreferrer">
                #{pr.number} · {pr.branch_name}
              </a>
            ) : (
              <p className="text-sm">
                <StatusBadge status={pr.status} /> {pr.status === "exported" ? "Local benchmark: the approved patch was exported as a .patch file." : pr.error?.message}
              </p>
            )}
          </Card>
        )}
        <ProofCard finding={finding} />
        {patch && (
          <Card>
            <div className="mb-2 flex items-center justify-between">
              <h2 className="font-medium">
                Patch v{patch.version} <StatusBadge status={patch.status} />
              </h2>
              <span className="text-xs text-zinc-500">{patch.files_changed.join(", ")}</span>
            </div>
            <p className="mb-3 text-sm">{patch.rationale}</p>
            <DiffView diff={patch.diff} />
          </Card>
        )}
        {tests.length > 0 && (
          <Card>
            <h2 className="mb-2 font-medium">Tests on the patched app</h2>
            <ul className="text-sm">
              {tests.map((t) => (
                <li key={t.id} className="flex gap-3 py-1">
                  <span className="w-40">{t.kind.replaceAll("_", " ")}</span>
                  <span className={t.passed ? "text-emerald-600" : t.passed === false ? "text-red-600" : "text-zinc-400"}>
                    {t.passed ? "passed" : t.passed === false ? "failed" : "skipped"}
                  </span>
                  <span className="text-xs text-zinc-500">{JSON.stringify(t.summary.summary ?? t.summary.after ?? "")}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}
        <EvidenceList evidence={finding.evidence} />
        <Card>
          <h2 className="mb-2 font-medium">Agent tasks</h2>
          <ul className="text-sm">
            {finding.tasks.map((t) => (
              <li key={t.id} className="flex items-center gap-3 py-1">
                <span className="w-14 font-mono text-xs text-zinc-400">T-{t.id}</span>
                <span className="w-56">{t.type}</span>
                <StatusBadge status={t.status} />
              </li>
            ))}
          </ul>
          {!TERMINAL.has(finding.status) && <p className="mt-2 text-xs text-zinc-400">Updating automatically…</p>}
        </Card>
        <p className="text-xs text-zinc-400">
          <Link href={`/projects/${finding.project}/`} className="underline">
            Back to project
          </Link>
        </p>
      </div>
    </>
  );
}

function FindingPageContent() {
  const params = useParams<{ id: string }>();
  return <Shell>{() => <FindingView id={params.id} />}</Shell>;
}

export default function FindingPage() {
  // useParams() is runtime data: keep it inside a Suspense boundary (Next.js 16 cacheComponents).
  return (
    <Suspense fallback={<p className="p-8 text-sm text-zinc-500">Loading…</p>}>
      <FindingPageContent />
    </Suspense>
  );
}
