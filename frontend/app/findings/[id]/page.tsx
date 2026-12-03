"use client";

import { useParams } from "next/navigation";
import { Suspense, useState } from "react";

import DiffView from "@/components/diff-view";
import { Alert, Check, CheckCircle, Clock, GitPR, Wrench } from "@/components/icons";
import Shell from "@/components/shell";
import { Button, ButtonLink, Card, CardTitle, Chip, ErrorText, PageHeader, Severity, StatusBadge, Tabs, timeAgo } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { CATEGORY_LABELS } from "@/lib/labels";
import { usePoll } from "@/lib/hooks";
import type { Evidence, FindingDetail, TestRunRow } from "@/lib/types";

const TERMINAL = new Set(["rejected", "unvalidated", "fix_failed", "manual_fix", "patch_rejected", "pr_opened", "error"]);
const IN_PROGRESS = new Set(["candidate", "investigating", "validating", "confirmed", "patching", "testing"]);

type Guidance = { summary: string; steps: string[] };

/** The replayed attack no longer works on the fixed app (not just a status code). */
function blocked(proof: FindingDetail["proof"]): boolean {
  return (proof?.regression as { vulnerable?: boolean } | null)?.vulnerable === false;
}

function guidanceOf(evidence: Evidence[]): Guidance | undefined {
  const item = [...evidence].reverse().find((e) => e.content.fix_guidance);
  return item?.content.fix_guidance as Guidance | undefined;
}

function where(f: FindingDetail) {
  const file = `${f.file_path}${f.start_line ? `:${f.start_line}` : ""}`;
  return f.route ? `${f.http_method} ${f.route} · ${file}` : file;
}

/* ---------- the decision panel: what should I do now? ---------- */

function CheckLine({ ok, children }: { ok: boolean | null; children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2.5">
      <span className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full ${ok ? "bg-forest-600 text-white" : ok === false ? "bg-red-500 text-white" : "bg-zinc-200 text-zinc-500"}`}>
        {ok === false ? "!" : <Check className="h-3.5 w-3.5" />}
      </span>
      <span>{children}</span>
    </li>
  );
}

function ReviewPanel({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const patch = finding.patches.at(-1);
  const tests = finding.test_runs.filter((t) => !patch || t.patch === patch.id);
  const ran = tests.filter((t) => t.passed !== null);
  const proof = finding.proof;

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
    <section className="rounded-2xl border-2 border-amber-300 bg-amber-50/60 p-5">
      <div className="flex items-center gap-2 text-sm font-semibold text-amber-800">
        <Clock className="h-4 w-4" /> Your decision
      </div>
      <h2 className="mt-1 text-lg font-semibold">This fix is verified. Approve it to open a pull request.</h2>
      <ul className="mt-3 flex flex-col gap-1.5 text-sm">
        {proof?.exploit_request ? (
          <CheckLine ok={blocked(proof)}>
            {blocked(proof) ? "The attack worked before the fix and is blocked after it." : "The attack was re-tried against the fixed app."}
          </CheckLine>
        ) : (
          <CheckLine ok>The problem no longer shows up when the fixed code is scanned again.</CheckLine>
        )}
        <CheckLine ok={ran.length ? ran.every((t) => t.passed) : null}>
          {ran.length ? `${ran.filter((t) => t.passed).length} of ${ran.length} test checks passed on the fixed app.` : "No automated tests to run in this project."}
        </CheckLine>
        <CheckLine ok>Nothing is pushed to GitHub until you approve.</CheckLine>
      </ul>
      <textarea
        className="mt-4 w-full rounded-xl border border-line bg-white p-3 text-sm outline-none focus:border-forest-500 focus:ring-2 focus:ring-lime-300"
        rows={2}
        placeholder="Optional comment for the pull request"
        value={comment}
        onChange={(e) => setComment(e.target.value)}
      />
      <div className="mt-3 flex flex-wrap gap-2">
        <Button onClick={() => decide("approved")} disabled={busy}>
          <GitPR /> Approve &amp; create pull request
        </Button>
        <Button variant="secondary" onClick={() => decide("rejected")} disabled={busy}>
          Reject fix
        </Button>
      </div>
      <div className="mt-3">
        <ErrorText error={error} />
      </div>
    </section>
  );
}

function GuidancePanel({ guidance, failed }: { guidance: Guidance; failed: boolean }) {
  return (
    <section className={`rounded-2xl border-2 p-5 ${failed ? "border-red-200 bg-red-50/50" : "border-sky-200 bg-sky-50/60"}`}>
      <div className={`flex items-center gap-2 text-sm font-semibold ${failed ? "text-red-700" : "text-sky-800"}`}>
        <Wrench className="h-4 w-4" /> {failed ? "The automatic fix didn't pass the tests" : "Manual fix needed"}
      </div>
      <h2 className="mt-1 text-lg font-semibold">{guidance.summary}</h2>
      <ol className="mt-4 flex flex-col gap-2.5">
        {guidance.steps.map((step, i) => (
          <li key={i} className="flex gap-3 text-sm">
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-white text-xs font-bold text-sky-800 ring-1 ring-sky-200">{i + 1}</span>
            <span className="pt-0.5">{step}</span>
          </li>
        ))}
      </ol>
      <p className="mt-4 text-xs text-muted">After you change the code, run a new scan to confirm it is fixed.</p>
    </section>
  );
}

function DecisionPanel({ finding, onDone }: { finding: FindingDetail; onDone: () => void }) {
  const pr = finding.pull_requests.at(-1);
  const guidance = guidanceOf(finding.evidence);
  if (finding.review_pending) return <ReviewPanel finding={finding} onDone={onDone} />;
  if (pr) {
    return (
      <section className="flex flex-wrap items-center gap-4 rounded-2xl border-2 border-emerald-200 bg-emerald-50/60 p-5">
        <span className="flex h-11 w-11 items-center justify-center rounded-xl bg-forest-700 text-white">
          <GitPR className="h-5 w-5" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-emerald-800">Fix approved</div>
          <div className="text-sm text-muted">
            {pr.url ? `Pull request #${pr.number} on branch ${pr.branch_name}. Review and merge it on GitHub.` : pr.status === "exported" ? "Practice app: the approved fix was exported as a .patch file." : pr.error?.message}
          </div>
        </div>
        {pr.url && (
          <ButtonLink href={pr.url} external>
            Open pull request
          </ButtonLink>
        )}
      </section>
    );
  }
  if (guidance && ["manual_fix", "fix_failed", "unvalidated"].includes(finding.status)) {
    return <GuidancePanel guidance={guidance} failed={finding.status === "fix_failed"} />;
  }
  if (IN_PROGRESS.has(finding.status)) {
    return (
      <section className="flex items-center gap-3 rounded-2xl border border-sky-200 bg-sky-50/60 p-4 text-sm">
        <span className="h-2.5 w-2.5 animate-pulse rounded-full bg-sky-500" />
        The agents are working on this finding. This page updates by itself.
      </section>
    );
  }
  if (finding.status === "rejected") {
    return (
      <section className="flex items-center gap-3 rounded-2xl border border-line bg-white p-4 text-sm text-muted">
        <CheckCircle className="h-5 w-5 text-emerald-600" /> The sandbox showed this is not a real problem. Nothing to do.
      </section>
    );
  }
  if (finding.status === "patch_rejected") {
    return <section className="rounded-2xl border border-line bg-white p-4 text-sm text-muted">You rejected this fix.</section>;
  }
  return null;
}

/* ---------- tabs ---------- */

function OverviewTab({ finding }: { finding: FindingDetail }) {
  const proof = finding.proof;
  return (
    <div className="grid gap-5 lg:grid-cols-5">
      <Card className="min-w-0 lg:col-span-3">
        <CardTitle>What&apos;s wrong</CardTitle>
        <p className="whitespace-pre-line text-sm leading-6 text-ink/90">{finding.description || finding.title}</p>
        <dl className="mt-5 grid grid-cols-[7rem_1fr] gap-y-2 text-sm">
          <dt className="text-muted">Where</dt>
          <dd className="break-all font-mono text-xs leading-5">{where(finding)}</dd>
          <dt className="text-muted">Type</dt>
          <dd>{CATEGORY_LABELS[finding.category] ?? finding.category}</dd>
          <dt className="text-muted">Standard</dt>
          <dd>
            {finding.owasp_category} · {finding.cwe_id}
          </dd>
          <dt className="text-muted">Confidence</dt>
          <dd>{Math.round(finding.confidence * 100)}%</dd>
        </dl>
      </Card>
      <Card className="min-w-0 lg:col-span-2">
        <CardTitle>Proof</CardTitle>
        {proof?.exploit_request ? (
          <>
            <div className="rounded-xl bg-forest-950 px-3 py-2 font-mono text-xs text-emerald-50/90">
              {proof.exploit_request.method} {proof.exploit_request.path}
              <span className="text-emerald-50/40"> as {proof.exploit_request.as_user ?? "anonymous"}</span>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2">
              <div className="rounded-xl bg-red-50 p-3 ring-1 ring-red-100">
                <div className="text-xs text-red-700">Before the fix</div>
                <div className="text-lg font-semibold text-red-700">Attack worked</div>
                <div className="text-[11px] text-red-700/70">HTTP {proof.status_before ?? "—"}</div>
              </div>
              {proof.status_after === null && !proof.regression ? (
                <div className="rounded-xl bg-canvas p-3 ring-1 ring-line">
                  <div className="text-xs text-muted">After the fix</div>
                  <div className="text-lg font-semibold text-muted">Not tested yet</div>
                </div>
              ) : blocked(proof) ? (
                <div className="rounded-xl bg-emerald-50 p-3 ring-1 ring-emerald-100">
                  <div className="text-xs text-emerald-700">After the fix</div>
                  <div className="text-lg font-semibold text-emerald-700">Attack blocked</div>
                  <div className="text-[11px] text-emerald-700/70">HTTP {proof.status_after ?? "—"}</div>
                </div>
              ) : (
                <div className="rounded-xl bg-red-50 p-3 ring-1 ring-red-100">
                  <div className="text-xs text-red-700">After the fix</div>
                  <div className="text-lg font-semibold text-red-700">Still works</div>
                  <div className="text-[11px] text-red-700/70">HTTP {proof.status_after ?? "—"}</div>
                </div>
              )}
            </div>
            <p className="mt-3 text-xs text-muted">Reproduced in an isolated sandbox, then replayed against the fixed app.</p>
          </>
        ) : (
          <p className="text-sm text-muted">
            Confirmed from the code and scanner evidence. {proof?.regression ? String(proof.regression.after ?? "") : ""}
          </p>
        )}
      </Card>
    </div>
  );
}

function FixTab({ finding }: { finding: FindingDetail }) {
  const patch = finding.patches.at(-1);
  const tests = finding.test_runs.filter((t) => !patch || t.patch === patch.id);
  if (!patch) {
    return <Card><p className="text-sm text-muted">No code change was made for this finding.</p></Card>;
  }
  return (
    <div className="flex flex-col gap-5">
      <Card>
        <CardTitle action={<span className="text-xs text-muted">{patch.files_changed.join(", ")}</span>}>
          Proposed change <span className="ml-2 align-middle"><StatusBadge status={patch.status} /></span>
        </CardTitle>
        <p className="mb-4 text-sm text-ink/90">{patch.rationale}</p>
        <DiffView diff={patch.diff} />
      </Card>
      {tests.length > 0 && (
        <Card>
          <CardTitle>Checks on the fixed app</CardTitle>
          <ul className="flex flex-col gap-2">
            {tests.map((t) => (
              <TestRunItem key={t.id} t={t} />
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}

const KIND_LABELS: Record<string, string> = {
  unit: "Unit tests",
  integration: "Integration tests",
  security_regression: "Attack replay / re-scan",
};

/** One check on the fixed app; VibeShield-generated checks are labelled, details expand. */
function TestRunItem({ t }: { t: TestRunRow }) {
  const [open, setOpen] = useState(false);
  const s = t.summary as { generated?: boolean; skipped?: boolean; summary?: { tests?: number; pass?: number } };
  const counts = s.summary && typeof s.summary.tests === "number" ? `${s.summary.pass ?? 0} of ${s.summary.tests} passed` : "";
  return (
    <li className="rounded-xl border border-line text-sm">
      <button className="flex w-full items-center gap-3 px-3 py-2.5 text-left" onClick={() => setOpen(!open)}>
        <span className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full ${t.passed ? "bg-forest-600 text-white" : t.passed === false ? "bg-red-500 text-white" : "bg-zinc-200 text-zinc-500"}`}>
          {t.passed === false ? "!" : <Check className="h-3.5 w-3.5" />}
        </span>
        <span className="font-medium">{KIND_LABELS[t.kind] ?? t.kind.replaceAll("_", " ")}</span>
        {s.generated && (
          <span className="rounded-full bg-lime-200 px-2 py-0.5 text-[11px] font-medium text-forest-800">generated by VibeShield</span>
        )}
        <span className={`text-xs ${t.passed ? "text-emerald-700" : t.passed === false ? "text-red-600" : "text-muted"}`}>
          {t.passed ? "passed" : t.passed === false ? "failed" : "skipped"}
          {counts && ` · ${counts}`}
        </span>
        <span className="ml-auto max-w-[40%] truncate font-mono text-[11px] text-muted">{t.command}</span>
      </button>
      {open && t.output_excerpt && (
        <pre className="mx-3 mb-3 max-h-72 overflow-auto rounded-lg bg-forest-950 p-3 text-xs text-emerald-50/85">{t.output_excerpt}</pre>
      )}
    </li>
  );
}

function EvidenceTab({ evidence }: { evidence: Evidence[] }) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <Card>
      <ul className="flex flex-col gap-2">
        {evidence.map((e) => (
          <li key={e.id} className="rounded-xl border border-line">
            <button className="flex w-full items-start gap-3 p-3 text-left" onClick={() => setOpen(open === e.id ? null : e.id)}>
              <span
                className={`mt-0.5 rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                  e.supports === "for" ? "bg-red-50 text-red-700" : e.supports === "against" ? "bg-emerald-50 text-emerald-700" : "bg-canvas text-muted"
                }`}
              >
                {e.supports === "for" ? "supports" : e.supports === "against" ? "against" : "info"}
              </span>
              <span className="w-28 shrink-0 pt-0.5 text-xs text-muted">{e.kind.replaceAll("_", " ")}</span>
              <span className="text-sm">{e.content.summary ?? ""}</span>
            </button>
            {open === e.id && (
              <pre className="mx-3 mb-3 max-h-80 overflow-auto rounded-lg bg-forest-950 p-3 text-xs text-emerald-50/85">{JSON.stringify(e.content, null, 2)}</pre>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

function ActivityTab({ finding }: { finding: FindingDetail }) {
  return (
    <Card>
      <ol className="relative ml-2 border-l border-line">
        {finding.tasks.map((t) => (
          <li key={t.id} className="mb-3 ml-5">
            <span className="absolute -left-1.5 mt-1.5 h-3 w-3 rounded-full border-2 border-white bg-forest-500" />
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">{t.type.replaceAll("_", " ").toLowerCase()}</span>
              <StatusBadge status={t.status} />
              {t.attempt > 1 && <span className="text-xs text-muted">attempt {t.attempt}</span>}
            </div>
          </li>
        ))}
      </ol>
      {finding.approvals.length > 0 && (
        <div className="mt-4 border-t border-line pt-4 text-sm">
          {finding.approvals.map((a) => (
            <p key={a.id}>
              <span className="font-medium">{a.reviewer}</span> {a.decision} this fix {timeAgo(a.created_at)}
              {a.comment ? `: “${a.comment}”` : ""}
            </p>
          ))}
        </div>
      )}
    </Card>
  );
}

function FindingView({ id }: { id: string }) {
  const active = (s: string | undefined) => !s || !TERMINAL.has(s);
  const { data: finding, reload } = usePoll<FindingDetail>(`/api/findings/${id}/`, 4000);
  const [tab, setTab] = useState<"overview" | "fix" | "evidence" | "activity">("overview");
  if (!finding) return <p className="text-sm text-muted">Loading…</p>;

  return (
    <>
      <PageHeader
        crumbs={[{ label: "Findings", href: "/findings/" }, { label: `Scan #${finding.scan}`, href: `/scans/${finding.scan}/` }, { label: `F-${finding.id}` }]}
        title={finding.title}
        subtitle={
          <span className="mt-1 flex flex-wrap items-center gap-2">
            <Severity level={finding.severity} />
            <StatusBadge status={finding.status} />
            <Chip>{CATEGORY_LABELS[finding.category] ?? finding.category}</Chip>
            {finding.cwe_id && <Chip>{finding.cwe_id}</Chip>}
            {finding.owasp_category && <Chip>OWASP {finding.owasp_category}</Chip>}
            {active(finding.status) && <span className="text-xs text-muted">updating…</span>}
          </span>
        }
      />

      <DecisionPanel finding={finding} onDone={reload} />

      <div className="mt-6">
        <Tabs
          tabs={[
            { key: "overview", label: "Overview" },
            { key: "fix", label: "Fix", count: finding.patches.length || undefined },
            { key: "evidence", label: "Evidence", count: finding.evidence.length },
            { key: "activity", label: "Activity" },
          ]}
          value={tab}
          onChange={setTab}
        />
        {tab === "overview" && <OverviewTab finding={finding} />}
        {tab === "fix" && <FixTab finding={finding} />}
        {tab === "evidence" && <EvidenceTab evidence={finding.evidence} />}
        {tab === "activity" && <ActivityTab finding={finding} />}
      </div>
      {finding.status === "error" && (
        <p className="mt-4 flex items-center gap-2 text-sm text-red-700">
          <Alert /> Something went wrong while processing this finding.
        </p>
      )}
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
    <Suspense fallback={<p className="p-8 text-sm text-muted">Loading…</p>}>
      <FindingPageContent />
    </Suspense>
  );
}
