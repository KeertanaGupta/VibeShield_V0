import type { AgentTask, Scan } from "@/lib/types";
import { Check } from "./icons";

/** The eight stages of the agentic loop, worked out from the agents' real tasks. */
export const STAGES: { key: string; label: string; agent: string; types: string[] }[] = [
  { key: "mapping", label: "Mapping", agent: "Application Mapper", types: ["PREPARE_REPOSITORY", "MAP_APPLICATION"] },
  { key: "detection", label: "Detection", agent: "Security Analyzer", types: ["RUN_STATIC_SCANS", "ANALYZE_FINDINGS"] },
  { key: "investigation", label: "Investigation", agent: "Investigation Agent", types: ["INVESTIGATE_FINDING"] },
  { key: "validation", label: "Validation", agent: "Validation Agent", types: ["VALIDATE_FINDING"] },
  { key: "remediation", label: "Remediation", agent: "Remediation Agent", types: ["GENERATE_PATCH"] },
  { key: "testing", label: "Testing", agent: "Test / Verification Agent", types: ["RUN_TESTS", "RECORD_VERIFICATION"] },
  { key: "review", label: "Review", agent: "You", types: ["HUMAN_REVIEW"] },
  { key: "pr", label: "PR", agent: "System", types: ["CREATE_PULL_REQUEST"] },
];

export type StageState = "done" | "running" | "waiting" | "skipped" | "pending";

export function stageStates(tasks: AgentTask[] | null | undefined, scan: Scan): Record<string, StageState> {
  const finished = !["queued", "running"].includes(scan.status);
  const states: Record<string, StageState> = {};
  let reachedLater = false;
  for (const stage of [...STAGES].reverse()) {
    const own = (tasks ?? []).filter((t) => stage.types.includes(t.type));
    let state: StageState = "pending";
    if (own.some((t) => t.status === "running" || t.status === "queued")) state = "running";
    else if (own.some((t) => t.status === "waiting_approval")) state = "waiting";
    else if (own.length) state = "done";
    else if (reachedLater || (finished && scan.status !== "cancelled" && scan.status !== "failed")) state = "skipped";
    if (own.length) reachedLater = true;
    states[stage.key] = state;
  }
  return states;
}

export function progressPercent(tasks: AgentTask[] | null | undefined, scan: Scan): number {
  if (!["queued", "running"].includes(scan.status)) return 100;
  const all = tasks ?? [];
  if (!all.length) return 3;
  const done = all.filter((t) => !["queued", "running"].includes(t.status)).length;
  return Math.max(3, Math.min(97, (done / all.length) * 100));
}

const DOT: Record<StageState, string> = {
  done: "bg-forest-600 text-white border-forest-600",
  running: "bg-white text-amber-600 border-amber-500 ring-4 ring-amber-100",
  waiting: "bg-amber-400 text-white border-amber-400 ring-4 ring-amber-100",
  skipped: "bg-white text-zinc-300 border-zinc-200",
  pending: "bg-white text-zinc-300 border-zinc-200",
};

export default function Pipeline({ tasks, scan, dark = false }: { tasks: AgentTask[] | null | undefined; scan: Scan; dark?: boolean }) {
  const states = stageStates(tasks, scan);
  return (
    <ol className="grid grid-cols-4 gap-y-4 sm:grid-cols-8">
      {STAGES.map((stage, index) => {
        const state = states[stage.key];
        return (
          <li key={stage.key} className="relative flex min-w-0 flex-col items-center text-center">
            {index > 0 && (
              <span
                className={`absolute left-[-50%] top-3.5 hidden h-0.5 w-full sm:block ${
                  state === "done" || state === "running" || state === "waiting" ? "bg-forest-500" : dark ? "bg-white/15" : "bg-zinc-200"
                }`}
              />
            )}
            <span className={`relative z-[1] flex h-7 w-7 items-center justify-center rounded-full border-2 text-xs font-bold ${DOT[state]}`}>
              {state === "done" ? <Check className="h-4 w-4" /> : state === "running" ? <span className="h-2 w-2 animate-pulse rounded-full bg-amber-500" /> : state === "waiting" ? "!" : index + 1}
            </span>
            <span
              className={`mt-1.5 max-w-full break-words text-[11px] font-medium ${
                state === "running" || state === "waiting"
                  ? "text-amber-600"
                  : state === "done"
                    ? dark ? "text-white" : "text-ink"
                    : dark ? "text-emerald-50/40" : "text-zinc-400"
              }`}
            >
              {stage.label}
            </span>
          </li>
        );
      })}
    </ol>
  );
}
