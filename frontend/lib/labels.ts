/** Plain-English labels and colours, so every status reads as "what does this mean for me". */

type Tone = "neutral" | "info" | "work" | "attention" | "good" | "bad" | "manual";

export const TONE_CLASSES: Record<Tone, string> = {
  neutral: "bg-zinc-100 text-zinc-600 ring-zinc-200",
  info: "bg-sky-50 text-sky-700 ring-sky-200",
  work: "bg-violet-50 text-violet-700 ring-violet-200",
  attention: "bg-amber-50 text-amber-800 ring-amber-300",
  good: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  bad: "bg-red-50 text-red-700 ring-red-200",
  manual: "bg-sky-50 text-sky-800 ring-sky-300",
};

const STATUS: Record<string, [string, Tone]> = {
  // scans
  queued: ["Queued", "neutral"],
  running: ["Running", "info"],
  awaiting_review: ["Needs your review", "attention"],
  completed: ["Completed", "good"],
  failed: ["Failed", "bad"],
  cancelled: ["Cancelled", "neutral"],
  // tasks
  waiting_approval: ["Waiting for you", "attention"],
  succeeded: ["Succeeded", "good"],
  // findings
  candidate: ["Found", "neutral"],
  investigating: ["Investigating", "info"],
  validating: ["Testing the attack", "info"],
  confirmed: ["Confirmed", "work"],
  patching: ["Writing a fix", "work"],
  testing: ["Testing the fix", "work"],
  fixed: ["Ready for your review", "attention"],
  approved: ["Approved", "good"],
  pr_opened: ["PR opened", "good"],
  manual_fix: ["Manual fix needed", "manual"],
  fix_failed: ["Fix didn't pass tests", "bad"],
  rejected: ["Not a real issue", "neutral"],
  unvalidated: ["Couldn't verify", "neutral"],
  patch_rejected: ["Fix rejected", "neutral"],
  regressed: ["Came back", "bad"],
  error: ["Error", "bad"],
  exported: ["Patch exported", "good"],
  open: ["Open", "good"],
};

export function statusLabel(status: string): { label: string; tone: Tone } {
  const [label, tone] = STATUS[status] ?? [status.replaceAll("_", " "), "neutral"];
  return { label, tone };
}

export const SEVERITY_CLASSES: Record<string, string> = {
  critical: "bg-red-600 text-white",
  high: "bg-orange-100 text-orange-800 ring-1 ring-orange-200",
  medium: "bg-amber-100 text-amber-800 ring-1 ring-amber-200",
  low: "bg-zinc-100 text-zinc-600 ring-1 ring-zinc-200",
  info: "bg-zinc-100 text-zinc-500 ring-1 ring-zinc-200",
};

export const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

export const CATEGORY_LABELS: Record<string, string> = {
  broken_access_control: "Access control",
  injection: "Injection",
  exposed_secret: "Exposed secret",
  auth_weakness: "Login weakness",
  vulnerable_dependency: "Vulnerable package",
};

/** Groups that answer "what do I need to do?" */
export const FINDING_GROUPS: { key: string; label: string; statuses: string[] }[] = [
  { key: "review", label: "Needs your review", statuses: ["fixed"] },
  { key: "manual", label: "Manual fix needed", statuses: ["manual_fix", "fix_failed", "unvalidated", "regressed", "error"] },
  { key: "progress", label: "In progress", statuses: ["candidate", "investigating", "validating", "confirmed", "patching", "testing"] },
  { key: "done", label: "Done", statuses: ["approved", "pr_opened"] },
  { key: "dismissed", label: "Dismissed", statuses: ["rejected", "patch_rejected"] },
];

export function groupOf(status: string): string {
  return FINDING_GROUPS.find((g) => g.statuses.includes(status))?.key ?? "progress";
}
