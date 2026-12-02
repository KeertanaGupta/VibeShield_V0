"use client";

import Link from "next/link";
import { useMemo, useState } from "react";

import { CATEGORY_LABELS, FINDING_GROUPS, SEVERITY_ORDER, groupOf } from "@/lib/labels";
import type { Finding, FindingSummary } from "@/lib/types";
import { Arrow, CheckCircle } from "./icons";
import { EmptyState, Severity, StatusBadge, Tabs } from "./ui";

type Row = Finding | FindingSummary;

function location(f: Row) {
  if (f.route) return `${f.http_method} ${f.route}`.trim();
  return `${f.file_path}${f.start_line ? `:${f.start_line}` : ""}`;
}

/** Findings grouped by "what do I need to do", most urgent first. */
export default function FindingTable({
  findings,
  showProject = false,
  emptyText = "No findings.",
}: {
  findings: Row[] | null | undefined;
  showProject?: boolean;
  emptyText?: string;
}) {
  const rows = useMemo(() => findings ?? [], [findings]);
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: rows.length };
    for (const f of rows) c[groupOf(f.status)] = (c[groupOf(f.status)] ?? 0) + 1;
    return c;
  }, [rows]);
  const firstWithItems = FINDING_GROUPS.find((g) => counts[g.key])?.key ?? "all";
  const [tab, setTab] = useState<string | null>(null);
  const active = tab ?? (counts.review ? "review" : firstWithItems);

  const visible = rows
    .filter((f) => active === "all" || groupOf(f.status) === active)
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));

  const tabs = [
    ...FINDING_GROUPS.filter((g) => counts[g.key]).map((g) => ({ key: g.key, label: g.label, count: counts[g.key] })),
    { key: "all", label: "All", count: counts.all },
  ];

  if (!rows.length) {
    return <EmptyState icon={<CheckCircle className="h-5 w-5" />} title={emptyText} />;
  }

  return (
    <div>
      <Tabs tabs={tabs} value={active} onChange={setTab} />
      <div className="overflow-hidden rounded-xl border border-line">
        <table className="w-full table-fixed text-left text-sm">
          <thead className="bg-canvas/70 text-xs text-muted">
            <tr>
              <th className="px-4 py-2.5 font-medium">Issue</th>
              {showProject && <th className="hidden w-36 px-3 py-2.5 font-medium md:table-cell">Project</th>}
              <th className="w-24 px-3 py-2.5 font-medium">Severity</th>
              <th className="w-48 px-3 py-2.5 font-medium">Status</th>
              <th className="w-10" />
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {visible.map((f) => (
              <tr key={f.id} className="group bg-white transition hover:bg-lime-200/30">
                <td className="px-4 py-3">
                  <Link href={`/findings/${f.id}/`} className="block">
                    <div className="truncate font-medium text-ink group-hover:underline">{f.title}</div>
                    <div className="mt-0.5 flex items-center gap-2 truncate text-xs text-muted">
                      <span>{CATEGORY_LABELS[f.category] ?? f.category}</span>
                      <span className="text-zinc-300">·</span>
                      <span className="truncate font-mono">{location(f)}</span>
                    </div>
                  </Link>
                </td>
                {showProject && (
                  <td className="hidden truncate px-3 py-3 text-muted md:table-cell">
                    {"project_name" in f ? f.project_name : ""}
                  </td>
                )}
                <td className="px-3 py-3">
                  <Severity level={f.severity} />
                </td>
                <td className="px-3 py-3">
                  <StatusBadge status={f.status} />
                </td>
                <td className="pr-4 text-zinc-300 group-hover:text-forest-700">
                  <Link href={`/findings/${f.id}/`} aria-label="Open">
                    <Arrow />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
