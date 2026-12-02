"use client";

import Link from "next/link";

import { Arrow, Radar } from "@/components/icons";
import Shell from "@/components/shell";
import { Card, EmptyState, PageHeader, StatusBadge, duration, timeAgo } from "@/components/ui";
import { usePoll } from "@/lib/hooks";
import type { Scan } from "@/lib/types";

function summary(scan: Scan) {
  const c = scan.finding_counts ?? {};
  const total = Object.values(c).reduce((a, b) => a + b, 0);
  const parts = [`${total} finding${total === 1 ? "" : "s"}`];
  if (c.fixed) parts.push(`${c.fixed} to review`);
  if (c.pr_opened) parts.push(`${c.pr_opened} PR${c.pr_opened === 1 ? "" : "s"}`);
  if (c.manual_fix) parts.push(`${c.manual_fix} manual`);
  return parts.join(" · ");
}

function ScanList() {
  const { data: scans } = usePoll<Scan[]>("/api/scans/", 5000);
  return (
    <>
      <PageHeader title="Scans" subtitle="Every scan of every project, newest first." />
      <Card className="p-0">
        {scans?.length ? (
          <ul className="divide-y divide-line">
            {scans.map((scan) => (
              <li key={scan.id}>
                <Link href={`/scans/${scan.id}/`} className="group flex flex-wrap items-center gap-4 px-5 py-4 hover:bg-lime-200/20">
                  <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-lime-200 text-forest-800">
                    <Radar />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">
                      {scan.project_name} <span className="text-muted">· Scan #{scan.id}</span>
                    </div>
                    <div className="truncate text-xs text-muted">
                      {scan.repository} · {timeAgo(scan.created_at)} · took {duration(scan.started_at, scan.finished_at)} · {summary(scan)}
                    </div>
                  </div>
                  <StatusBadge status={scan.status} />
                  <Arrow className="h-4 w-4 text-zinc-300 group-hover:text-forest-700" />
                </Link>
              </li>
            ))}
          </ul>
        ) : (
          <div className="p-5">
            <EmptyState icon={<Radar className="h-5 w-5" />} title="No scans yet">
              Open a project and press <strong>Start scan</strong>.
            </EmptyState>
          </div>
        )}
      </Card>
    </>
  );
}

export default function ScansPage() {
  return <Shell>{() => <ScanList />}</Shell>;
}
