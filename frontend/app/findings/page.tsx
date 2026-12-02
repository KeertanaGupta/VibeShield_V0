"use client";

import FindingTable from "@/components/finding-table";
import Shell from "@/components/shell";
import { Card, PageHeader } from "@/components/ui";
import { usePoll } from "@/lib/hooks";
import type { FindingSummary } from "@/lib/types";

function FindingList() {
  const { data: findings } = usePoll<FindingSummary[]>("/api/findings/", 6000);
  return (
    <>
      <PageHeader
        title="Findings"
        subtitle="From the latest scan of each project, grouped by what you need to do."
      />
      <Card>
        <FindingTable findings={findings} showProject emptyText="No findings yet. Run a scan to see them here." />
      </Card>
    </>
  );
}

export default function FindingsPage() {
  return <Shell>{() => <FindingList />}</Shell>;
}
