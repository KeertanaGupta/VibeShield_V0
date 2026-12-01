"use client";

import Link from "next/link";
import { useState } from "react";

import Shell from "@/components/shell";
import { Button, Card, ErrorText, Input, Label, PageHeader, StatusBadge, timeAgo } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { usePoll } from "@/lib/hooks";
import type { Project } from "@/lib/types";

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
    <Card>
      <form onSubmit={create} className="flex flex-wrap items-end gap-3">
        <div className="min-w-60 flex-1">
          <Label>New project</Label>
          <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. orders-app" required />
        </div>
        <Button type="submit">Create</Button>
      </form>
      <div className="mt-2">
        <ErrorText error={error} />
      </div>
    </Card>
  );
}

function ProjectList() {
  const { data: projects, reload } = usePoll<Project[]>("/api/projects/", 10000);
  return (
    <>
      <PageHeader title="Projects" />
      <div className="flex flex-col gap-4">
        <NewProject onCreated={reload} />
        {projects?.length === 0 && (
          <p className="text-sm text-zinc-500">No projects yet. Create one, then connect a repository you own.</p>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          {projects?.map((project) => (
            <Link key={project.id} href={`/projects/${project.id}/`}>
              <Card className="h-full transition hover:border-zinc-400 dark:hover:border-zinc-600">
                <div className="flex items-start justify-between gap-2">
                  <h2 className="font-medium">{project.name}</h2>
                  {project.last_scan && <StatusBadge status={project.last_scan.status} />}
                </div>
                <p className="mt-1 text-sm text-zinc-500">
                  {project.repository
                    ? `${project.repository.provider === "local" ? "benchmark" : "github"}: ${project.repository.owner}/${project.repository.name}`
                    : "No repository connected"}
                </p>
                <p className="mt-2 text-xs text-zinc-400">
                  {project.last_scan ? `Last scan ${timeAgo(project.last_scan.created_at)}` : "Never scanned"}
                </p>
              </Card>
            </Link>
          ))}
        </div>
      </div>
    </>
  );
}

export default function ProjectsPage() {
  return <Shell>{() => <ProjectList />}</Shell>;
}
