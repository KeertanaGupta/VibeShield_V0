export type User = { id: number; username: string; email: string; github_username: string };

export type Repository = {
  provider: "github" | "local";
  owner: string;
  name: string;
  default_branch: string;
  clone_url: string;
  authorized_at: string | null;
  authorization_evidence: Record<string, unknown>;
  last_scanned_commit: string;
};

export type ScanSettings = {
  enabled_categories: string[];
  start_mode: "npm" | "compose";
  start_command: string;
  app_port: number;
  health_path: string;
  llm_token_budget: number;
  remediation_max_attempts: number;
};

export type Project = {
  id: number;
  name: string;
  description: string;
  scan_settings: ScanSettings;
  repository: Repository | null;
  last_scan: { id: number; status: string; phase: string; created_at: string } | null;
  created_at: string;
  updated_at: string;
};

export type Scan = {
  id: number;
  project: number;
  project_name: string;
  repository: string;
  commit_sha: string;
  status: "queued" | "running" | "awaiting_review" | "completed" | "failed" | "cancelled";
  phase: string;
  llm_tokens_used: number;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  error: { message?: string } | null;
  finding_counts: Record<string, number>;
  task_counts: Record<string, number>;
};

export type AgentRun = {
  id: number;
  attempt_no: number;
  llm_provider: string;
  llm_model: string;
  prompt_tokens: number;
  completion_tokens: number;
  iterations: number;
  status: string;
  error: { code?: string; message?: string } | null;
};

export type AgentTask = {
  id: number;
  type: string;
  agent: string | null;
  queue: string;
  finding: number | null;
  status: string;
  attempt: number;
  max_attempts: number;
  input: Record<string, unknown>;
  result: Record<string, unknown> | null;
  error: { code?: string; message?: string } | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  runs: AgentRun[];
};

export type Finding = {
  id: number;
  scan: number;
  category: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: number;
  status: string;
  file_path: string;
  start_line: number | null;
  end_line: number | null;
  route: string;
  http_method: string;
  owasp_category: string;
  cwe_id: string;
  source: string;
};

export type Benchmark = { name: string; title: string };

export type Evidence = {
  id: number;
  kind: string;
  supports: "for" | "against" | "neutral";
  content: Record<string, unknown> & { summary?: string };
  created_at: string;
};

export type Patch = {
  id: number;
  version: number;
  status: string;
  diff: string;
  files_changed: string[];
  rationale: string;
};

export type TestRunRow = {
  id: number;
  patch: number | null;
  kind: string;
  command: string;
  status: string;
  passed: boolean | null;
  summary: Record<string, unknown>;
  output_excerpt?: string;
};

export type PullRequestRow = {
  id: number;
  branch_name: string;
  number: number | null;
  url: string;
  status: string;
  error: { message?: string } | null;
};

export type FindingDetail = Finding & {
  project: number;
  description: string;
  evidence: Evidence[];
  patches: Patch[];
  test_runs: TestRunRow[];
  approvals: { id: number; reviewer: string; decision: string; comment: string; created_at: string }[];
  pull_requests: PullRequestRow[];
  tasks: { id: number; type: string; status: string; attempt: number }[];
  proof: {
    exploit_request: { method?: string; path?: string; as_user?: string | null } | null;
    status_before: number | null;
    status_after: number | null;
    regression: Record<string, unknown> | null;
  } | null;
  review_pending: boolean;
};

export type FindingSummary = Finding & { project: number; project_name: string };
