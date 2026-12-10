// Typed fetch layer for the FirmSift intake API (ADR 0012). The console is served from the
// same origin as the API (/ui under FastAPI), so every path is origin-relative.

export type Severity = "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium";
export type Verdict =
  | "present"
  | "reachable"
  | "undecided"
  | "not_built"
  | "unused"
  | "absent"
  | "unreachable";
export type DiffState =
  | "fixed"
  | "introduced"
  | "still_open"
  | "added"
  | "removed"
  | "unchanged";

export interface Job {
  id: string;
  status: string;
  source: string;
  original_name: string | null;
  sha256: string;
  size: number | null;
  summary: Record<string, unknown>;
  created_at: string;
  finished_at: string | null;
}

export interface CveMatch {
  bom_ref: string;
  component: string;
  version: string | null;
  cve_id: string;
  match_kind: string;
  criteria: string;
  version_range: string;
  cvss_score: number | null;
  severity: string | null;
  verdict: Verdict | null;
  confidence: Confidence | null;
}

export interface CvePage {
  job_id: string;
  total: number;
  summary: Record<string, unknown>;
  items: CveMatch[];
}

export interface FindingEvidence {
  path: string;
  line: number | null;
  offset: number | null;
  excerpt: string;
}

export interface ConfigFinding {
  rule_id: string;
  subject: string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  detail: string;
  evidence: FindingEvidence[];
  rules_version: string;
}

export interface FindingPage {
  job_id: string;
  total: number;
  counts: Record<string, number>;
  items: ConfigFinding[];
}

export interface DiffEntry {
  kind: "cve" | "hygiene";
  id: string;
  subject: string;
  title: string;
  severity: Severity;
  state: DiffState;
  base_verdict: Verdict | null;
  target_verdict: Verdict | null;
  cvss_score: number | null;
}

export interface ReleaseDiff {
  base_job: string;
  target_job: string;
  base_image: string | null;
  target_image: string | null;
  base_release: string | null;
  target_release: string | null;
  counts: Record<DiffState, number>;
  entries: DiffEntry[];
}

async function get<T>(path: string): Promise<T> {
  const r = await fetch(path, { headers: { accept: "application/json" } });
  if (!r.ok) {
    const detail = await r.text().catch(() => "");
    throw new Error(`${r.status} ${r.statusText}${detail ? `: ${detail}` : ""}`);
  }
  return (await r.json()) as T;
}

export const api = {
  jobs: () => get<Job[]>("/jobs?limit=200"),
  job: (id: string) => get<Job>(`/jobs/${id}`),
  cves: (id: string) => get<CvePage>(`/jobs/${id}/cves?kept=true&limit=5000`),
  findings: (id: string) => get<FindingPage>(`/jobs/${id}/findings?limit=1000`),
  diff: (base: string, target: string) =>
    get<ReleaseDiff>(`/diff?base=${encodeURIComponent(base)}&target=${encodeURIComponent(target)}`),
};

// OpenWrt release parsed from an image name, matching firmsift/diff/compare.py's _OPENWRT.
export function release(name: string | null): string | null {
  if (!name) return null;
  const m = name.match(/openwrt-(\d+\.\d+\.\d+)-/);
  return m ? m[1] : null;
}
