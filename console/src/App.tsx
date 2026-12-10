import { useEffect, useMemo, useState } from "react";
import {
  api,
  release,
  type ConfigFinding,
  type CveMatch,
  type DiffEntry,
  type Job,
  type ReleaseDiff,
  type Severity,
} from "./api";

const SEV_RANK: Record<Severity, number> = { high: 0, medium: 1, low: 2, info: 3 };

// --- routing (tiny hash router) ----------------------------------------------------------
interface Route {
  segs: string[];
  params: URLSearchParams;
}
function useRoute(): Route {
  const [hash, setHash] = useState(() => window.location.hash);
  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const raw = hash.replace(/^#\/?/, "");
  const [path, query] = raw.split("?");
  return {
    segs: path.split("/").filter(Boolean),
    params: new URLSearchParams(query || ""),
  };
}

// --- shared bits -------------------------------------------------------------------------
function Badge({ sev }: { sev: Severity }) {
  return <span className={`badge sev-${sev}`}>{sev}</span>;
}
function Verdict({ v }: { v: string | null }) {
  if (!v) return <span className="verdict none">no verdict</span>;
  const kept = v === "present" || v === "reachable" || v === "undecided";
  return <span className={`verdict ${kept ? "kept" : "down"}`}>{v}</span>;
}
function useAsync<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [state, setState] = useState<{ data?: T; error?: string; loading: boolean }>({
    loading: true,
  });
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    fn().then(
      (data) => live && setState({ data, loading: false }),
      (e: Error) => live && setState({ error: String(e.message || e), loading: false }),
    );
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return state;
}

// --- images ------------------------------------------------------------------------------
function Images() {
  const { data, error, loading } = useAsync(() => api.jobs(), []);
  if (loading) return <p className="muted">Loading images…</p>;
  if (error) return <p className="error">{error}</p>;
  const jobs = (data ?? []).filter((j) => j.status === "succeeded");
  if (!jobs.length) return <p className="muted">No finished jobs. Run the pipeline first.</p>;
  return (
    <>
      <h2>Images</h2>
      <p className="muted">
        {jobs.length} finished image{jobs.length === 1 ? "" : "s"}. Pick two to compare on the{" "}
        <a href="#/diff">Diff</a> tab.
      </p>
      <table>
        <thead>
          <tr>
            <th>Image</th>
            <th>Release</th>
            <th>SHA-256</th>
          </tr>
        </thead>
        <tbody>
          {jobs.map((j: Job) => (
            <tr key={j.id}>
              <td>
                <a href={`#/job/${j.id}`}>{j.original_name ?? j.id}</a>
              </td>
              <td>{release(j.original_name) ? `OpenWrt ${release(j.original_name)}` : "—"}</td>
              <td className="mono">{j.sha256.slice(0, 12)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

// --- one job's findings ------------------------------------------------------------------
type Row = {
  key: string; // unique within a job: a CVE id can repeat across components
  kind: "cve" | "hygiene";
  id: string;
  subject: string;
  severity: Severity;
  confidence: string | null;
  verdict: string | null;
  title: string;
  evidence: string[];
};

function cveSeverity(m: CveMatch): Severity {
  const s = (m.severity ?? "").toLowerCase();
  if (s === "critical" || s === "high") return "high";
  if (s === "medium") return "medium";
  if (s === "low") return "low";
  const score = m.cvss_score ?? 0;
  if (score >= 7) return "high";
  return score >= 4 ? "medium" : score > 0 ? "low" : "info";
}
function cveRow(m: CveMatch): Row {
  const ev = [
    `${m.component} ${m.version ?? ""}`.trim(),
    m.cvss_score != null ? `CVSS ${m.cvss_score.toFixed(1)} (${m.severity ?? "n/a"})` : "no CVSS",
    `version match: ${m.version_range || m.criteria}`,
  ];
  return {
    key: `cve:${m.cve_id}:${m.component}`,
    kind: "cve",
    id: m.cve_id,
    subject: m.component,
    severity: cveSeverity(m),
    confidence: m.confidence,
    verdict: m.verdict,
    title: `${m.component} ${m.cve_id}`,
    evidence: ev,
  };
}
function hygieneRow(f: ConfigFinding): Row {
  const ev = f.evidence.map((e) => {
    const where = e.line != null ? `${e.path}:${e.line}` : e.offset ? `${e.path}@${e.offset}` : e.path;
    return `${where} — ${e.excerpt}`;
  });
  return {
    key: `hygiene:${f.rule_id}:${f.subject}`,
    kind: "hygiene",
    id: `${f.rule_id}:${f.subject}`,
    subject: f.subject,
    severity: f.severity,
    confidence: f.confidence,
    verdict: null,
    title: f.title,
    evidence: [f.detail, ...ev],
  };
}

function JobView({ id }: { id: string }) {
  const { data, error, loading } = useAsync(
    async () => {
      const [job, cves, findings] = await Promise.all([
        api.job(id),
        api.cves(id),
        api.findings(id),
      ]);
      return { job, cves, findings };
    },
    [id],
  );
  const [sev, setSev] = useState<Set<Severity>>(new Set());
  const [kinds, setKinds] = useState<Set<"cve" | "hygiene">>(new Set());
  const [onlyReachable, setOnlyReachable] = useState(false);
  const [open, setOpen] = useState<Set<string>>(new Set());

  const rows = useMemo(() => {
    if (!data) return [];
    const all = [
      ...data.cves.items.map(cveRow),
      ...data.findings.items.map(hygieneRow),
    ];
    all.sort(
      (a, b) =>
        SEV_RANK[a.severity] - SEV_RANK[b.severity] ||
        a.kind.localeCompare(b.kind) ||
        a.id.localeCompare(b.id),
    );
    return all;
  }, [data]);

  if (loading) return <p className="muted">Loading findings…</p>;
  if (error) return <p className="error">{error}</p>;
  if (!data) return null;

  const shown = rows.filter(
    (r) =>
      (sev.size === 0 || sev.has(r.severity)) &&
      (kinds.size === 0 || kinds.has(r.kind)) &&
      (!onlyReachable || r.verdict === "reachable" || r.verdict === "present"),
  );
  const toggle = <T,>(set: Set<T>, v: T, fn: (s: Set<T>) => void) => {
    const next = new Set(set);
    next.has(v) ? next.delete(v) : next.add(v);
    fn(next);
  };

  return (
    <>
      <p className="crumb">
        <a href="#/">Images</a> ›
      </p>
      <h2>{data.job.original_name ?? data.job.id}</h2>
      <p className="muted">
        {data.cves.total} kept CVEs · {data.findings.total} hygiene findings · showing {shown.length}
      </p>
      <div className="filters">
        {(["high", "medium", "low", "info"] as Severity[]).map((s) => (
          <button
            key={s}
            className={`chip sev-${s} ${sev.has(s) ? "on" : ""}`}
            onClick={() => toggle(sev, s, setSev)}
          >
            {s}
          </button>
        ))}
        <span className="sep" />
        {(["cve", "hygiene"] as const).map((k) => (
          <button
            key={k}
            className={`chip ${kinds.has(k) ? "on" : ""}`}
            onClick={() => toggle(kinds, k, setKinds)}
          >
            {k}
          </button>
        ))}
        <span className="sep" />
        <button
          className={`chip ${onlyReachable ? "on" : ""}`}
          onClick={() => setOnlyReachable(!onlyReachable)}
        >
          reachable/present only
        </button>
      </div>
      <table>
        <thead>
          <tr>
            <th></th>
            <th>Finding</th>
            <th>Subject</th>
            <th>Severity</th>
            <th>Verdict</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((r) => (
            <FindingRow
              key={r.key}
              r={r}
              open={open.has(r.key)}
              onToggle={() => toggle(open, r.key, setOpen)}
            />
          ))}
        </tbody>
      </table>
    </>
  );
}

function FindingRow({ r, open, onToggle }: { r: Row; open: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="click" onClick={onToggle}>
        <td className="chev">{open ? "▾" : "▸"}</td>
        <td>
          <span className={`tag ${r.kind}`}>{r.kind}</span> <span className="mono">{r.id}</span>
        </td>
        <td>{r.subject}</td>
        <td>
          <Badge sev={r.severity} />
        </td>
        <td>{r.kind === "cve" ? <Verdict v={r.verdict} /> : "—"}</td>
      </tr>
      {open && (
        <tr className="evidence">
          <td></td>
          <td colSpan={4}>
            <div className="title">{r.title}</div>
            <ul>
              {r.evidence.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          </td>
        </tr>
      )}
    </>
  );
}

// --- release diff ------------------------------------------------------------------------
function DiffView({ base0, target0 }: { base0: string; target0: string }) {
  const { data: jobs } = useAsync(() => api.jobs(), []);
  const [base, setBase] = useState(base0);
  const [target, setTarget] = useState(target0);
  const ready = base && target;
  const diff = useAsync(
    () => (ready ? api.diff(base, target) : Promise.resolve(null)),
    [base, target],
  );
  const succeeded = (jobs ?? []).filter((j) => j.status === "succeeded");

  return (
    <>
      <h2>Release diff</h2>
      <div className="pickers">
        <JobPicker label="Base (older)" jobs={succeeded} value={base} onChange={setBase} />
        <span className="arrow">→</span>
        <JobPicker label="Target (newer)" jobs={succeeded} value={target} onChange={setTarget} />
      </div>
      {!ready && <p className="muted">Pick a base and a target image.</p>}
      {ready && diff.loading && <p className="muted">Comparing…</p>}
      {diff.error && <p className="error">{diff.error}</p>}
      {diff.data && <DiffResult d={diff.data} />}
    </>
  );
}

function JobPicker({
  label,
  jobs,
  value,
  onChange,
}: {
  label: string;
  jobs: Job[];
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <label className="picker">
      <span>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">—</option>
        {jobs.map((j) => (
          <option key={j.id} value={j.id}>
            {j.original_name ?? j.id}
          </option>
        ))}
      </select>
    </label>
  );
}

function DiffResult({ d }: { d: ReleaseDiff }) {
  const groups: { state: DiffEntry["state"]; heading: string }[] = [
    { state: "introduced", heading: "Introduced (new in target)" },
    { state: "fixed", heading: "Fixed (gone in target)" },
    { state: "still_open", heading: "Still open (in both)" },
    { state: "added", heading: "Hygiene added" },
    { state: "removed", heading: "Hygiene removed" },
  ];
  return (
    <>
      <div className="counts">
        <b>{d.counts.fixed}</b> fixed · <b>{d.counts.introduced}</b> introduced ·{" "}
        <b>{d.counts.still_open}</b> still open · hygiene +{d.counts.added}/−{d.counts.removed}
      </div>
      {groups.map((g) => {
        const rows = d.entries.filter((e) => e.state === g.state);
        if (!rows.length) return null;
        return (
          <div key={g.state} className="group">
            <h3>
              {g.heading} <span className="muted">({rows.length})</span>
            </h3>
            <ul className="difflist">
              {rows.map((e) => (
                <li key={`${e.kind}:${e.id}:${e.subject}`}>
                  <Badge sev={e.severity} /> <span className="mono">{e.id}</span>{" "}
                  {e.kind === "cve" ? (
                    <>
                      — {e.subject}
                      {e.cvss_score != null && <> · {e.cvss_score.toFixed(1)}</>}
                      {(e.base_verdict || e.target_verdict) && (
                        <>
                          {" "}
                          ·{" "}
                          {e.state === "still_open" && e.base_verdict !== e.target_verdict
                            ? `${e.base_verdict} → ${e.target_verdict}`
                            : e.target_verdict || e.base_verdict}
                        </>
                      )}
                    </>
                  ) : (
                    <>— {e.title}</>
                  )}
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </>
  );
}

// --- shell -------------------------------------------------------------------------------
export function App() {
  const { segs, params } = useRoute();
  let view = <Images />;
  if (segs[0] === "job" && segs[1]) view = <JobView id={segs[1]} />;
  else if (segs[0] === "diff")
    view = <DiffView base0={params.get("base") ?? ""} target0={params.get("target") ?? ""} />;
  return (
    <div className="app">
      <header>
        <a className="brand" href="#/">
          FirmSift
        </a>
        <nav>
          <a href="#/">Images</a>
          <a href="#/diff">Diff</a>
          <a href="/docs">API</a>
        </nav>
      </header>
      <main>{view}</main>
    </div>
  );
}
