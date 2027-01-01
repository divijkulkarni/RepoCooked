import React, { useState, useEffect } from "react";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { Atom, ArrowRight, Download, Search } from "lucide-react";
import { api, request, API_BASE } from "../lib/api";
import type { Run } from "./Summary";
import { groupAdvice } from "./advice";
import "./quantum.css";

const sections = [
  ["overview", "Overview"],
  ["inventory", "Cryptographic Inventory"],
  ["risk", "Quantum Risk Analysis"],
  ["advisor", "Migration Advisor"],
  ["agility", "Crypto-Agility"],
  ["reports", "CBOM and Reports"],
];
const labels: Record<string, string> = {
  transition: "Public-key transition",
  standardized: "Standardized PQC",
  hybrid: "Hybrid profile",
  "symmetric-review": "Symmetric, hash or KDF review",
  "classical-review": "Separate classical review",
  unknown: "Purpose unconfirmed",
};
type Observation = {
  parameter?: string;
  usage?: string;
  name: string;
  path: string;
  line: number | null;
  kind: string;
  role: string;
  evidence: string;
  confidence: string;
  category: string;
  reference: string;
  advice: string;
};
type Detail = Run & {
  items: Observation[];
  matches: number;
  size: number;
  page: number;
};

function Distribution({ counts }: { counts: Record<string, number> }) {
  const pairs = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  return (
    <section className="panel p-5">
      <h2>Algorithm distribution</h2>
      {pairs.length === 0 ? (
        <p>No matching observations.</p>
      ) : (
        pairs.map(([label, n]) => (
          <div key={label} className="pq-bar">
            <span>{label}</span>
            <meter aria-label={label} min={0} max={pairs[0][1]} value={n} />
            <b>{n}</b>
          </div>
        ))
      )}
    </section>
  );
}

function Content({ id, section }: { id: string; section: string }) {
  const [q, setQ] = useState("");
  const [category, setCategory] = useState(
    section === "risk" ? "transition" : "",
  );
  const [page, setPage] = useState(1);
  const [data, setData] = useState<Detail>();
  const [error, setError] = useState("");
  const [retry, again] = useState(0);
  const list = ["inventory", "risk", "advisor"].includes(section);
  const url = "/api/quantum/" + encodeURIComponent(id);
  useEffect(() => {
    const ctrl = new AbortController();
    setData(undefined);
    setError("");
    const params = new URLSearchParams({
      q,
      category,
      page: String(page),
      size: list ? "20" : "1",
    });
    const timer = window.setTimeout(
      () =>
        request<Detail>(url + "?" + params, { signal: ctrl.signal })
          .then((v) => {
            if (!ctrl.signal.aborted) setData(v);
          })
          .catch((e) => {
            if (!ctrl.signal.aborted) setError(e.message);
          }),
      q ? 220 : 0,
    );
    return () => {
      window.clearTimeout(timer);
      ctrl.abort();
    };
  }, [url, q, category, page, retry, list]);
  const s = data?.summary;
  return (
    <>
      {list && (
        <div className="pq-filters">
          <label>
            <Search size={15} /> Find evidence
            <input
              type="search"
              className="input-dark"
              value={q}
              maxLength={120}
              onChange={(e) => {
                setQ(e.target.value);
                setPage(1);
              }}
              placeholder="Algorithm, path, purpose or confidence"
            />
          </label>
          <label>
            Classification
            <select
              className="input-dark"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All classifications</option>
              {Object.entries(labels).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
          </label>
        </div>
      )}
      {error ? (
        <div role="alert">
          {error}{" "}
          <button className="btn-secondary" onClick={() => again(retry + 1)}>
            Retry
          </button>
        </div>
      ) : !s || !data ? (
        <p role="status">Loading inventory…</p>
      ) : (
        <>
          {(s.limited || s.unsupported > 0 || s.skipped > 0) && (
            <p className="pq-notice">
              Coverage gaps · {s.partial}{" "}
              {s.attempted === undefined ? "partial or oversized" : "partial"}{" "}
              files · {s.unsupported} unsupported sources · {s.skipped} excluded
              on import{s.limited ? " · Scoring withheld" : ""}
            </p>
          )}
          {section === "overview" && (
            <>
              <div className="pq-metrics">
                <section className="panel">
                  <small>Readiness estimate</small>
                  <strong>
                    {s.score === null ? "Unscored" : s.score + "/100"}
                  </strong>
                  <p>Policy {s.version} · heuristic</p>
                </section>
                <section className="panel">
                  <small>Observations</small>
                  <strong>{s.total}</strong>
                  <p>
                    {s.checked} of {s.eligible} eligible files checked
                  </p>
                </section>
                <section className="panel">
                  <small>Public-key transition</small>
                  <strong>{s.counts.transition || 0}</strong>
                  <p>Across {s.transition_files} files</p>
                </section>
              </div>
              {!s.total && (
                <p className="pq-notice">
                  No cryptographic evidence detected. Check unsupported files
                  and runtime configuration before drawing conclusions.
                </p>
              )}
              {s.attempted !== undefined && (
                <section className="panel p-5">
                  <h2>Evidence confidence {s.evidence_confidence}</h2>
                  <p>
                    {s.attempted} attempted / {s.fully_analyzed} fully analyzed
                    / {s.partial} partial / {s.not_checked} unchecked of{" "}
                    {s.eligible} eligible
                  </p>
                  {s.inventory_limit_reached && (
                    <p>
                      Inventory limit reached. Additional observations may be
                      missing.
                    </p>
                  )}
                  {s.unscored_reasons?.map((x) => (
                    <p key={x}>{x}</p>
                  ))}
                  {[s.gap_reasons, s.skipped_reasons].map(
                    (group, i) =>
                      group &&
                      Object.keys(group).length > 0 && (
                        <p key={i}>
                          {i ? "Import exclusions" : "Analysis gaps"} /{" "}
                          {Object.entries(group)
                            .map(([k, n]) => k.replaceAll("_", " ") + " " + n)
                            .join(" / ")}
                        </p>
                      ),
                  )}
                </section>
              )}
              <Distribution counts={s.algorithms} />
              <section className="panel p-5">
                <h2>How to read this scan</h2>
                <p>
                  {s.score === null
                    ? "No score without usable evidence and a complete eligible pass."
                    : "From 100, subtract " +
                      s.penalties.migration +
                      " for migration effort and confidence, " +
                      s.penalties.coverage +
                      " for coverage gaps and " +
                      s.penalties.coordination +
                      " for coordination."}
                </p>
                <p>
                  {s.reused} files reused · {s.removed} previous inputs removed
                  · Lock graph {s.dependency_coverage}
                </p>
                {s.verified !== null && (
                  <p>
                    {s.verified
                      ? "Reused observations matched fresh analysis."
                      : "Comparison differed. Fresh results used."}
                  </p>
                )}
                <Link className="pq-link" to={"/quantum/inventory?scan=" + id}>
                  Inspect evidence <ArrowRight size={14} />
                </Link>
              </section>
            </>
          )}
          {section === "agility" && (
            <section className="panel p-5">
              <h2>{s.agility}</h2>
              <p>
                {s.transition_files} files contain public-key transition
                evidence. File spread estimates coordination effort. It cannot
                prove that algorithms are configurable.
              </p>
              <ol className="list-decimal pl-5 space-y-2 text-sm">
                <li>Map protocols, libraries and service owners.</li>
                <li>
                  Test provider selection and version negotiation in an isolated
                  environment.
                </li>
                <li>
                  Verify interoperability, key rotation and rollback before
                  migrating.
                </li>
              </ol>
              <Link className="pq-link" to={"/quantum/advisor?scan=" + id}>
                Review migration advice →
              </Link>
            </section>
          )}
          {section === "reports" && (
            <section className="panel p-5">
              <h2>Inventory exports</h2>
              <p>
                Includes file paths and classification evidence. Review before
                sharing. Downloads use the complete recorded inventory.
              </p>
              <div className="flex gap-3 flex-wrap">
                {[
                  ["CycloneDX 1.6 CBOM", API_BASE + url + "/cbom"],
                  ["JSON", api.reportUrl(id, "json", true)],
                  ["SARIF", api.reportUrl(id, "sarif", true)],
                ].map(([name, href]) => (
                  <a key={name} className="btn-secondary" href={href} download>
                    <Download size={15} />
                    {name}
                  </a>
                ))}
              </div>
              <h2>Classification sources · {s.version}</h2>
              {Object.entries(s.references).map(([name, href]) => (
                <a
                  className="pq-link mr-5"
                  key={name}
                  href={href}
                  target="_blank"
                  rel="noreferrer"
                >
                  {name} ↗
                </a>
              ))}
            </section>
          )}
          <small>
            Lock graph / {s.dependency_coverage || "unknown"} &middot; {s.total}{" "}
            observations
          </small>
          {list && (
            <>
              {section === "risk" && <Distribution counts={s.algorithms} />}
              {section === "risk" && (
                <p>
                  Public-key transition is a migration priority. Data retention
                  and capture exposure require a separate assessment.
                </p>
              )}
              {section === "advisor" && (
                <p>
                  Start with active public-key operations, then confirm unknowns
                  with owners. Signature and key establishment options serve
                  different purposes.
                </p>
              )}
              <div role="status" className="text-sm text-slate-400">
                {data.matches} matching observations
              </div>
              {!data.matches && (
                <p className="panel p-5">
                  No observations match this view. Check filters and input
                  coverage.
                </p>
              )}
              {section === "advisor" ? (
                groupAdvice(data.items).map(([advice, items]) => (
                  <details key={advice} className="panel p-4">
                    <summary>
                      {advice} ({items.length} on this page)
                    </summary>
                    {items.map((r, i) => (
                      <p key={i}>
                        <b>{r.parameter || r.name}</b> / {r.kind} / {r.usage} /{" "}
                        {r.confidence} confidence
                        <code>
                          {r.path}
                          {r.line ? ":" + r.line : " (file)"}
                        </code>{" "}
                        {r.evidence} / {r.role} / {labels[r.category]}{" "}
                        <a
                          className="pq-link"
                          href={s.references[r.reference]}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {r.reference}
                        </a>
                      </p>
                    ))}
                  </details>
                ))
              ) : section === "inventory" ? (
                <Inventory rows={data.items} sources={s.references} />
              ) : (
                data.items.map((r, i) => (
                  <article className="panel p-4" key={i}>
                    <div className="flex flex-wrap gap-2 items-center">
                      <b>{r.name}</b>
                      <span className="pq-chip">{labels[r.category]}</span>
                      <small>{r.confidence} confidence</small>
                    </div>
                    <code>
                      {r.path}
                      {r.line ? ":" + r.line : " · file level"}
                    </code>
                    <p>
                      {[r.evidence, r.role, r.kind, r.parameter, r.usage]
                        .filter(Boolean)
                        .join(" / ")}
                    </p>
                    <p>{r.advice}</p>
                    <a
                      className="pq-link"
                      href={s.references[r.reference]}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {r.reference} ↗
                    </a>
                  </article>
                ))
              )}
              {data.matches > data.size && (
                <div className="flex items-center gap-3">
                  <button
                    className="btn-secondary"
                    disabled={page <= 1}
                    onClick={() => setPage(page - 1)}
                  >
                    Previous
                  </button>
                  <span>
                    {page} / {Math.ceil(data.matches / data.size)}
                  </span>
                  <button
                    className="btn-secondary"
                    disabled={page * data.size >= data.matches}
                    onClick={() => setPage(page + 1)}
                  >
                    Next
                  </button>
                </div>
              )}
            </>
          )}
          <details className="panel p-4">
            <summary>Analysis limitations</summary>
            {s.limitations.map((x) => (
              <p key={x}>{x}</p>
            ))}
          </details>
        </>
      )}
    </>
  );
}

export default function Workspace() {
  const { section = "overview" } = useParams();
  const [params, setParams] = useSearchParams();
  const [runs, setRuns] = useState<Run[]>();
  const [error, setError] = useState("");
  const [reload, refresh] = useState(0);
  const [offset, setOffset] = useState(0);
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const title = sections.find(([name]) => name === section)?.[1];
  useEffect(() => {
    const ctrl = new AbortController();
    setError("");
    setBusy(true);
    request<Run[]>("/api/quantum?limit=31&offset=" + offset, {
      signal: ctrl.signal,
    })
      .then((rows) => {
        if (ctrl.signal.aborted) return;
        setMore(rows.length > 30);
        setRuns((old) => [...(offset ? old || [] : []), ...rows.slice(0, 30)]);
        setBusy(false);
      })
      .catch((e) => {
        if (!ctrl.signal.aborted) {
          setError(e.message);
          setBusy(false);
        }
      });
    return () => ctrl.abort();
  }, [reload, offset]);
  if (!title) return <Navigate replace to="/quantum/overview" />;
  const id = params.get("scan") || runs?.[0]?.scan_id;
  return (
    <div className="pq-grid">
      <div className="pq-body">
        <div className="page-line">
          <h1 className="row">
            <Atom size={26} />
            {title}
          </h1>
          <Link className="btn-secondary" to="/scanner?profile=quantum">
            New readiness scan
          </Link>
        </div>
        <p>
          Migration planning only. This estimate is independent of security risk
          and cannot certify quantum safety.
        </p>
        {error ? (
          <div role="alert">
            {error}{" "}
            <button
              className="btn-secondary"
              onClick={() => refresh((x) => x + 1)}
            >
              Retry
            </button>
          </div>
        ) : !runs ? (
          <p role="status">Loading scans…</p>
        ) : !id ? (
          <section className="panel p-6">
            <h2>No completed inventories</h2>
            <p>Run a readiness scan on a trusted repository to begin.</p>
            <Link className="btn-primary" to="/scanner?profile=quantum">
              Start scan
            </Link>
          </section>
        ) : (
          <>
            <label className="text-sm">
              Completed scan
              <select
                className="input-dark w-full mt-2"
                value={id}
                onChange={(e) => setParams({ scan: e.target.value })}
              >
                {!runs.some((r) => r.scan_id === id) && (
                  <option value={id}>Selected scan</option>
                )}
                {runs.map((r) => (
                  <option value={r.scan_id} key={r.scan_id}>
                    {r.name} · {r.branch} ·{" "}
                    {new Date(r.created_at).toLocaleString()}
                  </option>
                ))}
              </select>
            </label>
            {more && (
              <button
                className="pq-link"
                disabled={busy}
                onClick={() => setOffset(offset + 30)}
              >
                Load older scans
              </button>
            )}
            <Content key={id + section} id={id} section={section} />
          </>
        )}
      </div>
    </div>
  );
}

function Inventory({
  rows,
  sources,
}: {
  rows: Observation[];
  sources: Record<string, string>;
}) {
  const [order, setOrder] = useState<{
    field: "name" | "confidence" | "path" | "category";
    dir: number;
  }>({ field: "name", dir: 1 });
  if (!rows.length) return null;
  return (
    <div
      className="panel overflow-x-auto"
      role="region"
      tabIndex={0}
      aria-label="Inventory table"
    >
      <table className="w-full text-left">
        <caption className="text-left text-slate-400 p-3">
          Sort this page by column. Expand an algorithm for evidence.
        </caption>
        <thead>
          <tr>
            {(["name", "category", "path", "confidence"] as const).map(
              (field, i) => (
                <th
                  key={field}
                  aria-sort={
                    field !== order.field
                      ? "none"
                      : order.dir === 1
                        ? "ascending"
                        : "descending"
                  }
                >
                  <button
                    onClick={() =>
                      setOrder({
                        field,
                        dir: field === order.field ? -order.dir : 1,
                      })
                    }
                  >
                    {
                      ["Algorithm", "Classification", "Location", "Confidence"][
                        i
                      ]
                    }{" "}
                    {order.field !== field ? "↕" : order.dir === 1 ? "↑" : "↓"}
                  </button>
                </th>
              ),
            )}
          </tr>
        </thead>
        <tbody>
          {rows
            .map((r, i) => ({ r, i }))
            .sort(
              (a, b) =>
                order.dir * a.r[order.field].localeCompare(b.r[order.field]),
            )
            .map(({ r, i }) => (
              <tr
                className="border-t border-slate-800"
                key={r.path + ":" + r.line + ":" + r.name + i}
              >
                <td>
                  <details>
                    <summary>{r.name}</summary>
                    <p>
                      {[r.parameter, r.role, r.kind, r.evidence]
                        .filter(Boolean)
                        .join(" / ")}
                    </p>
                    <a
                      className="pq-link"
                      href={sources[r.reference]}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {r.reference} ↗
                    </a>
                  </details>
                  <small>{r.usage}</small>
                </td>
                <td>{labels[r.category] || r.category}</td>
                <td>
                  <code>
                    {r.path}
                    {r.line ? ":" + r.line : " · file level"}
                  </code>
                </td>
                <td>{r.confidence}</td>
              </tr>
            ))}
        </tbody>
      </table>
    </div>
  );
}
