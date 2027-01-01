import React, { useState, useRef, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  ArrowUpRight,
  TriangleAlert,
  Lock,
  Search,
  ListFilter,
  X,
  ChevronRight,
  ChevronLeft,
} from "lucide-react";
import { api } from "../lib/api";
import type { Finding } from "../types/api";
import { SeverityBadge } from "./Badges";
import { Source, evidence, safeText } from "./Evidence";

function Inspector({
  finding: f,
  rows,
  refresh,
}: {
  finding: Finding;
  rows: Finding[];
  refresh: () => void;
}) {
  const [tab, set] = useState("Evidence"),
    [notice, notify] = useState(""),
    [busy, working] = useState(false);
  const [confirm, setConfirm] = useState(false),
    [reason, explain] = useState("");
  const ai = f.ai_explanation,
    why = f.context_info?.exposure;
  const related =
    tab !== "Related"
      ? []
      : rows.filter(
          (r) =>
            r.id !== f.id &&
            (r.file_path === f.file_path ||
              (f.cluster_id != null && r.cluster_id === f.cluster_id)),
        );
  const detail = "/scans/" + f.scan_id + "/findings/";
  async function vote() {
    working(true);
    try {
      await api.feedback(
        f.id,
        f.actionable === false ? "clear" : "suppress",
        f.actionable === false ? undefined : reason.trim(),
      );
      setConfirm(false);
      explain("");
      notify("Review saved");
      refresh();
    } catch {
      notify("Unable to save review. Please retry.");
    } finally {
      working(false);
    }
  }
  return (
    <>
      <div className="inspect-tabs">
        {["Evidence", "Remediation", "Analysis", "Related"].map((t) => (
          <button key={t} aria-pressed={tab === t} onClick={() => set(t)}>
            {t}
          </button>
        ))}
      </div>
      <div className="inspect-scroll">
        <h2>{safeText(f.title)}</h2>
        <div className="row">
          <SeverityBadge severity={f.severity} />
          {f.cwe_id && <span className="tag">{f.cwe_id}</span>}
          {f.actionable === false && <span className="tag">Dismissed</span>}
        </div>
        <code>
          {safeText(f.file_path)}:{f.start_line}
        </code>
        {tab === "Evidence" ? (
          <>
            <Source finding={f} />
            <div>
              Detected by
              <div className="row mt-2">
                {[...new Set([f.analyzer, ...(f.merged_analyzers || [])])].map(
                  (a) => (
                    <span key={a} className="tag">
                      {a}
                    </span>
                  ),
                )}
              </div>
            </div>
            {why && (
              <p>
                {why.context} · {why.reason}
              </p>
            )}
            <details>
              <summary>Scanner evidence</summary>
              <p>
                {evidence(f, f.evidence || "No further evidence available.")}
              </p>
            </details>
          </>
        ) : tab === "Remediation" ? (
          <>
            <h3>Recommended change</h3>
            <p>
              {safeText(
                ai?.remediation_recommendation ||
                  f.remediation ||
                  "No remediation supplied. Review the rule and source context.",
              )}
            </p>
            {ai?.suggested_code_fix && (
              <pre className="sample-code">
                {evidence(f, ai.suggested_code_fix)}
              </pre>
            )}
            {ai && (
              <small>
                {ai.is_ai_generated ? "AI guidance" : "Deterministic guidance"}{" "}
                · {ai.provider}
              </small>
            )}
          </>
        ) : tab === "Analysis" ? (
          <>
            <p>{safeText(f.description)}</p>
            <h3>Raw heuristic risk · {f.risk_score.toFixed(2)}</h3>
            <p>{f.risk_factors?.exploitability_reason}</p>
            {why && (
              <p>
                Contextual exposure · {why.context} · Weight {why.weight}
                <br />
                {why.reason}
              </p>
            )}
            {ai && (
              <>
                <h3>
                  {ai.is_ai_generated ? "AI review" : "Deterministic guidance"}
                </h3>
                <p>{safeText(ai.summary)}</p>
                <p>{safeText(ai.potential_impact)}</p>
              </>
            )}
            <code>
              {f.rule_id} · {f.confidence} confidence
            </code>
          </>
        ) : (
          <>
            <h3>Same file or cluster in current results</h3>
            {related.length ? (
              related.slice(0, 30).map((r) => (
                <Link key={r.id} className="nav-item" to={detail + r.id}>
                  {safeText(r.title)} · {r.start_line}
                  <ChevronRight size={14} />
                </Link>
              ))
            ) : (
              <p>No related findings in this selection.</p>
            )}
            {related.length > 30 && (
              <small>Showing 30 of {related.length}</small>
            )}
          </>
        )}
        <div className="row">
          <Link className="btn-secondary" to={detail + f.id}>
            Full review <ArrowUpRight size={15} />
          </Link>
          <button
            className="btn-secondary"
            disabled={busy}
            onClick={() => (f.actionable === false ? vote() : setConfirm(true))}
          >
            {f.actionable === false ? "Restore" : "Mark false positive"}
          </button>
        </div>
        {confirm && (
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && reason.trim()) vote();
            }}
          >
            <label>
              Reason for dismissal
              <input
                className="input-dark"
                required
                maxLength={500}
                placeholder="Omit sensitive data"
                value={reason}
                onChange={(e) => explain(e.target.value)}
              />
            </label>
            <div className="row">
              <button className="btn-primary" disabled={!reason.trim() || busy}>
                Dismiss for this scan
              </button>
              <button
                className="btn-secondary"
                disabled={busy}
                type="button"
                onClick={() => setConfirm(false)}
              >
                Cancel
              </button>
            </div>
          </form>
        )}
        {notice && <p role="status">{notice}</p>}
      </div>
    </>
  );
}

export function Investigation({
  rows,
  filters,
  active,
  reset,
  search,
  setSearch,
  busy,
  refresh,
  empty,
}: {
  rows: Finding[];
  filters: React.ReactNode;
  active: boolean;
  reset: () => void;
  search: string;
  setSearch: (s: string) => void;
  busy: boolean;
  refresh: () => void;
  empty: string;
}) {
  const [selected, pick] = useState(""),
    [open, toggle] = useState(false),
    [sort, order] = useState("priority"),
    [page, go] = useState(0);
  const dialog = useRef<HTMLDialogElement>(null),
    list = useRef<HTMLDivElement>(null);
  const ordered = React.useMemo(
    () =>
      sort === "priority"
        ? rows
        : [...rows].sort((a, b) =>
            sort === "file"
              ? a.file_path.localeCompare(b.file_path) ||
                a.start_line - b.start_line
              : b.risk_score - a.risk_score,
          ),
    [rows, sort],
  );
  const size = 60;
  const pages = Math.ceil(rows.length / size);
  const current = Math.max(0, Math.min(page, pages - 1));
  const visible = ordered.slice(current * size, (current + 1) * size);
  const f = visible.find((x) => x.id === selected) || visible[0];
  useEffect(() => {
    go(0);
    if (list.current) list.current.scrollTop = 0;
  }, [rows, sort]);
  useEffect(() => {
    if (!f) dialog.current?.close();
  }, [f]);
  function move(n: number) {
    go(n);
    pick("");
    if (list.current) list.current.scrollTop = 0;
  }
  return (
    <div className="investigation">
      <section className="findings panel" aria-busy={busy}>
        <div className="find-head">
          <div className="page-line">
            <h2>Findings ({rows.length})</h2>
            {busy ? (
              <small role="status">Updating…</small>
            ) : (
              active && (
                <button className="hot" onClick={reset}>
                  Clear filters
                </button>
              )
            )}
          </div>
          <div className="row">
            <label className="finder">
              <Search size={17} />
              <input
                aria-label="Search findings"
                maxLength={200}
                placeholder="Search findings…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <button
              className="btn-secondary"
              aria-label="Filter and sort findings"
              title="Filter and sort findings"
              aria-expanded={open}
              onClick={() => toggle(!open)}
            >
              <ListFilter size={18} />
            </button>
          </div>
          {open && (
            <div className="filter-box">
              {filters}
              <select
                aria-label="Sort by"
                className="input-dark"
                value={sort}
                onChange={(e) => order(e.target.value)}
              >
                <option value="priority">Severity & priority</option>
                <option value="risk">Highest risk</option>
                <option value="file">File and line</option>
              </select>
            </div>
          )}
        </div>
        <div className="find-list" ref={list}>
          {visible.map((x, i) => (
            <button
              key={x.id}
              aria-current={f.id === x.id ? "true" : undefined}
              className={"find-row " + x.severity}
              onClick={() => {
                pick(x.id);
                if (matchMedia("(max-width: 919px)").matches)
                  dialog.current?.showModal();
              }}
              onKeyDown={(e) => {
                if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key))
                  return;
                e.preventDefault();
                const pos =
                  e.key === "Home"
                    ? 0
                    : e.key === "End"
                      ? visible.length - 1
                      : i + (e.key === "ArrowDown" ? 1 : -1);
                if (visible[pos]) {
                  pick(visible[pos].id);
                  list.current?.querySelectorAll("button")[pos].focus();
                }
              }}
            >
              {x.is_secret ? <Lock size={19} /> : <TriangleAlert size={19} />}
              <span>
                <b>{safeText(x.title)}</b>
                <code>
                  {safeText(x.file_path.split("/").pop() || "")}:{x.start_line}
                  {x.actionable === false ? " · Dismissed" : ""}
                </code>
              </span>
              <SeverityBadge severity={x.severity} />
            </button>
          ))}
          {!f && <p className="empty">{empty}</p>}
        </div>
        {pages > 1 && (
          <div className="page-line pager">
            <button
              aria-label="Previous findings"
              disabled={!current}
              onClick={() => move(current - 1)}
            >
              <ChevronLeft />
            </button>
            {current + 1} / {pages}
            <button
              aria-label="Next findings"
              disabled={current + 1 === pages}
              onClick={() => move(current + 1)}
            >
              <ChevronRight />
            </button>
          </div>
        )}
      </section>
      <section className="panel inspector desk">
        {f ? (
          <Inspector key={f.id} finding={f} rows={rows} refresh={refresh} />
        ) : (
          <p className="empty">Select a finding to inspect its evidence.</p>
        )}
      </section>
      <dialog
        className="inspector drawer"
        ref={dialog}
        aria-label="Finding details"
      >
        <button
          className="close-detail"
          aria-label="Close finding"
          onClick={() => dialog.current?.close()}
        >
          <X size={19} />
        </button>
        {f && (
          <Inspector key={f.id} finding={f} rows={rows} refresh={refresh} />
        )}
      </dialog>
    </div>
  );
}
