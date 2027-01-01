import React, { useState, useEffect, useRef } from "react";
import { Link, useLocation } from "react-router-dom";
import {
  House,
  ScanLine,
  ChartNoAxesColumn,
  ClipboardList,
  Files,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Menu,
  X,
  Search,
  Layers,
  ChevronDown,
  FolderOpen,
  ArrowUpRight,
  LogOut,
  Atom,
  ListTree,
  ShieldAlert,
  Route,
  Shuffle,
  FileDown,
  Activity,
} from "lucide-react";
import { Brand, SourceCode } from "./Identity";
import { api, API_BASE } from "../lib/api";
const remember = (k: string) => {
  try {
    return localStorage.getItem(k) === "true";
  } catch {
    return false;
  }
};
function save(k: string, v: boolean) {
  try {
    localStorage.setItem(k, String(v));
  } catch {
    return;
  }
}
export function AppShell({ children }: { children: React.ReactNode }) {
  const { pathname, search } = useLocation();
  const [small, resize] = useState(() => remember("rc.compact")),
    [pq, expand] = useState(
      () => pathname.startsWith("/quantum") || remember("rc.pq"),
    );
  const [signed, auth] = useState(false),
    [status, setStatus] = useState({ version: "", status: "Checking" }),
    [latest, setLatest] = useState("");
  const drawer = useRef<HTMLDialogElement>(null),
    palette = useRef<HTMLDialogElement>(null);
  const [query, update] = useState("");
  const current = pathname.match(/^\/scans\/([^/]+)/)?.[1];
  const scan = current || new URLSearchParams(search).get("scan") || latest;
  const quantum = pathname.startsWith("/quantum");
  const ctx =
    quantum && new URLSearchParams(search).has("scan")
      ? scan
        ? "?scan=" + encodeURIComponent(scan)
        : ""
      : "";
  const pages = [
    ["/dashboard", "Overview", House],
    ["/scanner", "Scanner", ScanLine],
    [
      scan ? "/scans/" + encodeURIComponent(scan) : "/reports",
      "Scan results",
      ClipboardList,
    ],
    [
      current ? "/scans/" + current + "/intelligence" : "/intelligence",
      "Intelligence",
      ChartNoAxesColumn,
    ],
    ...(
      [
        ["overview", "Overview", Atom],
        ["inventory", "Cryptographic Inventory", ListTree],
        ["risk", "Quantum Risk Analysis", ShieldAlert],
        ["advisor", "Migration Advisor", Route],
        ["agility", "Crypto-Agility", Shuffle],
        ["reports", "CBOM and Reports", FileDown],
      ] as const
    ).map(([k, name, icon]) => ["/quantum/" + k + ctx, name, icon] as const),
    ["/reports", "Reports", Files],
    [
      "/review/index.html" +
        (current ? "?scan=" + encodeURIComponent(current) : ""),
      "Review workspace",
      FolderOpen,
    ],
    ["/settings", "Settings", Settings],
  ] as const;
  const active = pathname.endsWith("/intelligence")
    ? 3
    : current
      ? 2
      : pathname === "/reports"
        ? 10
        : pages.findIndex(([url]) => url.split("?")[0] === pathname);
  function openSearch() {
    drawer.current?.close();
    update("");
    palette.current?.showModal();
    palette.current?.querySelector("input")?.focus();
  }
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (!palette.current?.open) openSearch();
      }
    };
    window.addEventListener("keydown", key);
    fetch(API_BASE + "/api/auth/me")
      .then((r) => (r.ok ? r.json() : null))
      .then((v) => auth(!!v?.authenticated))
      .catch(() => {});
    fetch(API_BASE + "/api/health")
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then(setStatus)
      .catch(() => setStatus({ version: "", status: "Offline" }));
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    drawer.current?.close();
    palette.current?.close();
    if (quantum) expand(true);
    if (!current)
      api
        .listScans(1)
        .then((r) => setLatest(r[0]?.id || ""))
        .catch(() => setLatest(""));
    window.scrollTo(0, 0);
  }, [pathname, quantum, current]);
  function item(i: number, mini = false) {
    const [url, name, Icon] = pages[i];
    const props = {
      className: "nav-item" + (i === active ? " chosen" : ""),
      title: mini ? name : undefined,
      "aria-current": i === active ? ("page" as const) : undefined,
      onClick: () => {
        drawer.current?.close();
        palette.current?.close();
      },
    };
    const content = (
      <>
        <Icon size={18} />
        <span>{name}</span>
        {i === 11 && <ArrowUpRight size={14} />}
      </>
    );
    return i === 11 ? (
      <a key={i} href={url} {...props}>
        {content}
      </a>
    ) : (
      <Link key={i} to={url} {...props}>
        {content}
      </Link>
    );
  }
  function sidebar(mobile = false) {
    const mini = !mobile && small;
    return (
      <div className={"rail" + (mini ? " narrow" : "")}>
        <div className="brandbar">
          <Brand />
          {mobile ? (
            <button
              aria-label="Close navigation"
              onClick={() => drawer.current?.close()}
            >
              <X />
            </button>
          ) : (
            !mini && (
              <button
                title="Collapse sidebar"
                aria-label="Collapse sidebar"
                onClick={() => {
                  resize(true);
                  save("rc.compact", true);
                }}
              >
                <PanelLeftClose size={17} />
              </button>
            )
          )}
        </div>
        {mini && (
          <button
            className="nav-item"
            title="Expand sidebar"
            aria-label="Expand sidebar"
            onClick={() => {
              resize(false);
              save("rc.compact", false);
            }}
          >
            <PanelLeftOpen size={18} />
          </button>
        )}
        <button
          className="nav-item findnav"
          aria-label="Search workspace"
          onClick={openSearch}
          title="Search workspace"
        >
          <Search size={17} />
          <span>Search…</span>
          <kbd>Ctrl K</kbd>
        </button>
        <nav aria-label="Workspace">
          <small>Workspace</small>
          {[0, 1, 2, 3].map((i) => item(i, mini))}
          <button
            className={"nav-item pq-toggle" + (quantum && !pq ? " chosen" : "")}
            aria-expanded={pq}
            title="Quantum Readiness"
            onClick={() => {
              expand(!pq);
              save("rc.pq", !pq);
            }}
          >
            <Layers size={18} />
            <span>Quantum Readiness</span>
            <ChevronDown size={14} />
          </button>
          <div hidden={!pq} className="subnav">
            {[4, 5, 6, 7, 8, 9].map((i) => item(i, mini))}
          </div>
          <small>Management</small>
          {[10, 11].map((i) => item(i, mini))}
        </nav>
        <div className="rail-bottom">
          <SourceCode sidebar />
          {item(12, mini)}
          {signed && (
            <button
              className="nav-item"
              title="Sign out"
              onClick={async () => {
                const r = await fetch("/api/auth/logout", { method: "POST" });
                if (r.ok) window.location.assign("/home");
              }}
            >
              <LogOut size={17} />
              <span>Sign out</span>
            </button>
          )}
          <div className="sys" title={status.status + " " + status.version}>
            <Activity
              size={16}
              color={
                status.status === "ok" ? "var(--success)" : "var(--medium)"
              }
            />
            <span>{status.status === "ok" ? "Connected" : status.status}</span>
            <code>{status.version}</code>
          </div>
        </div>
      </div>
    );
  }
  return (
    <div className={"workspace" + (small ? " compact" : "")}>
      <a className="skip" href="#work">
        Skip to content
      </a>
      <aside className="side">{sidebar()}</aside>
      <dialog className="mobile-nav" ref={drawer} aria-label="Navigation">
        {sidebar(true)}
      </dialog>
      <dialog className="palette" aria-label="Search workspace" ref={palette}>
        <div className="row">
          <Search size={18} />
          <input
            placeholder="Find a workspace"
            aria-label="Find a workspace"
            value={query}
            onChange={(e) => update(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter")
                palette.current?.querySelector("a")?.click();
            }}
          />
          <button
            aria-label="Close search"
            onClick={() => palette.current?.close()}
          >
            <X size={18} />
          </button>
        </div>
        {pages.map(([, name], i) =>
          ((i >= 4 && i <= 9 ? "Quantum " : "") + name)
            .toLowerCase()
            .includes(query.toLowerCase()) ? (
            <div key={i}>
              {i === 4 && <small>Quantum Readiness</small>}
              {item(i)}
            </div>
          ) : null,
        )}
        <p className="nothing">No matching pages</p>
      </dialog>
      <main id="work" tabIndex={-1}>
        <nav className="trail" aria-label="Breadcrumb">
          <button
            className="mobile-open"
            aria-label="Open navigation"
            onClick={() => drawer.current?.showModal()}
          >
            <Menu size={20} />
          </button>
          <Link to="/dashboard">
            {quantum ? "Workspace" : current ? "Repositories" : "RepoCooked"}
          </Link>
          {quantum && (
            <>
              <i>/</i>
              <Link to={"/quantum/overview" + ctx}>Quantum Readiness</Link>
            </>
          )}
          {current && (
            <>
              <i>/</i>
              <Link to={"/scans/" + current}>Scan {current.slice(0, 7)}</Link>
            </>
          )}
          <i>/</i>
          <b>
            {pathname.includes("/findings/")
              ? "Finding"
              : pages[active]?.[1] || "Overview"}
          </b>
        </nav>
        <div className="page-body" key={pathname}>
          {children}
        </div>
      </main>
    </div>
  );
}
