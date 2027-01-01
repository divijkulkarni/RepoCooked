"""Optional OSV checks for exact locked versions via the fixed public OSV endpoint."""

import json
import re
import time
from collections import OrderedDict, defaultdict
from threading import Lock

import httpx
from packaging.version import InvalidVersion, Version

from app.engines.analyzers.base import AnalyzerResult
from app.engines.normalizer import NormalizedFinding
from app.intelligence.lock_graph import NAME, VERSION

ID = re.compile(r"[A-Za-z0-9_-]{1,100}")


def _fetch(client, path, until, queries=None):
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError
    kwargs = {"json": {"queries": queries}} if queries else {}
    with client.stream(
        "POST" if queries else "GET", path, timeout=min(6, left), **kwargs
    ) as response:
        response.raise_for_status()
        data = bytearray()
        for block in response.iter_bytes(chunk_size=16384):
            if len(data) + len(block) > 2_000_000 or time.monotonic() > until:
                raise ValueError("response budget")
            data.extend(block)
        return json.loads(data)


def fixes(detail, eco, name, version):
    # Only report a boundary from a matching range containing the locked version.
    result = set()
    for affected in detail.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != eco or pkg.get("name") != name:
            continue
        for interval in affected.get("ranges", []):
            if interval.get("type") not in {"SEMVER", "ECOSYSTEM"}:
                continue
            inside = False
            for event in interval.get("events", []):
                try:
                    if "introduced" in event:
                        inside = Version(event["introduced"]) <= Version(version)
                    elif "fixed" in event:
                        if (
                            inside
                            and Version(event["fixed"]) > Version(version)
                            and VERSION.fullmatch(event["fixed"])
                        ):
                            result.add(event["fixed"])
                        inside = False
                    else:
                        inside = False
                except (InvalidVersion, TypeError):
                    inside = False
    return sorted(result, key=Version)


# Only short-lived validated public coordinates, never repository paths.
_cache = OrderedDict()
_guard = Lock()


def _batch(client, batch, until, stop, cache):
    known = {}
    if cache:
        with _guard:
            for key in batch:
                expiry, ids = _cache.get(key, (0, ()))
                if expiry > time.monotonic():
                    known[key] = {"vulns": [{"id": x} for x in ids]}
    missing = [k for k in batch if k not in known]
    hits = len(known)
    if missing:
        queries = [
            {"package": {"ecosystem": e, "name": n}, "version": v}
            for e, n, v in missing
        ]
        if stop.is_set():
            raise TimeoutError
        rows = _fetch(client, "/v1/querybatch", until, queries)["results"]
        if not isinstance(rows, list) or len(rows) != len(missing):
            raise ValueError("incomplete batch")
        for key, row in zip(missing, rows, strict=True):
            if (
                not isinstance(row, dict)
                or set(row) - {"vulns", "next_page_token"}
                or not isinstance(row.get("vulns", []), list)
            ):
                raise ValueError("invalid result")
            ids = tuple(v["id"] for v in row.get("vulns", [])[:50])
            if any(not ID.fullmatch(x) for x in ids):
                raise ValueError("invalid identifier")
            known[key] = {
                "vulns": [{"id": x} for x in ids],
                "next_page_token": bool(
                    row.get("next_page_token") or len(row.get("vulns", [])) > 50
                ),
            }
            if (
                cache
                and not row.get("next_page_token")
                and len(row.get("vulns", [])) <= 10
            ):
                with _guard:
                    _cache[key] = (time.monotonic() + 300, ids)
                    _cache.move_to_end(key)
                    if len(_cache) > 5000:
                        _cache.popitem(last=False)
    return [known[k] for k in batch], hits


def audit(graph, until, stop, transport=None):
    start = time.monotonic()
    until = min(until, start + 25)
    result = AnalyzerResult("osv", "OSV lockfile advisories", [], "not_applicable")
    groups = defaultdict(list)
    for node in graph["nodes"]:
        if node.get("workspace") or node.get("unverified_alias"):
            continue
        if NAME.fullmatch(node["name"]) and VERSION.fullmatch(node["version"]):
            groups[(node["ecosystem"], node["name"], node["version"])].append(node)
    if not groups:
        graph["advisories"] = "no exact versions"
        result.message = "No supported locked versions."
        return result
    # The graph already caps nodes at 5,000. Reuse complete coordinates
    # first and keep the existing budget of 20 outbound batch requests.
    keys = list(groups)[:5000]
    if transport is None:
        with _guard:
            warm = {k for k in keys if _cache.get(k, (0, ()))[0] > start}
        keys.sort(key=lambda key: key not in warm)
    requests = 0
    reason = ""
    hits = 0
    details = {}
    metadata_only = set()
    checked = 0
    incomplete = len(groups) > len(keys) or bool(graph["issues"])
    try:
        with httpx.Client(
            base_url="https://api.osv.dev",
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        ) as client:
            pending = []
            for offset in range(0, len(keys), 100):
                if stop.is_set() or time.monotonic() >= until:
                    incomplete = True
                    break
                batch = keys[offset : offset + 100]
                if requests >= 20:
                    reason = "Batch budget reached."
                    incomplete = True
                    break
                try:
                    rows, cached = _batch(client, batch, until, stop, transport is None)
                    requests += int(cached != len(batch))
                except httpx.HTTPStatusError as exc:
                    reason = (
                        f"Advisory service returned HTTP {exc.response.status_code}."
                    )
                    incomplete = True
                    break
                except (httpx.TransportError, TimeoutError):
                    reason = "Advisory service unavailable or timed out."
                    incomplete = True
                    break
                except (
                    TypeError,
                    ValueError,
                    AttributeError,
                    KeyError,
                    httpx.HTTPError,
                    RecursionError,
                ):
                    incomplete = True
                    break
                hits += cached
                for key, row in zip(batch, rows, strict=True):
                    checked += 1
                    incomplete |= bool(
                        row.get("next_page_token") or len(row.get("vulns", [])) > 50
                    )
                    if row.get("vulns"):
                        pending.append((key, row))
            # Check coordinates before spending the remaining time on fix details.
            for key, row in pending:
                if stop.is_set():
                    raise TimeoutError
                for match in row.get("vulns", [])[:50]:
                    adv = match["id"]
                    if (
                        not ID.fullmatch(adv)
                        or stop.is_set()
                        or len(result.findings) >= 500
                    ):
                        raise ValueError("advisory limit")
                    if adv not in details:
                        details[adv] = {}
                        if len(details) <= 25:
                            try:
                                response = _fetch(client, "/v1/vulns/" + adv, until)
                                if (
                                    not isinstance(response, dict)
                                    or response.get("id", adv) != adv
                                    or not isinstance(
                                        response.get("affected", []), list
                                    )
                                    or not all(
                                        isinstance(a, dict)
                                        and isinstance(a.get("package"), dict)
                                        and isinstance(a.get("ranges", []), list)
                                        for a in response.get("affected", [])
                                    )
                                    or any(
                                        not isinstance(response.get(k, []), list)
                                        for k in ("aliases", "severity")
                                    )
                                ):
                                    incomplete = True
                                else:
                                    details[adv] = response
                            except (ValueError, httpx.HTTPError, TimeoutError):
                                incomplete = True
                        else:
                            incomplete = True
                    eco, name, version = key
                    if "affected" in details[adv] and not any(
                        a["package"].get("name") == name
                        and a["package"].get("ecosystem") == eco
                        for a in details[adv].get("affected", [])
                    ):
                        incomplete = True
                    try:
                        versions = fixes(details[adv], eco, name, version)
                    except (AttributeError, TypeError, ValueError, KeyError):
                        versions = []
                        incomplete = True
                    detail = details[adv]
                    aliases = [
                        x
                        for x in detail.get("aliases", [])
                        if isinstance(x, str)
                        and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", x)
                    ][:10]
                    vectors = [
                        x["score"]
                        for x in detail.get("severity", [])
                        if isinstance(x, dict)
                        and isinstance(x.get("score"), str)
                        and re.fullmatch(
                            r"CVSS:[0-9.]+(?:/[A-Za-z0-9.]+:[A-Za-z0-9.]+)+",
                            x["score"],
                        )
                        and len(x["score"]) <= 256
                    ][:3]
                    if "affected" not in detail:
                        if not aliases and not vectors:
                            incomplete = True
                        else:
                            metadata_only.add(adv)
                    guidance = (
                        "Review fixed boundaries "
                        + ", ".join(versions)
                        + ". Verify compatibility and regenerate the lockfile."
                        if versions
                        else "No verified fix boundary retrieved. Check the advisory before updating."
                    )
                    locks = set()
                    for node in groups[key]:
                        node.setdefault("advisories", []).append(
                            {
                                "id": adv,
                                "fixes": versions,
                                "cves": aliases,
                                "cvss": vectors,
                            }
                        )
                        if node["lock"] in locks:
                            continue
                        if len(result.findings) >= 500:
                            raise ValueError("advisory limit")
                        locks.add(node["lock"])
                        result.findings.append(
                            NormalizedFinding(
                                rule_id="osv." + adv,
                                title=f"{eco} {name} {version} matches {adv}",
                                description=" ".join(
                                    aliases
                                    + vectors
                                    + [
                                        "OSV package and version match. Runtime reachability and impact are unverified. Medium is a review default."
                                    ]
                                ),
                                file_path=node["lock"],
                                start_line=1,
                                end_line=1,
                                severity="medium",
                                confidence="high",
                                analyzer="osv",
                                category="dependency",
                                evidence="https://osv.dev/vulnerability/" + adv,
                                remediation=guidance,
                            ).finalize()
                        )
    except (
        TypeError,
        ValueError,
        AttributeError,
        KeyError,
        TimeoutError,
        httpx.HTTPError,
        RecursionError,
    ):
        incomplete = True
    graph["advisory_counts"] = {
        "checked": checked,
        "total": len(groups),
        "cached": hits,
    }
    result.status = (
        "failed" if not checked else "partial" if incomplete else "completed"
    )
    result.diagnostics.update(
        metadata_only_advisories=len(metadata_only),
        batch_requests=requests,
        cached_versions=hits,
        remaining_versions=len(groups) - checked,
    )
    result.message = f"OSV {result.status}. Checked {checked} of {len(groups)} unique versions ({hits} cached). Review graph gaps and missing fixes."
    if metadata_only:
        result.message += f" {len(metadata_only)} advisory record(s) returned metadata without affected ranges."
    if stop.is_set():
        reason = "Cancelled."
    elif not reason and time.monotonic() >= until and checked < len(groups):
        reason = "Advisory time budget exhausted."
    if reason:
        result.message += " " + reason
    result.duration_seconds = time.monotonic() - start
    graph["advisories"] = result.message
    return result
