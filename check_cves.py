#!/usr/bin/env python3
from __future__ import annotations

import argparse
import datetime
import json
import os
import urllib.error
import urllib.parse
import urllib.request

API_LIST = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
API_DETAIL = "https://access.redhat.com/hydra/rest/securitydata/cve/{cve_id}.json"
DEFAULT_STATE_FILE = "tracked_cves.json"
DEFAULT_REPORT_FILE = "cve-report.md"

# Component/package prefixes matched case-insensitively against
# `package` (affected_release) and `package_name` (package_state) only.
TARGET_COMPONENTS = [
    # OpenShift 4 & 5
    "openshift4/",
    "openshift5/",
    "ose-",
    "openshift-",
    # Quay
    "quay/",
    "quay-",
    # ACS (Advanced Cluster Security)
    "advanced-cluster-security/",
    "rhacs-",
    # ACM (Advanced Cluster Management)
    "rhacm2/",
    "multicluster-engine/",
    "acm-",
    # ODF / RHOCS (OpenShift Data Foundation)
    "odf4/",
    "ocs4/",
    "rhocs",
    "rook-ceph",
    "mcg-",
    # Keycloak (Red Hat Build of Keycloak)
    "rhbk/",
    "keycloak",
]


def fetch_json(url: str) -> dict | list:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "rh-cve-tracker/4.1",
        },
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_iso_utc(date_str: str | None) -> datetime.datetime | None:
    if not date_str:
        return None
    try:
        normalized = date_str.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def get_cvss_score(item: dict) -> float | None:
    for key in ("cvss3_score", "cvss_score"):
        val = item.get(key)
        if val is not None:
            try:
                return float(val)
            except (TypeError, ValueError):
                pass
    return None


def advisory_to_url(advisory: str) -> str:
    if not advisory:
        return "N/A"
    if advisory.startswith("http"):
        return advisory
    return f"https://access.redhat.com/errata/{advisory}"


def matches_target_component(
    component: str, prefixes: list[str] = TARGET_COMPONENTS
) -> bool:
    c = component.lower()
    return any(p in c for p in prefixes)


def md_escape(text: str) -> str:
    """Keep Markdown table cells intact by collapsing newlines and escaping pipes."""
    return " ".join(str(text).split()).replace("|", "\\|")


def md_link(text: str, url: str) -> str:
    """Return an HTML anchor tag that opens in a new tab."""
    return f'<a href="{url}" target="_blank" rel="noopener noreferrer">{md_escape(text)}</a>'


def extract_cve_snapshot(detail: dict, fallback_summary: dict | None = None) -> dict:
    """
    Normalize a Red Hat CVE detail payload into a compact dict filtered strictly
    by target component/package names.
    """
    summary = fallback_summary or {}
    cve_id = detail.get("name") or summary.get("CVE") or "UNKNOWN"
    severity = str(
        detail.get("threat_severity") or summary.get("severity") or "unknown"
    ).strip().lower()

    cvss3 = detail.get("cvss3", {})
    score = None
    if isinstance(cvss3, dict) and cvss3.get("cvss3_base_score") is not None:
        try:
            score = float(cvss3["cvss3_base_score"])
        except (TypeError, ValueError):
            pass
    if score is None:
        score = get_cvss_score(summary)

    pub_date = detail.get("public_date") or summary.get("public_date") or "N/A"
    bz_desc = ""
    if isinstance(detail.get("bugzilla"), dict):
        bz_desc = detail["bugzilla"].get("description") or ""

    fixed_items = []
    seen_fixed = set()
    for rel in detail.get("affected_release") or []:
        product = rel.get("product_name", "")
        pkg = rel.get("package", "")
        if pkg and matches_target_component(pkg):
            advisory = rel.get("advisory", "")
            dedup_key = (pkg, advisory)
            if dedup_key in seen_fixed:
                continue
            seen_fixed.add(dedup_key)
            fixed_items.append(
                {
                    "product": product or "Unknown product",
                    "component": pkg,
                    "advisory": advisory or "N/A",
                    "advisory_url": advisory_to_url(advisory),
                    "release_date": (rel.get("release_date") or "")[:10],
                }
            )

    unfixed_items = []
    seen_unfixed = set()
    for state in detail.get("package_state") or []:
        product = state.get("product_name", "")
        pkg = state.get("package_name", "")
        if pkg and matches_target_component(pkg):
            fix_state = state.get("fix_state", "Unknown")
            dedup_key = (pkg, fix_state)
            if dedup_key in seen_unfixed:
                continue
            seen_unfixed.add(dedup_key)
            unfixed_items.append(
                {
                    "product": product or "Unknown product",
                    "component": pkg,
                    "fix_state": fix_state,
                }
            )

    matched = bool(fixed_items or unfixed_items)

    return {
        "cve_id": cve_id,
        "severity": severity,
        "score": score,
        "public_date": pub_date,
        "summary": bz_desc,
        "cve_url": f"https://access.redhat.com/security/cve/{cve_id}",
        "matched_target": matched,
        "fixes_available": len(fixed_items) > 0,
        "fixed": fixed_items,
        "unfixed": unfixed_items,
        "last_checked": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def load_state(state_file: str) -> dict[str, dict]:
    if not os.path.exists(state_file):
        return {}
    try:
        with open(state_file, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception as e:
        print(f"[!] Warning: could not read '{state_file}': {e}. Starting fresh.")
        return {}


def save_state(state_file: str, state: dict[str, dict]) -> None:
    with open(state_file, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, sort_keys=True)


def diff_fixes(old: dict, new: dict) -> list[dict]:
    """Return structured list of any newly available fixes or state changes."""
    changes = []
    cve_id = new["cve_id"]
    cve_url = new["cve_url"]

    old_fixed_keys = {
        (i["component"], i["advisory"]) for i in old.get("fixed", [])
    }
    for item in new.get("fixed", []):
        key = (item["component"], item["advisory"])
        if key not in old_fixed_keys:
            changes.append(
                {
                    "cve_id": cve_id,
                    "cve_url": cve_url,
                    "component": item["component"],
                    "change": "New Fix Available",
                    "advisory": item["advisory"],
                    "advisory_url": item["advisory_url"],
                }
            )

    old_unfixed = {
        i["component"]: i["fix_state"] for i in old.get("unfixed", [])
    }
    for item in new.get("unfixed", []):
        prev_state = old_unfixed.get(item["component"])
        if prev_state and prev_state != item["fix_state"]:
            changes.append(
                {
                    "cve_id": cve_id,
                    "cve_url": cve_url,
                    "component": item["component"],
                    "change": f"{prev_state} -> {item['fix_state']}",
                    "advisory": "",
                    "advisory_url": "",
                }
            )

    return changes


def check_existing_cves(state: dict[str, dict]) -> list[dict]:
    """Re-check previously tracked CVEs for newly released fixes or state changes."""
    if not state:
        return []

    print(f"Step 1: Re-checking {len(state)} previously tracked CVE(s) for updates...")
    all_changes = []

    for cve_id in sorted(state.keys()):
        old_snap = state[cve_id]
        try:
            detail = fetch_json(API_DETAIL.format(cve_id=cve_id))
        except Exception as e:
            print(f"  [!] Could not refresh {cve_id}: {e}")
            continue

        new_snap = extract_cve_snapshot(detail)
        changes = diff_fixes(old_snap, new_snap)
        state[cve_id] = new_snap
        all_changes.extend(changes)

    print(f"  -> {len(all_changes)} update(s) detected on tracked CVEs.\n")
    return all_changes


def discover_recent_cves(state: dict[str, dict], days: int = 90) -> list[dict]:
    """
    Search Red Hat's CVE list endpoint for the last `days` days, filtering to:
      - severity == 'critical' OR (severity == 'important' AND cvss score > 9.0)
      - AND impacting at least one target component/package
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(days=days)
    after_date = (cutoff - datetime.timedelta(days=1)).strftime("%Y-%m-%d")

    print(f"Step 2: Searching CVEs published in the last {days} days (since {after_date})...")

    candidates = []
    page = 1
    per_page = 1000

    while True:
        params = urllib.parse.urlencode(
            {"after": after_date, "per_page": per_page, "page": page}
        )
        url = f"{API_LIST}?{params}"
        try:
            batch = fetch_json(url)
        except urllib.error.HTTPError as e:
            print(f"Error fetching CVE list (HTTP {e.code}): {url}")
            break
        except Exception as e:
            print(f"Error fetching CVE list: {e}")
            break

        if not isinstance(batch, list) or not batch:
            break

        for item in batch:
            cve_id = item.get("CVE")
            if not cve_id or cve_id in state:
                continue

            pub_dt = parse_iso_utc(item.get("public_date"))
            if pub_dt is None or pub_dt < cutoff:
                continue

            severity = str(item.get("severity", "")).strip().lower()
            score = get_cvss_score(item)

            is_critical = severity == "critical"
            is_high_important = (
                severity == "important" and score is not None and score > 9.0
            )
            if not (is_critical or is_high_important):
                continue

            candidates.append(item)

        if len(batch) < per_page:
            break
        page += 1

    print(
        f"  -> Found {len(candidates)} new Critical / Important (>9.0) candidate(s). "
        "Checking components & fix status..."
    )

    newly_matched = []
    for item in candidates:
        cve_id = item.get("CVE")
        try:
            detail = fetch_json(API_DETAIL.format(cve_id=cve_id))
        except Exception as e:
            print(f"  [!] Could not fetch detail for {cve_id}: {e}")
            continue

        snap = extract_cve_snapshot(detail, fallback_summary=item)
        if snap["matched_target"]:
            state[cve_id] = snap
            newly_matched.append(snap)

    print(f"  -> {len(newly_matched)} new CVE(s) matched target components.\n")
    return newly_matched


def generate_markdown_report(
    state: dict[str, dict],
    updates: list[dict],
    report_file: str,
    days: int,
) -> None:
    """Write the grouped Markdown CVE report sorted by published date (newest first)."""
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total_cves = len(state)
    new_fix_count = sum(1 for u in updates if u["change"] == "New Fix Available")
    pending_cves = sum(1 for s in state.values() if s.get("unfixed"))

    lines = [
        "# Red Hat CVE Report",
        "",
        f"> **Last Updated:** {now_str}  ",
        f"> **Scope:** Last {days} days · All `Critical` + `Important` (CVSS > 9.0)  ",
        f"> **Tracked:** {total_cves} CVEs · **New fixes since last run:** {new_fix_count} · **CVEs with pending fixes:** {pending_cves}",
        "",
    ]

    if updates:
        lines.extend(
            [
                "## Updates Since Last Run",
                "",
                "| CVE | Component | Change | Advisory |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for u in updates:
            cve_link = md_link(u["cve_id"], u["cve_url"])
            comp = f"`{md_escape(u['component'])}`"
            change = f"**{md_escape(u['change'])}**"
            if u.get("advisory") and u["advisory"] != "N/A" and u.get("advisory_url"):
                adv = md_link(u["advisory"], u["advisory_url"])
            else:
                adv = "—"
            lines.append(f"| {cve_link} | {comp} | {change} | {adv} |")
        lines.extend(["", "---", ""])

    lines.extend(
        [
            "## All Tracked CVEs",
            "",
            "| CVE | Severity | CVSS | Published | Summary | Affected Component | Fix State | Advisory |",
            "| :--- | :--- | :---: | :---: | :--- | :--- | :--- | :--- |",
        ]
    )

    # Sort by published date descending (newest first), then CVE ID descending
    sorted_cves = sorted(
        state.values(),
        key=lambda s: ((s.get("public_date") or "")[:10], s.get("cve_id") or ""),
        reverse=True,
    )

    for snap in sorted_cves:
        cve_link = md_link(snap["cve_id"], snap["cve_url"])
        severity = snap.get("severity", "unknown").capitalize()
        score_str = f"{snap['score']:.1f}" if snap.get("score") is not None else "N/A"
        pub_date = (snap.get("public_date") or "N/A")[:10]
        summary = md_escape(snap.get("summary") or "—")

        comp_cells = []
        state_cells = []
        adv_cells = []

        for item in snap.get("fixed", []):
            comp_cells.append(f"`{md_escape(item['component'])}`")
            state_cells.append("Fixed")
            if item.get("advisory") and item["advisory"] != "N/A":
                adv_cells.append(md_link(item["advisory"], item["advisory_url"]))
            else:
                adv_cells.append("—")

        for item in snap.get("unfixed", []):
            comp_cells.append(f"`{md_escape(item['component'])}`")
            state_cells.append(md_escape(item.get("fix_state") or "Unknown"))
            adv_cells.append("—")

        comp_col = "<br>".join(comp_cells) if comp_cells else "—"
        state_col = "<br>".join(state_cells) if state_cells else "—"
        adv_col = "<br>".join(adv_cells) if adv_cells else "—"

        lines.append(
            f"| {cve_link} | {severity} | {score_str} | {pub_date} | {summary} "
            f"| {comp_col} | {state_col} | {adv_col} |"
        )

    content = "\n".join(lines) + "\n"
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"Markdown report generated: {report_file}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Track Red Hat Critical / Important (>9.0) CVEs over the last 3 months "
            "filtered strictly by OpenShift, Quay, ACS, ACM, ODF, RHOCS, and Keycloak components."
        )
    )
    parser.add_argument(
        "--days",
        type=int,
        default=90,
        help="Lookback window in days (default: 90).",
    )
    parser.add_argument(
        "--state-file",
        default=DEFAULT_STATE_FILE,
        help=f"JSON file used to persist tracked CVEs (default: {DEFAULT_STATE_FILE}).",
    )
    parser.add_argument(
        "--report-file",
        default=DEFAULT_REPORT_FILE,
        help=f"Output Markdown report file (default: {DEFAULT_REPORT_FILE}).",
    )
    args = parser.parse_args()

    state = load_state(args.state_file)

    # 1. Re-check previously tracked CVEs for new fixes first
    updates = check_existing_cves(state)

    # 2. Search for newly published CVEs in the last 3 months
    discover_recent_cves(state, days=args.days)

    # 3. Save updated state back to disk
    save_state(args.state_file, state)
    print(f"Saved {len(state)} total tracked CVE(s) to '{args.state_file}'.")

    # 4. Write the grouped Markdown report
    generate_markdown_report(state, updates, args.report_file, days=args.days)


if __name__ == "__main__":
    main()
