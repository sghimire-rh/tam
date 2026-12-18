#!/usr/bin/env python3
import argparse
import datetime
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------------------
# Configuration (can also be overridden via environment variables)
# ---------------------------------------------------------------------------
MINOR_VERSIONS = os.getenv("MINOR_VERSIONS", "4.18,4.19,4.20,4.21,4.22,5.0")
CHANNELS = ["stable", "fast", "candidate", "eus"]
ARCH = os.getenv("OCP_ARCH", "amd64")  # e.g., amd64, arm64, ppc64le, s390x
CACHE_FILE = os.getenv("OCP_CACHE_FILE", "ocp-release")
CACHE_MAX_AGE_SECONDS = 24 * 60 * 60  # 24 hours

API_BASE = "https://api.openshift.com/api/upgrades_info/v1/graph"
LIFECYCLE_API = (
    "https://access.redhat.com/product-life-cycles/api/v1/products"
    "?name=Red%20Hat%20OpenShift%20Container%20Platform"
)

REPORT_HEADER = "- Summary of Latest OCP Product Lifecycle Updates (stable channel)"

REPORT_FOOTER = """\
Information on Lifecycle can be found: [Red Hat OpenShift Container Platform Life Cycle Policy](https://access.redhat.com/support/policy/updates/openshift)

&nbsp;

### What's new with Red Hat OpenShift Service on AWS (ROSA)
- New changes and updates for ROSA can be found [here](https://docs.redhat.com/en/documentation/red_hat_openshift_service_on_aws/4/html/whats_new/rosa-whats-new)

### What's new with Azure Red Hat OpenShift (ARO)
- New changes and updates for ARO can be found [here](https://learn.microsoft.com/en-us/azure/openshift/azure-redhat-openshift-release-notes)
"""

OSC8_RE = re.compile(r"\033]8;[^;]*;[^\033]*\033\\")


def make_link(text: str, url: str) -> str:
    """Wrap text in an OSC 8 clickable terminal hyperlink."""
    if not url or url == "N/A":
        return text
    return f"\033]8;;{url}\033\\{text}\033]8;;\033\\"


def visible_len(text: str) -> int:
    """Return string length excluding invisible OSC 8 escape sequences."""
    return len(OSC8_RE.sub("", text))


def semver_key(version: str):
    """Parse a version string (e.g. '4.22.25', '4.21.0-rc.1') into a sortable tuple."""
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$", version)
    if not m:
        return (0, 0, 0, 0, ())
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    prerelease = m.group(4)

    if prerelease is None:
        return (major, minor, patch, 1, ())

    parts = [
        (0, int(p)) if p.isdigit() else (1, p)
        for p in prerelease.split(".")
    ]
    return (major, minor, patch, 0, tuple(parts))


def format_ordinal_date(date_str: str) -> str:
    """Convert ISO date '2026-12-08' to '8th December 2026'."""
    try:
        dt = datetime.date.fromisoformat(date_str[:10])
    except ValueError:
        return date_str
    day = dt.day
    suffix = "th" if 11 <= day <= 13 else {1: "st", 2: "nd", 3: "rd"}.get(day % 10, "th")
    return f"{day}{suffix} {dt.strftime('%B %Y')}"


def fetch_lifecycle_phases() -> dict[str, list[dict[str, str]]]:
    """
    Dynamically fetch OpenShift Container Platform lifecycle phases from
    Red Hat's public Product Life Cycles API.
    Returns: { "4.18": [{"name": "Full support", "end_date": "2025-09-17"}, ...], ... }
    """
    req = urllib.request.Request(
        LIFECYCLE_API,
        headers={
            "Accept": "application/json",
            "User-Agent": "ocp-release-checker/2.2",
        },
    )
    lifecycle_map: dict[str, list[dict[str, str]]] = {}

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return lifecycle_map

    for product in payload.get("data", []):
        for ver_entry in product.get("versions", []):
            ver_name = str(ver_entry.get("name", "")).strip()
            if not re.match(r"^\d+\.\d+$", ver_name):
                continue

            phases = []
            for phase in ver_entry.get("phases", []):
                name = phase.get("name")
                end_date = phase.get("date")
                if not name or not end_date or str(name).lower() == "general availability":
                    continue
                phases.append(
                    {
                        "name": str(name).strip(),
                        "end_date": str(end_date)[:10],
                    }
                )

            if phases:
                phases.sort(key=lambda p: p["end_date"])
                lifecycle_map[ver_name] = phases

    return lifecycle_map


def get_maintenance_phase(minor: str, lifecycle_phases: dict[str, list[dict[str, str]]]) -> str:
    """Determine the current maintenance phase for a minor version from lifecycle data."""
    today = datetime.date.today().isoformat()
    phases = lifecycle_phases.get(minor)
    if not phases:
        return "Support phase TBD"

    for phase in phases:
        if today <= phase["end_date"]:
            return phase["name"]
    return "End of life"


def get_errata_release_date(errata_url: str) -> str:
    """
    Retrieve the release/issued date for a Red Hat errata URL by checking:
    1. The public errata HTML page for 'Issued: YYYY-MM-DD'
    2. The CVRF Security Data API as a fallback for RHSAs
    """
    if not errata_url or errata_url == "N/A":
        return "Unknown Date"

    # Method 1: Parse 'Issued: YYYY-MM-DD' directly from the errata page
    req = urllib.request.Request(
        errata_url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; ocp-release-checker/2.2)",
            "Accept": "text/html",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            m_date = re.search(
                r"Issued:?\s*(?:<[^>]+>\s*)*(\d{4}-\d{2}-\d{2})", html, re.IGNORECASE
            )
            if m_date:
                return format_ordinal_date(m_date.group(1))
    except Exception:
        pass

    # Method 2: Fallback to Red Hat Security Data API (CVRF) for RHSAs
    m = re.search(r"(RHSA-\d{4}:\d+)", errata_url)
    if m:
        advisory_id = m.group(1)
        api_url = f"https://access.redhat.com/hydra/rest/securitydata/cvrf/{advisory_id}.json"
        req = urllib.request.Request(
            api_url,
            headers={"User-Agent": "ocp-release-checker/2.2"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                doc = data.get("cvrfdoc", data)
                init_date = doc.get("document_tracking", {}).get("initial_release_date")
                if init_date:
                    return format_ordinal_date(init_date)
        except Exception:
            pass

    return "Unknown Date"


def get_latest_release(channel: str, minor: str, arch: str = "amd64") -> tuple[str, str]:
    """
    Query the Red Hat Cincinnati graph API for a specific channel and minor version.
    Returns (latest_version, errata_url).
    """
    channel_name = f"{channel}-{minor}"
    params = urllib.parse.urlencode({"channel": channel_name, "arch": arch})
    url = f"{API_BASE}?{params}"

    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "ocp-release-checker/2.2",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code in (400, 404):
            return ("N/A", "N/A")
        return (f"HTTP {e.code}", "N/A")
    except Exception as e:
        return (f"ERR ({type(e).__name__})", "N/A")

    nodes = data.get("nodes", [])
    prefix = f"{minor}."
    matching_nodes = [
        node
        for node in nodes
        if isinstance(node.get("version"), str) and node["version"].startswith(prefix)
    ]

    if not matching_nodes:
        return ("N/A", "N/A")

    latest_node = max(matching_nodes, key=lambda n: semver_key(n["version"]))
    version = latest_node["version"]
    errata_url = latest_node.get("metadata", {}).get("url") or "N/A"
    return (version, errata_url)


def is_cache_valid(cache_path: str, max_age_seconds: int = CACHE_MAX_AGE_SECONDS) -> bool:
    """Return True if the cache file exists and is younger than max_age_seconds."""
    if not os.path.exists(cache_path):
        return False
    age = time.time() - os.path.getmtime(cache_path)
    return age < max_age_seconds


def fetch_and_write_cache(cache_path: str, minors: list[str], channels: list[str], arch: str) -> None:
    """Fetch all release data, errata dates, and lifecycle phases, then write to cache_path."""
    print(f"Fetching fresh data from Red Hat APIs (arch={arch})...")
    lifecycle_phases = fetch_lifecycle_phases()

    releases: dict[str, dict[str, str]] = {}
    errata: dict[str, dict[str, str]] = {}

    for minor in minors:
        releases[minor] = {}
        for ch in channels:
            version, errata_url = get_latest_release(ch, minor, arch)
            releases[minor][ch] = version

            if re.match(r"^\d+\.\d+\.\d+", version):
                if version not in errata or errata[version]["url"] == "N/A":
                    errata[version] = {
                        "url": errata_url,
                        "release_date": get_errata_release_date(errata_url),
                    }

    payload = {
        "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "arch": arch,
        "minors": minors,
        "channels": channels,
        "releases": releases,
        "errata": errata,
        "lifecycle_phases": lifecycle_phases,
    }

    with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(payload, f)

    print(f"Saved cache to '{cache_path}'.\n")


def load_cache(cache_path: str) -> dict:
    """Read and return the cached JSON payload from disk."""
    with open(cache_path, "r", encoding="utf-8") as f:
        return json.load(f)


def print_table(rows: list[list[str]], headers: list[str]) -> None:
    """Pretty-print an aligned ASCII table, accounting for invisible link sequences."""
    if not rows:
        return
    all_rows = [headers] + rows
    col_widths = [
        max(visible_len(str(row[i])) for row in all_rows)
        for i in range(len(headers))
    ]
    sep = "-+-".join("-" * w for w in col_widths)

    def format_row(row: list[str]) -> str:
        cells = []
        for i, cell in enumerate(row):
            s = str(cell)
            pad = col_widths[i] - visible_len(s)
            cells.append(s + (" " * pad))
        return " | ".join(cells)

    print(format_row(headers))
    print(sep)
    for row in rows:
        print(format_row(row))


def generate_markdown_report(data: dict, output_path: str) -> None:
    """Generate the Markdown report with exact whitespace and indentation."""
    releases = data.get("releases", {})
    errata = data.get("errata", {})
    lifecycle_phases = data.get("lifecycle_phases", {})
    channels = data.get("channels", CHANNELS)

    sorted_minors = sorted(
        releases.keys(),
        key=lambda v: tuple(int(p) for p in v.split(".") if p.isdigit()),
        reverse=True,
    )

    entries = []
    for minor in sorted_minors:
        ch_map = releases[minor]
        # Prefer stable channel; otherwise fall back to first valid version
        best_ver = ch_map.get("stable", "N/A")
        if not re.match(r"^\d+\.\d+\.\d+", best_ver):
            best_ver = "N/A"
            for ch in channels:
                cand = ch_map.get(ch, "N/A")
                if re.match(r"^\d+\.\d+\.\d+", cand):
                    best_ver = cand
                    break

        if best_ver == "N/A":
            continue

        err_info = errata.get(best_ver, {"url": "N/A", "release_date": "Unknown Date"})
        errata_url = err_info.get("url", "N/A")
        release_date = err_info.get("release_date", "Unknown Date")
        phase = get_maintenance_phase(minor, lifecycle_phases)

        block = [f"  - **OCP {minor} ({phase})**"]
        if errata_url and errata_url != "N/A":
            block.append(
                f"    - OCP {best_ver} released on {release_date} [Release Notes]({errata_url})"
            )
        else:
            block.append(f"    - OCP {best_ver} released on {release_date}")
        entries.append("\n".join(block))

    lines = [REPORT_HEADER]
    for idx, entry in enumerate(entries):
        lines.append(entry)
        # Keep the first entry tight against the second; blank line after each subsequent entry
        if idx > 0 and idx < len(entries) - 1:
            lines.append("")

    content = "\n".join(lines) + "\n\n" + REPORT_FOOTER

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)

    print(f"\nMarkdown report generated: {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Query Red Hat public APIs for the latest OCP release versions (with 24h cache)."
    )
    parser.add_argument(
        "--cache-file",
        default=CACHE_FILE,
        help=f"Path to the machine-readable cache file (default: {CACHE_FILE}).",
    )
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Force refreshing the cache file from Red Hat APIs.",
    )
    parser.add_argument(
        "--report-file",
        default="ocp-latest.md",
        help="Output path for the generated Markdown report (default: ocp-latest.md).",
    )
    args = parser.parse_args()

    minors = [v.strip() for v in MINOR_VERSIONS.split(",") if v.strip()]

    # Fetch only if cache is missing, older than 24 hours, or --refresh is passed
    if args.refresh or not is_cache_valid(args.cache_file):
        fetch_and_write_cache(args.cache_file, minors, CHANNELS, ARCH)
    else:
        print(f"Using cached data from '{args.cache_file}' (less than 24 hours old).\n")

    # Rest of the script reads exclusively from the written cache file
    data = load_cache(args.cache_file)
    channels = data.get("channels", CHANNELS)
    releases = data.get("releases", {})
    errata = data.get("errata", {})

    headers = ["OCP"] + [ch.capitalize() for ch in channels]
    rows = []
    for minor in data.get("minors", sorted(releases.keys())):
        ch_map = releases.get(minor, {})
        row = [minor]
        for ch in channels:
            ver = ch_map.get(ch, "N/A")
            url = errata.get(ver, {}).get("url", "N/A")
            row.append(make_link(ver, url))
        rows.append(row)

    print_table(rows, headers)

    if errata:
        print("\nErrata:")
        errata_rows = [
            [ver, errata[ver].get("url", "N/A"), errata[ver].get("release_date", "Unknown Date")]
            for ver in sorted(errata.keys(), key=semver_key)
        ]
        print_table(errata_rows, ["Version", "Errata", "Released"])

    generate_markdown_report(data, args.report_file)


if __name__ == "__main__":
    main()
