#!/usr/bin/env python3

import argparse
import os
import re
import sys
import time
from collections import defaultdict

import requests

BASE = "https://api.hackerone.com/v1"

USERNAME = os.environ.get("H1_USERNAME")
TOKEN = os.environ.get("H1_TOKEN")

if not USERNAME or not TOKEN:
    print(
        "[!] Missing HackerOne API credentials.\n"
        'Set H1_USERNAME and H1_TOKEN in the environment.',
        file=sys.stderr,
    )
    sys.exit(1)

session = requests.Session()
session.auth = (USERNAME, TOKEN)
session.headers.update({
    "Accept": "application/json",
    "User-Agent": "h1-scope-sync/1.0",
})


def get_paginated(url):
    page = 1

    while True:
        try:
            response = session.get(
                url,
                params={"page[number]": page, "page[size]": 100},
                timeout=30,
            )
        except requests.RequestException as exc:
            print(f"[!] Request error: {exc}", file=sys.stderr)
            time.sleep(5)
            continue

        if response.status_code == 429:
            wait = int(response.headers.get("Retry-After", "5"))
            print(f"[!] Rate limited. Waiting {wait}s...", file=sys.stderr)
            time.sleep(wait)
            continue

        response.raise_for_status()
        body = response.json()

        yield from body.get("data", [])

        if not body.get("links", {}).get("next"):
            break

        page += 1


def bounty_programs():
    for program in get_paginated(f"{BASE}/hackers/programs"):
        attrs = program.get("attributes", {})

        if not attrs.get("offers_bounties"):
            continue
        if attrs.get("submission_state") != "open":
            continue

        handle = attrs.get("handle")
        if handle:
            yield handle


def normalize_asset_type(asset_type, identifier):
    identifier = (identifier or "").strip()

    if identifier.startswith("*."):
        return "WILDCARD"

    if not asset_type:
        return "UNKNOWN"

    return str(asset_type).strip().upper()


def program_scopes(handle):
    url = f"{BASE}/hackers/programs/{handle}/structured_scopes"

    for scope in get_paginated(url):
        attrs = scope.get("attributes", {})
        identifier = (attrs.get("asset_identifier") or "").strip()

        if not identifier:
            continue
        if not attrs.get("eligible_for_submission"):
            continue
        if not attrs.get("eligible_for_bounty"):
            continue

        yield normalize_asset_type(attrs.get("asset_type"), identifier), identifier


def collect_scopes():
    scopes = defaultdict(set)
    program_count = 0

    for handle in bounty_programs():
        program_count += 1
        print(f"[+] {handle}", file=sys.stderr)

        try:
            for asset_type, identifier in program_scopes(handle):
                scopes[asset_type].add(identifier)
        except requests.HTTPError as exc:
            print(f"[!] {handle}: {exc}", file=sys.stderr)

    print(f"[+] Programs scanned: {program_count}", file=sys.stderr)
    return scopes


def safe_filename(value):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).lower()


def choose_asset_types(scopes):
    available = sorted(scopes)

    print("\nAvailable asset types:\n")
    for i, asset_type in enumerate(available, start=1):
        print(f"  {i:2}. {asset_type:<25} ({len(scopes[asset_type])} assets)")

    print("\nEnter 'all', a number/list such as 1,3,5, or names such as URL,WILDCARD.")
    raw = input("Asset types: ").strip()

    if raw.lower() == "all":
        return available

    selected = set()

    for item in raw.split(","):
        item = item.strip()

        if item.isdigit():
            idx = int(item)
            if 1 <= idx <= len(available):
                selected.add(available[idx - 1])
            continue

        name = item.upper()
        if name in available:
            selected.add(name)

    return sorted(selected)


def parse_cli_types(raw, available):
    if raw.lower() == "all":
        return sorted(available)

    requested = {x.strip().upper() for x in raw.split(",") if x.strip()}
    missing = requested - set(available)

    for item in sorted(missing):
        print(f"[!] Asset type not present in current results: {item}", file=sys.stderr)

    return sorted(requested & set(available))


def write_results(scopes, selected_types, output_dir):
    output = os.path.abspath(output_dir)
    os.makedirs(output, exist_ok=True)

    selected_filenames = set()

    for asset_type in selected_types:
        filename = f"{safe_filename(asset_type)}.txt"
        selected_filenames.add(filename)
        path = os.path.join(output, filename)

        assets = sorted(scopes.get(asset_type, set()), key=str.lower)

        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            for asset in assets:
                fh.write(asset + "\n")

        print(f"[+] {asset_type}: {len(assets)} -> {path}")

    # When exporting all types, remove stale generated .txt files for asset
    # types that no longer exist so the repo mirrors current scope.
    return selected_filenames


def remove_stale_files(output_dir, expected_files):
    output = os.path.abspath(output_dir)

    if not os.path.isdir(output):
        return

    for filename in os.listdir(output):
        if not filename.lower().endswith(".txt"):
            continue
        if filename not in expected_files:
            path = os.path.join(output, filename)
            os.remove(path)
            print(f"[-] Removed stale file: {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Export HackerOne bounty-eligible structured scopes by asset type."
    )
    parser.add_argument(
        "-t", "--types",
        help="Comma-separated asset types or 'all'. If omitted, interactive selection is used.",
    )
    parser.add_argument(
        "-o", "--output-dir",
        default="h1-results",
        help="Output directory (default: h1-results)",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Remove stale .txt files from the output directory.",
    )
    args = parser.parse_args()

    scopes = collect_scopes()

    if not scopes:
        print("[!] No eligible scopes found.", file=sys.stderr)
        sys.exit(1)

    available = sorted(scopes)

    if args.types:
        selected = parse_cli_types(args.types, available)
    else:
        selected = choose_asset_types(scopes)

    if not selected:
        print("[!] No asset types selected.", file=sys.stderr)
        sys.exit(1)

    expected = write_results(scopes, selected, args.output_dir)

    if args.prune:
        remove_stale_files(args.output_dir, expected)


if __name__ == "__main__":
    main()
