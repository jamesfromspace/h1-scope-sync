#!/usr/bin/env python3

import argparse
import ipaddress
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests


API_BASE = "https://api.bugcrowd.com"

ACCEPT_HEADER = "application/vnd.bugcrowd+json"

OUTPUT_FILES = {
    "url": "url.txt",
    "cidr": "cidr.txt",
    "api": "api.txt",
    "android": "android.txt",
    "ios": "ios.txt",
    "hardware": "hardware.txt",
    "other": "other.txt",
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Synchronize Bugcrowd program scope into repository files."
    )

    parser.add_argument(
        "--output-dir",
        default="bugcrowd-results",
        help="Directory where synchronized Bugcrowd scope will be written",
    )

    return parser.parse_args()


def get_token():
    token = os.environ.get("BUGCROWD_API_TOKEN", "").strip()

    if not token:
        raise SystemExit(
            "ERROR: BUGCROWD_API_TOKEN environment variable is not set."
        )

    return token


class BugcrowdAPI:
    def __init__(self, token):
        self.session = requests.Session()

        self.session.headers.update(
            {
                "Accept": ACCEPT_HEADER,
                "Authorization": f"Token {token}",
                "User-Agent": "github-bugcrowd-scope-sync/1.0",
            }
        )

    def get(self, url, params=None):
        if url.startswith("/"):
            url = API_BASE + url

        elif not url.startswith("http"):
            url = urljoin(API_BASE + "/", url)

        for attempt in range(1, 6):
            response = self.session.get(
                url,
                params=params,
                timeout=60,
            )

            if response.status_code == 429:
                wait = min(60, attempt * 10)

                print(
                    f"Rate limited by Bugcrowd. "
                    f"Waiting {wait} seconds..."
                )

                time.sleep(wait)
                continue

            if 500 <= response.status_code < 600:
                wait = min(30, attempt * 5)

                print(
                    f"Bugcrowd API returned "
                    f"{response.status_code}. "
                    f"Retrying in {wait} seconds..."
                )

                time.sleep(wait)
                continue

            if not response.ok:
                print(
                    f"ERROR: Bugcrowd API returned "
                    f"HTTP {response.status_code}",
                    file=sys.stderr,
                )

                print(
                    response.text[:4000],
                    file=sys.stderr,
                )

                response.raise_for_status()

            return response.json()

        raise RuntimeError(
            f"Bugcrowd API failed after retries: {url}"
        )


def resource_key(resource):
    return (
        resource.get("type"),
        resource.get("id"),
    )


def build_resource_index(document):
    index = {}

    for item in document.get("data", []):
        index[resource_key(item)] = item

    for item in document.get("included", []):
        index[resource_key(item)] = item

    return index


def relationship_ids(resource, name):
    relationship = (
        resource
        .get("relationships", {})
        .get(name, {})
    )

    data = relationship.get("data")

    if data is None:
        return []

    if isinstance(data, list):
        return [
            (item.get("type"), item.get("id"))
            for item in data
            if item.get("type") and item.get("id")
        ]

    if isinstance(data, dict):
        if data.get("type") and data.get("id"):
            return [
                (
                    data.get("type"),
                    data.get("id"),
                )
            ]

    return []


def fetch_programs(api):
    """
    Bugcrowd documents this include structure specifically for
    importing target and scope data.
    """

    params = {
        "include": (
            "current_brief.target_groups.targets,"
            "current_brief.target_groups.reward_range"
        ),
        "page[limit]": 100,
        "page[offset]": 0,
    }

    all_programs = []
    all_included = []

    offset = 0

    while True:
        params["page[offset]"] = offset

        print(
            f"Fetching Bugcrowd programs "
            f"(offset={offset})..."
        )

        document = api.get(
            "/programs",
            params=params,
        )

        data = document.get("data", [])
        included = document.get("included", [])

        all_programs.extend(data)
        all_included.extend(included)

        print(
            f"Received {len(data)} programs"
        )

        if len(data) < 100:
            break

        offset += 100

    return {
        "data": dedupe_resources(all_programs),
        "included": dedupe_resources(all_included),
    }


def dedupe_resources(resources):
    unique = {}

    for resource in resources:
        key = resource_key(resource)

        if key[0] and key[1]:
            unique[key] = resource

    return list(unique.values())


def fetch_extra_targets(api, target_group):
    """
    Included relationships can contain only a subset of targets.
    Bugcrowd documents using /targets?filter[target_group_id]=...
    when a target group has more than 100 targets.
    """

    group_id = target_group.get("id")

    if not group_id:
        return []

    relationship = (
        target_group
        .get("relationships", {})
        .get("targets", {})
    )

    links = relationship.get("links", {})

    related = links.get("related")

    total_hits = 0

    if isinstance(related, dict):
        metadata = related.get("meta", {})

        total_hits = metadata.get(
            "total_hits",
            0,
        )

    if not total_hits or total_hits <= 100:
        return []

    print(
        f"Target group {group_id} contains "
        f"{total_hits} targets; fetching all pages."
    )

    targets = []

    offset = 0

    while True:
        document = api.get(
            "/targets",
            params={
                "filter[target_group_id]": group_id,
                "page[limit]": 100,
                "page[offset]": offset,
            },
        )

        data = document.get("data", [])

        targets.extend(data)

        if len(data) < 100:
            break

        offset += 100

    return targets


def normalize_string(value):
    if value is None:
        return ""

    if isinstance(value, str):
        return value.strip()

    return str(value).strip()


def first_nonempty(attributes, keys):
    for key in keys:
        value = attributes.get(key)

        if value:
            return normalize_string(value)

    return ""


def extract_target_value(target):
    """
    Bugcrowd target responses can evolve between API versions.

    Prefer a URL/location-style attribute when available and fall
    back to the target name.
    """

    attrs = target.get("attributes", {})

    return first_nonempty(
        attrs,
        (
            "uri",
            "url",
            "location",
            "address",
            "target",
            "name",
        ),
    )


def extract_category(target):
    attrs = target.get("attributes", {})

    value = first_nonempty(
        attrs,
        (
            "category",
            "category_name",
            "target_category",
            "asset_category",
            "type",
        ),
    )

    return value.lower()


def is_cidr(value):
    try:
        ipaddress.ip_network(
            value,
            strict=False,
        )

        return "/" in value

    except ValueError:
        return False


def is_ip(value):
    try:
        ipaddress.ip_address(value)

        return True

    except ValueError:
        return False


def normalize_cidr(value):
    try:
        return str(
            ipaddress.ip_network(
                value,
                strict=False,
            )
        )
    except ValueError:
        return value


def looks_like_url(value):
    try:
        parsed = urlparse(value)

        return parsed.scheme in (
            "http",
            "https",
        ) and bool(parsed.netloc)

    except ValueError:
        return False


def classify_target(target):
    value = extract_target_value(target)

    if not value:
        return "other", ""

    category = extract_category(target)

    category_lower = category.lower()
    value_lower = value.lower()

    if is_cidr(value):
        return "cidr", normalize_cidr(value)

    if is_ip(value):
        return "cidr", value

    if (
        "android" in category_lower
        or "google play" in value_lower
        or "play.google.com" in value_lower
    ):
        return "android", value

    if (
        category_lower in ("ios", "iphone", "ipad")
        or "apps.apple.com" in value_lower
        or "itunes.apple.com" in value_lower
    ):
        return "ios", value

    if (
        "hardware" in category_lower
        or "iot" in category_lower
    ):
        return "hardware", value

    if "api" in category_lower:
        return "api", value

    if looks_like_url(value):
        return "url", value

    # Wildcard DNS scopes are useful alongside URL/domain scopes.
    if value.startswith("*."):
        return "url", value

    # Domain-like target.
    if (
        "." in value
        and " " not in value
        and "/" not in value
    ):
        return "url", value

    return "other", value


def get_program_name(program):
    attrs = program.get("attributes", {})

    return first_nonempty(
        attrs,
        (
            "name",
            "code",
        ),
    ) or program.get("id", "unknown")


def associate_targets(document, api):
    index = build_resource_index(document)

    records = []

    target_resources = {
        key: resource
        for key, resource in index.items()
        if key[0] == "target"
    }

    for program in document["data"]:
        program_name = get_program_name(program)
        program_id = program.get("id")

        brief_ids = relationship_ids(
            program,
            "current_brief",
        )

        for brief_key in brief_ids:
            brief = index.get(brief_key)

            if not brief:
                continue

            group_ids = relationship_ids(
                brief,
                "target_groups",
            )

            for group_key in group_ids:
                group = index.get(group_key)

                if not group:
                    continue

                group_attrs = group.get(
                    "attributes",
                    {},
                )

                group_name = first_nonempty(
                    group_attrs,
                    ("name",),
                )

                target_ids = relationship_ids(
                    group,
                    "targets",
                )

                group_targets = []

                for target_key in target_ids:
                    target = target_resources.get(
                        target_key
                    )

                    if target:
                        group_targets.append(target)

                extra_targets = fetch_extra_targets(
                    api,
                    group,
                )

                all_targets = dedupe_resources(
                    group_targets
                    + extra_targets
                )

                for target in all_targets:
                    category, value = classify_target(
                        target
                    )

                    if not value:
                        continue

                    records.append(
                        {
                            "program_id": program_id,
                            "program": program_name,
                            "target_group_id": group.get(
                                "id"
                            ),
                            "target_group": group_name,
                            "target_id": target.get("id"),
                            "category": category,
                            "value": value,
                            "raw_attributes": target.get(
                                "attributes",
                                {},
                            ),
                        }
                    )

    return dedupe_records(records)


def dedupe_records(records):
    unique = {}

    for record in records:
        key = (
            record["program_id"],
            record["target_group_id"],
            record["target_id"],
            record["value"],
        )

        unique[key] = record

    return list(unique.values())


def write_json(path, value):
    path.write_text(
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def write_lines(path, values):
    values = sorted(
        {
            value.strip()
            for value in values
            if value and value.strip()
        }
    )

    if values:
        path.write_text(
            "\n".join(values) + "\n",
            encoding="utf-8",
        )
    else:
        path.write_text(
            "",
            encoding="utf-8",
        )


def write_results(output_dir, document, records):
    output_dir.mkdir(
        parents=True,
        exist_ok=True,
    )

    programs = []

    for program in document["data"]:
        programs.append(
            {
                "id": program.get("id"),
                "attributes": program.get(
                    "attributes",
                    {},
                ),
            }
        )

    write_json(
        output_dir / "programs.json",
        programs,
    )

    write_json(
        output_dir / "targets.json",
        records,
    )

    buckets = {
        key: []
        for key in OUTPUT_FILES
    }

    for record in records:
        category = record["category"]

        if category not in buckets:
            category = "other"

        buckets[category].append(
            record["value"]
        )

    for category, filename in OUTPUT_FILES.items():
        write_lines(
            output_dir / filename,
            buckets[category],
        )


def main():
    args = parse_args()

    token = get_token()

    output_dir = Path(
        args.output_dir
    ).resolve()

    print(
        f"Output directory: {output_dir}"
    )

    api = BugcrowdAPI(token)

    document = fetch_programs(api)

    print()
    print(
        f"Programs retrieved: "
        f"{len(document['data'])}"
    )

    records = associate_targets(
        document,
        api,
    )

    print(
        f"Targets retrieved: "
        f"{len(records)}"
    )

    write_results(
        output_dir,
        document,
        records,
    )

    print()
    print("=" * 70)
    print("Bugcrowd scope synchronization complete")
    print("=" * 70)
    print(f"Programs: {len(document['data'])}")
    print(f"Targets:  {len(records)}")

    for category, filename in OUTPUT_FILES.items():
        path = output_dir / filename

        count = len(
            [
                line
                for line in path.read_text(
                    encoding="utf-8"
                ).splitlines()
                if line.strip()
            ]
        )

        print(
            f"{filename:<20} {count}"
        )


if __name__ == "__main__":
    main()
