#!/usr/bin/env python3

import argparse
import ipaddress
import subprocess
import sys
import tempfile
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run masscan against authorized CIDRs from a file."
    )

    parser.add_argument(
        "--cidr-file",
        required=True,
        help="File containing one authorized CIDR per line",
    )

    parser.add_argument(
        "--ports",
        default="1-1024",
        help="TCP ports to scan, e.g. 22,80,443 or 1-1024",
    )

    parser.add_argument(
        "--rate",
        type=int,
        default=100,
        help="Maximum packets per second",
    )

    parser.add_argument(
        "--output",
        default="scan-results.txt",
        help="Output text file",
    )

    return parser.parse_args()


def read_cidrs(filename):
    path = Path(filename)

    if not path.exists():
        raise SystemExit(f"CIDR file not found: {path}")

    networks = []

    for line_number, raw_line in enumerate(
        path.read_text().splitlines(),
        start=1,
    ):
        line = raw_line.strip()

        # Ignore blank lines and comments.
        if not line or line.startswith("#"):
            continue

        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError as exc:
            raise SystemExit(
                f"Invalid CIDR on line {line_number}: "
                f"{line!r}: {exc}"
            )

        if network.version != 4:
            raise SystemExit(
                f"IPv6 is not supported: {line}"
            )

        networks.append(network)

    if not networks:
        raise SystemExit(
            f"No CIDRs found in {filename}"
        )

    return networks


def run_masscan(network, ports, rate):
    with tempfile.NamedTemporaryFile(
        suffix=".masscan",
        delete=False,
    ) as tmp:
        raw_path = Path(tmp.name)

    command = [
        "masscan",
        str(network),
        "-p",
        ports,
        "--rate",
        str(rate),
        "--open-only",
        "-oL",
        str(raw_path),
    ]

    print()
    print(f"Scanning: {network}")
    print(f"Command: {' '.join(command)}")

    result = subprocess.run(
        command,
        text=True,
        capture_output=True,
    )

    if result.stdout:
        print(result.stdout)

    if result.stderr:
        print(result.stderr, file=sys.stderr)

    if result.returncode != 0:
        raw_path.unlink(missing_ok=True)

        raise RuntimeError(
            f"masscan failed for {network} "
            f"with exit status {result.returncode}"
        )

    results = parse_masscan_output(raw_path)

    raw_path.unlink(missing_ok=True)

    return results


def parse_masscan_output(path):
    results = []

    if not path.exists():
        return results

    for line in path.read_text().splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        # masscan -oL format:
        #
        # open tcp 443 192.0.2.10 1690000000

        parts = line.split()

        if len(parts) < 5:
            continue

        if parts[0] != "open":
            continue

        protocol = parts[1]
        port = int(parts[2])
        address = ipaddress.ip_address(parts[3])

        results.append(
            {
                "ip": address,
                "port": port,
                "protocol": protocol,
            }
        )

    return results


def write_results(output_file, networks, results):
    output_path = Path(output_file)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results.sort(
        key=lambda result: (
            int(result["ip"]),
            result["port"],
        )
    )

    with output_path.open("w") as handle:
        handle.write("Masscan TCP Scan Results\n")
        handle.write("=" * 70 + "\n\n")

        handle.write("Target CIDRs:\n")

        for network in networks:
            handle.write(f"  {network}\n")

        handle.write("\n")
        handle.write("Open TCP Ports:\n")
        handle.write("=" * 70 + "\n")

        if not results:
            handle.write("No open TCP ports detected.\n")
            return

        for result in results:
            handle.write(
                f'{result["ip"]}:'
                f'{result["port"]}/'
                f'{result["protocol"]} OPEN\n'
            )


def main():
    args = parse_args()

    if args.rate < 1:
        raise SystemExit(
            "--rate must be greater than zero"
        )

    networks = read_cidrs(args.cidr_file)

    print(f"Loaded {len(networks)} CIDR ranges")
    print(f"Ports: {args.ports}")
    print(f"Rate: {args.rate} packets/sec")

    all_results = []

    failed_networks = []

    for network in networks:
        try:
            results = run_masscan(
                network=network,
                ports=args.ports,
                rate=args.rate,
            )

            all_results.extend(results)

            print(
                f"{network}: "
                f"{len(results)} open ports found"
            )

        except RuntimeError as exc:
            print(
                f"ERROR: {exc}",
                file=sys.stderr,
            )

            failed_networks.append(network)

    write_results(
        output_file=args.output,
        networks=networks,
        results=all_results,
    )

    print()
    print(
        f"Total open ports found: "
        f"{len(all_results)}"
    )

    if failed_networks:
        print(
            "The following networks failed:",
            file=sys.stderr,
        )

        for network in failed_networks:
            print(
                f"  {network}",
                file=sys.stderr,
            )

        sys.exit(1)


if __name__ == "__main__":
    main()
