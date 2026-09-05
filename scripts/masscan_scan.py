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
        default="23,80,443",
        help="TCP ports to scan, e.g. 22,80,443 or 1-1024",
    )

    parser.add_argument(
        "--rate",
        type=int,
        default=100,
        help="Maximum packets per second",
    )

    parser.add_argument(
        "--wait",
        type=int,
        default=2,
        help="Seconds masscan waits for late responses after sending completes",
    )

    parser.add_argument(
        "--output",
        required=True,
        help="Final output text file",
    )

    return parser.parse_args()


def read_cidrs(filename):
    path = Path(filename).resolve()

    print(f"Reading CIDRs from: {path}")

    if not path.exists():
        raise SystemExit(
            f"ERROR: CIDR file does not exist: {path}"
        )

    networks = []

    for line_number, raw_line in enumerate(
        path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        line = raw_line.strip()

        # Ignore blank lines.
        if not line:
            continue

        # Ignore comments.
        if line.startswith("#"):
            continue

        # Allow inline comments:
        #
        # 192.0.2.0/24 # test subnet
        if "#" in line:
            line = line.split("#", 1)[0].strip()

        try:
            network = ipaddress.ip_network(
                line,
                strict=False,
            )
        except ValueError as exc:
            raise SystemExit(
                f"ERROR: Invalid CIDR on line "
                f"{line_number}: {line!r}: {exc}"
            )

        if network.version != 4:
            raise SystemExit(
                f"ERROR: IPv6 is not supported: {line}"
            )

        networks.append(network)

    if not networks:
        raise SystemExit(
            f"ERROR: No CIDRs found in {path}"
        )

    # Remove duplicates while preserving order.
    unique_networks = list(dict.fromkeys(networks))

    print(
        f"Loaded {len(unique_networks)} unique CIDR ranges"
    )

    return unique_networks


def create_initial_output(output_file):
    output_path = Path(output_file).resolve()

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        "Masscan TCP Scan Results\n"
        "======================================================================\n"
        "Scan started. Final results have not yet been written.\n",
        encoding="utf-8",
    )

    print(
        f"Initialized output file: {output_path}"
    )

    return output_path


def run_masscan(
    network,
    ports,
    rate,
    wait,
):
    temp_file = tempfile.NamedTemporaryFile(
        prefix="masscan-",
        suffix=".txt",
        delete=False,
    )

    temp_file.close()

    raw_path = Path(temp_file.name)

    command = [
        "masscan",
        str(network),
        "-p",
        ports,
        "--rate",
        str(rate),
        "--wait",
        str(wait),
        "--open-only",
        "--quiet",
        "-oL",
        str(raw_path),
    ]

    print()
    print("=" * 70)
    print(f"Scanning: {network}")
    print(f"Ports:    {ports}")
    print(f"Rate:     {rate} packets/sec")
    print(f"Wait:     {wait} seconds")
    print(f"Command:  {' '.join(command)}")
    print("=" * 70)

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

    print(
        f"{network}: {len(results)} open ports found"
    )

    return results


def parse_masscan_output(path):
    results = []

    if not path.exists():
        return results

    for raw_line in path.read_text(
        encoding="utf-8",
        errors="replace",
    ).splitlines():

        line = raw_line.strip()

        if not line:
            continue

        if line.startswith("#"):
            continue

        # masscan -oL output format:
        #
        # open tcp 443 192.0.2.15 1234567890

        parts = line.split()

        if len(parts) < 5:
            continue

        if parts[0] != "open":
            continue

        protocol = parts[1]

        try:
            port = int(parts[2])
            address = ipaddress.ip_address(parts[3])
        except (ValueError, IndexError):
            continue

        results.append(
            {
                "ip": address,
                "port": port,
                "protocol": protocol,
            }
        )

    return results


def remove_duplicate_results(results):
    unique = {}

    for result in results:
        key = (
            str(result["ip"]),
            result["port"],
            result["protocol"],
        )

        unique[key] = result

    return list(unique.values())


def write_results(
    output_file,
    networks,
    results,
    failed_networks,
):
    output_path = Path(output_file).resolve()

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    results = remove_duplicate_results(results)

    results.sort(
        key=lambda result: (
            int(result["ip"]),
            result["port"],
            result["protocol"],
        )
    )

    print()
    print(f"Writing results to: {output_path}")

    with output_path.open(
        "w",
        encoding="utf-8",
    ) as handle:

        handle.write(
            "Masscan TCP Scan Results\n"
        )

        handle.write(
            "=" * 70 + "\n\n"
        )

        handle.write(
            "Target CIDRs\n"
        )

        handle.write(
            "-" * 70 + "\n"
        )

        for network in networks:
            handle.write(
                f"{network}\n"
            )

        handle.write("\n")

        handle.write(
            "Open TCP Ports\n"
        )

        handle.write(
            "-" * 70 + "\n"
        )

        if not results:
            handle.write(
                "No open TCP ports detected.\n"
            )
        else:
            for result in results:
                handle.write(
                    f'{result["ip"]}:'
                    f'{result["port"]}/'
                    f'{result["protocol"]} OPEN\n'
                )

        if failed_networks:
            handle.write("\n")

            handle.write(
                "Failed CIDRs\n"
            )

            handle.write(
                "-" * 70 + "\n"
            )

            for network in failed_networks:
                handle.write(
                    f"{network}\n"
                )

        handle.write("\n")

        handle.write(
            f"Total open ports: {len(results)}\n"
        )

        handle.write(
            f"Total CIDRs: {len(networks)}\n"
        )

        handle.write(
            f"Failed CIDRs: {len(failed_networks)}\n"
        )

    if not output_path.exists():
        raise RuntimeError(
            f"Output file was not created: {output_path}"
        )

    size = output_path.stat().st_size

    print(
        f"Results written successfully: {output_path}"
    )

    print(
        f"Output size: {size} bytes"
    )

    return len(results)


def main():
    args = parse_args()

    if args.rate < 1:
        raise SystemExit(
            "ERROR: --rate must be greater than zero"
        )

    if args.wait < 0:
        raise SystemExit(
            "ERROR: --wait cannot be negative"
        )

    output_path = create_initial_output(
        args.output
    )

    networks = read_cidrs(
        args.cidr_file
    )

    print()
    print("Scan configuration")
    print("=" * 70)
    print(f"CIDRs:      {len(networks)}")
    print(f"Ports:      {args.ports}")
    print(f"Rate:       {args.rate} packets/sec")
    print(f"Wait:       {args.wait} seconds")
    print(f"Output:     {output_path}")
    print("=" * 70)

    all_results = []
    failed_networks = []

    for index, network in enumerate(
        networks,
        start=1,
    ):
        print()
        print(
            f"[{index}/{len(networks)}] "
            f"Processing {network}"
        )

        try:
            results = run_masscan(
                network=network,
                ports=args.ports,
                rate=args.rate,
                wait=args.wait,
            )

            all_results.extend(results)

        except RuntimeError as exc:
            print(
                f"ERROR: {exc}",
                file=sys.stderr,
            )

            failed_networks.append(network)

    total = write_results(
        output_file=args.output,
        networks=networks,
        results=all_results,
        failed_networks=failed_networks,
    )

    print()
    print("=" * 70)
    print("Scan complete")
    print("=" * 70)
    print(f"Total CIDRs:      {len(networks)}")
    print(f"Successful CIDRs: {len(networks) - len(failed_networks)}")
    print(f"Failed CIDRs:     {len(failed_networks)}")
    print(f"Open ports:       {total}")
    print(f"Output:           {output_path}")
    print("=" * 70)

    if failed_networks:
        print(
            "WARNING: One or more CIDRs failed.",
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
