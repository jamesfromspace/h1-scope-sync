#!/usr/bin/env python3

import argparse
import ipaddress
import subprocess
import sys
from pathlib import Path


def parse_args():
    parser = argparse.ArgumentParser(
        description="Run masscan against an authorized CIDR."
    )

    parser.add_argument(
        "--cidr",
        required=True,
        help="Authorized CIDR to scan"
    )

    parser.add_argument(
        "--ports",
        default="1-1024",
        help="TCP ports to scan, e.g. 22,80,443 or 1-1024"
    )

    parser.add_argument(
        "--rate",
        type=int,
        default=100,
        help="Maximum packets per second"
    )

    parser.add_argument(
        "--output",
        default="scan-results.txt",
        help="Output text file"
    )

    return parser.parse_args()


def validate_cidr(cidr):
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise SystemExit(f"Invalid CIDR: {exc}")

    if network.version != 4:
        raise SystemExit("This workflow currently supports IPv4 only.")

    # Guardrail: don't accidentally scan huge networks.
    if network.prefixlen < 24:
        raise SystemExit(
            f"Refusing to scan {network}. "
            "Only /24 or smaller ranges are allowed."
        )

    return network


def run_masscan(network, ports, rate, output):
    output_path = Path(output)

    raw_output = output_path.with_suffix(".masscan.txt")

    command = [
        "masscan",
        str(network),
        "-p",
        ports,
        "--rate",
        str(rate),
        "--open-only",
        "-oL",
        str(raw_output),
    ]

    print("Running:")
    print(" ".join(command))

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
        raise SystemExit(
            f"masscan exited with status {result.returncode}"
        )

    parse_results(raw_output, output_path, network)


def parse_results(raw_file, final_file, network):
    results = []

    if raw_file.exists():
        for line in raw_file.read_text().splitlines():

            # masscan list format:
            #
            # open tcp 443 1.2.3.10 1690000000

            parts = line.split()

            if len(parts) >= 5 and parts[0] == "open":
                protocol = parts[1]
                port = parts[2]
                address = parts[3]

                results.append(
                    (ipaddress.ip_address(address), protocol, int(port))
                )

    results.sort(
        key=lambda value: (int(value[0]), value[2])
    )

    with final_file.open("w") as handle:
        handle.write(f"Target: {network}\n")
        handle.write("Open TCP ports\n")
        handle.write("=" * 60 + "\n")

        if not results:
            handle.write("No open ports detected.\n")
        else:
            for address, protocol, port in results:
                handle.write(
                    f"{address}:{port}/{protocol} OPEN\n"
                )

    raw_file.unlink(missing_ok=True)


def main():
    args = parse_args()

    network = validate_cidr(args.cidr)

    print(f"Requested CIDR : {args.cidr}")
    print(f"Actual network : {network}")
    print(f"Ports          : {args.ports}")
    print(f"Rate           : {args.rate} packets/sec")

    run_masscan(
        network,
        args.ports,
        args.rate,
        args.output,
    )


if __name__ == "__main__":
    main()
