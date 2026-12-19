# analyse.py
# Counts the number of failed SSH logins in a log file, in total and per IP address.
# Usage (PowerShell): python analyse.py auth_sample.log --threshold 4 -r report.json

import re
import argparse
import sys
import logging
import json
from pathlib import Path


# Matches IPv4 (e.g., 10.0.0.15) and IPv6 (e.g., 2001:db8::1)
IP_PATTERN = re.compile(r"from ([0-9a-fA-F:.]+) port")
SUCCESS_PATTERN = re.compile(r"Accepted password for (\S+) from ([0-9a-fA-F:.]+) port")


# IPs with this many failed logins or more get flagged as suspicious
THREAT_THRESHOLD = 5


def analyse_path(path):
    """Read the log at 'path'. Return (total_failures, per_ip_counts)."""
    failed_count = 0
    counts = {}

    with open(path, "r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            if "Failed password" in line:
                # Count every failed line, even if no IP can be found in it
                failed_count += 1

                # search() returns None when there is no match, so check first.
                # One weird line crashes the whole script without this check.
                match = IP_PATTERN.search(line)
                if match:
                    ip = match.group(1)
                    # .get() returns 0 for an IP not yet seen
                    counts[ip] = counts.get(ip, 0) + 1

                else:
                    # Give a warning instead of silently skipping
                    # Unparsed lines do not go unnoticed
                    logging.warning("Could not find an IP in the line: %s", line.strip())

    return failed_count, counts


def flag_ips(counts, threshold):
    """Return (ip, count) pairs where count is at or above threshold, highest first."""
    flagged_results = []
    for ip, count in counts.items():
        if count >= threshold:
            flagged_results.append((ip, count))

    return sorted(flagged_results, key=lambda item: item[1], reverse=True)


def find_success_after_failures(path, threshold):
    """Return (ip, user, failures_before) for each successful login from an IP that already
    had `threshold` or more failed logins earlier in the file."""

    failures_so_far = {}
    suspicious = []

    with open(path, "r", encoding="utf-8", errors="replace") as log_file:
        for line in log_file:
            if "Failed password" in line:
                ip_match = IP_PATTERN.search(line)
                if ip_match:
                    ip_address = ip_match.group(1)
                    failures_so_far[ip_address] = failures_so_far.get(ip_address, 0) + 1
                # else:
                #     logging.warning("Could not find an IP in failed login line: %s", line.strip())

            elif "Accepted password" in line:
                success_match = SUCCESS_PATTERN.search(line)

                if success_match:
                    username = success_match.group(1)  # e.g, "root"
                    ip_address = success_match.group(2)  # e.g., "10.0.0.15"
                    prior_failures = failures_so_far.get(ip_address, 0)

                    if prior_failures >= threshold:
                        suspicious.append((ip_address, username, prior_failures))

                else:
                    logging.warning("Could not parse accepted login line: %s", line.strip())

    return suspicious


def build_report(logfile, threshold, total, counts, flagged, compromises):
    """Return the findings as a dictionary, ready to save as JSON"""
    return {
        # json.dump() cannot serialise (organise in sequence) Path objects -> convert it string first
        "logfile": str(logfile),
        "threshold": threshold,
        "total_failed_logins": total,
        "failures_per_ip": dict(sorted(counts.items(), key=lambda item: item[1], reverse=True)),

        # Reshapes (ip, count) tuples from flag_ips() into labelled objects
        "flagged_ips": [
            {"ip": ip, "failures": count}
            for ip, count in flagged
        ],

        # Reshapes (ip, user, failures_before) tuples from find_success_after_failures() into labelled objects
        "successful_logins_after_failures": [
            {"ip": ip, "user": user, "failures_before": failures_before}
            for ip, user, failures_before in compromises
        ],
    }


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(description="Count the number of failed SSH logins in a log file.")
    parser.add_argument("logfile", help="Path to the log file for analysis")
    parser.add_argument("-t", "--threshold", type=int, default=THREAT_THRESHOLD,
                        help="Flag IP addresses with this many failed logins or more (default: 5)")
    parser.add_argument( "-r", "--report", default=None, type=Path,
                         help="Save the findings as JSON to this path")
    args = parser.parse_args()

    # File error handling before the analysis is run
    try:
        total, counts = analyse_path(args.logfile)
        compromises = find_success_after_failures(args.logfile, args.threshold)

    except FileNotFoundError:
        # Errors go to stderr, and exit code 1 tells other programmes this failed
        print(f"Error: File not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)

    except PermissionError:
        # Gives the user an error instead of a Python traceback
        print(f"Error: No permission to read {args.logfile}", file=sys.stderr)
        sys.exit(1)

    print(f"Total failed logins: {total}")

    # Sort by count, highest first. Each item is an (ip, count) pair, so item[1] is the count.
    for ip, n in sorted(counts.items(), key=lambda item: item[1], reverse=True):
        print(f"{ip}: {n}")

    # Use the user's threshold (args.threshold), not the fixed default
    flagged = flag_ips(counts, args.threshold)
    print(f"\nFlagged IPs ({args.threshold} or more failures):")

    # An empty list is false; prints the fallback when nothing is flagged
    if flagged:
        for ip, n in flagged:
            print(f"{ip}: {n}")
    else:
        print("No IPs were flagged.")


    print(f"\nSuccessful logins after {args.threshold} or more failures:\n")
    if compromises:
        for ip, user, failures_before in compromises:
            print(f"{ip}: {user} after {failures_before} failures")
    else:
        print("None detected.")

    # Optional: Build and save the report if the user passes -r/--report
    if args.report:

        # Build the full report dictionary
        report_data = build_report(
            args.logfile,
            args.threshold,
            total,
            counts,
            flagged,
            compromises
        )

        try:
            # Create parent directories if they do not exist yet (no error if they already do)
            args.report.parent.mkdir(parents=True, exist_ok=True)

            # Write the dictionary out as formatted UTF-8 JSON (indent=2 for readable 2-space nesting)
            with args.report.open("w", encoding="utf-8") as report_file:
                json.dump(report_data, report_file, indent=2)

        # OSError -> umbrella for problems with files (FileNotFoundError//PermissionError, etc.)
        except OSError as error:
            print(f"Error: could not write report to {args.report}: {error}", file=sys.stderr)
            sys.exit(1)
        print(f"Report saved to {args.report}")


# Only run main() when this file is run directly, not when it is imported (e.g., by tests)
if __name__ == "__main__":
    main()