# analyse.py
# Counts the number of failed SSH logins in a log file, in total and per IP address.
# Usage (PowerShell): python analyse.py auth_sample.log

import re
import argparse
import sys


# Matches an IPv4 address after the word "from". IPv6 addresses excluded.
IP_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")


def analyse_path(path):
    """Read the log at 'path'. Return (total_failures, per_ip_counts)."""
    failed_count = 0
    counts = {}

    with open(path, "r") as log_file:
        for line in log_file:
            if "Failed password" in line:
                # Count ever failed line, even if no IP can be found in it
                failed_count += 1

                # search() returns None when there is no match, so check first.
                # One weird line crashes the whole script without this check.
                match = IP_PATTERN.search(line)
                if match:
                    ip = match.group(1)
                    # .get() returns 0 for an IP not yet seen
                    counts[ip] = counts.get(ip, 0) + 1

    return failed_count, counts


def main():
    parser = argparse.ArgumentParser(description="Count the number of failed SSH logins in a log file.")
    parser.add_argument("logfile", help="Path to the log file for analysis")
    args = parser.parse_args()

    # File error handling before the analysis is run
    try:
        total, counts = analyse_path(args.logfile)

    # Errors go to stderr, and exit code 1 tells other programmes this failed
    except FileNotFoundError:
        print(f"Error: File not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)

    print(f"Total failed logins: {total}")

    # Sort by the count (second item in each pair), highest first
    for ip, n in sorted(counts.items(), key=lambda item: item[1], reverse=True):
        print(f"{ip}: {n}")


# Only run main() when this file is run directly, not when it is imported (e.g., by tests)
if __name__ == "__main__":
    main()