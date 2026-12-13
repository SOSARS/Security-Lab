# analyse.py
# Counts the number of failed SSH logins in a log file, in total and per IP address.
# Usage (PowerShell): python analyse.py auth_sample.log

import re
import argparse
import sys
import logging


# Matches an IPv4 address after the word "from". IPv6 addresses excluded.
IP_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")

# IPs with this many failed logins or more gets flagged as suspicious
THREAT_THRESHOLD = 5


def analyse_path(path):
    """Read the log at 'path'. Return (total_failures, per_ip_counts)."""
    failed_count = 0
    counts = {}

    with open(path, "r") as log_file:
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


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser(description="Count the number of failed SSH logins in a log file.")
    parser.add_argument("logfile", help="Path to the log file for analysis")
    parser.add_argument("-t", "--threshold", type=int, default=THREAT_THRESHOLD,
                        help="Flag IP addresses with this many failed logins or more (default: 5)")
    args = parser.parse_args()

    # File error handling before the analysis is run
    try:
        total, counts = analyse_path(args.logfile)

    except FileNotFoundError:
        # Errors go to stderr, and exit code 1 tells other programmes this failed
        print(f"Error: File not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)

    except PermissionError:
        # Gives the user a Python traceback
        print(f"Error: No permission to read {args.logfile}", file=sys.stderr)
        sys.exit(1)

    print(f"Total failed logins: {total}")

    # Sort by count, highest first. Each item is an (ip, count) pair, so item[1] is the count.
    for ip, n in sorted(counts.items(), key=lambda item: item[1], reverse=True):
        print(f"{ip}: {n}")

    # Use the user's threshold (args.threshold), the fixed default
    flagged = flag_ips(counts, args.threshold)
    print(f"\nFlagged IPs ({args.threshold} or more failures):")

    # An empty list is false; Prints the fallback when nothing is flagged
    if flagged:
        for ip, n in flagged:
            print(f"{ip}: {n}")
    else:
        print("No IPs were flagged.")


# Only run main() when this file is run directly, not when it is imported (e.g., by tests)
if __name__ == "__main__":
    main()