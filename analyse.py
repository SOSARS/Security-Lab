import re
import argparse
import sys


IP_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+)")


def analyse_path(path):
    """Read the log at 'path'. Return (total_failures, per_ip_counts)."""
    failed_count = 0
    counts = {}

    with open(path, "r") as log_file:
        for line in log_file:
            if "Failed password" in line:
                failed_count += 1
                match = IP_PATTERN.search(line)
                if match:
                    ip = match.group(1)
                    counts[ip] = counts.get(ip, 0) + 1

    return failed_count, counts


def main():
    parser = argparse.ArgumentParser(description="Count the number of failed SSH logins in a log file.")
    parser.add_argument("logfile", help="Path to the log file for analysis")
    args = parser.parse_args()

    try:
        total, counts = analyse_path(args.logfile)
    except FileNotFoundError:
        print(f"Error: File not found: {args.logfile}", file=sys.stderr)
        sys.exit(1)

    print(f"Total failed logins: {total}")
    for ip, n in sorted(counts.items(), key=lambda item: item[1], reverse=True):
        print(f"{ip}: {n}")



if __name__ == "__main__":
    main()