# Failed Login Analyser

A command-line tool that reads an SSH login log and looks for signs of a brute-force attack:
* IP addresses with many failed logins.
* Successful logins that follow them.

The tool uses only Python's standard library.

## What it detects

1. **Flagged IPs:** any IP address with 5 or more failed logins (the limit is adjustable).
2. **Possible compromises:** a successful login from an IP that already had 5 or more failed logins earlier in the log. This is the classic sign that a brute-force attack worked.

## Run it
```
python analyse.py auth_sample.log
python analyse.py auth_sample.log --threshold 3 --report report.json
```

| Option | What it does |
|---|---|
| `logfile` | Path to the log file (required) |
| `-t`, `--threshold` | Failures needed to flag an IP (default: 5) |
| `-r`, `--report` | Also save the findings as JSON to this path |


## Example output
```
Total failed logins: 34
198.51.100.7: 9
203.0.113.45: 8
203.0.113.99: 6
198.51.100.66: 5
192.0.2.88: 4
10.0.0.15: 2

Flagged IPs (5 or more failures):
198.51.100.7: 9
203.0.113.45: 8
203.0.113.99: 6
198.51.100.66: 5

Successful logins after 5 or more failures:

203.0.113.45: root after 8 failures
198.51.100.66: ubuntu after 5 failures
```

![Example output](cli-tool-screenshot.png)

## Example report

`--report` saves the same findings as JSON (see `example_report.json` for the full file):

```json
{
  "logfile": "auth_compromise.log",
  "threshold": 5,
  "total_failed_logins": 34,
  "failures_per_ip": {"198.51.100.7": 9, "203.0.113.45": 8, "...": 0},
  "flagged_ips": [{"ip": "198.51.100.7", "failures": 9}],
  "successful_logins_after_failures": [
    {"ip": "203.0.113.45", "user": "root", "failures_before": 8}
  ]
}
```


## What it handles
- A missing or unreadable file gives a clear error and a failure exit code, not a misleading "0 failed logins".
- Failed-login lines with no readable IP addresses are counted in the total and logged as warnings, not skipped.
- IPv4 and IPv6 addresses are both read.
- A login that happens *before* the failure is not flagged. Order matters.

## Run the tests

```
pip install -r requirements.txt
pytest -v
```

## What I learned
- How to find lines in a text file by matching keywords.
- User regular expressions to pull one element (an IP address) out of a longer line.
- Turning a script into a command-line tool with `argparse`.
- Handling errors in `main()` instead of inside the `analyse()` function (ensuring failures don't look like real results).
- Testing edge cases: my sample data has an IP with exactly 5 failures, which catches a `>` versus `>=` mistake.
- Organising output and returning it in a readable JSON file.

## Limitations & Next Steps
- The order of lines in the file stands in for time. A Real tool should also check how close together the events are.
- The IP pattern is permissive. Python's built-in `ipaddress` module could validate addresses properly.
- Add a CSV report option and more detection rules.

## Files
- `analyse.py`: the tool
- `test_analyse.py`: the test functions
- `auth_sample.log`, `auth_compromise.log`: fake sample logs
- `example_report.json`: a sample report

