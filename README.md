# Failed Login Analyser

A command-line tool that reads an SSH login log, counts failed password attempts per IP address, and flags IPs that cross a threshold.

## Run it
```
python analyse.py auth_sample.log
python analyse.py auth_sample.log -t 3
python analyse.py auth_sample.log --threshold 3
```
`(-t) / (--threshold)` sets how many failures it takes to flag an IP (default: 5).

## Example output
```
Total failed logins: 35
203.0.113.45: 14
198.51.100.7: 9
192.0.2.88: 5
203.0.113.200: 3
198.51.100.66: 2
10.0.0.15: 2

Flagged IPs (5 or more failures):
203.0.113.45: 14
198.51.100.7: 9
192.0.2.88: 5
```

![Example output](screenshot.png)


## What it handles
- A missing or unreadable file gives a clear error and a failure exit code, not a misleading "0 failed logins".
- Failed-login lines with no readable IPv4 address are counted in the total and logged as warnings, not skipped.

## What I learned
- How to find lines in a text file by matching keywords.
- User regular expressions to pull one element (an IP address) out of a longer line.
- Turning a script into a command-line tool with `argparse`.
- Handling errors in `main()` instead of inside the `analyse()` function (ensuring failures don't look like real results).
- Testing edge cases: my sample data has an IP with exactly 5 failures, which catches a `>` versus `>=` mistake.


## Next Steps
- Add tests with pytest
- Add a second detection rule: a successful login right after many failures
- Write the results to a CSV or JSON report
- Handle IPv6 addresses

