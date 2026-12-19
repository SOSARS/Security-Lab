# Project 1: Failed Login Analyser

Code: https://github.com/SOSARS/Security-Lab

## The problem

SSH servers are at constant risk of brute-force attacks: automated tools trying thousands of passwords. The dangerous moment is the easiest to miss, when an attempt finally succeeds. Busy servers write far too many log lines to read by hand, and a successful login looks identical to a normal one unless you know what came before it.

I built a small command-line tool that reads an SSH log and flags two things:
1. IP addresses with many failed logins.
2. Any successful login that follows a run of failures from the same IP.

## What I built

A command-line tool that reads an SSH login log. Each line holds:
* Date and time
* Process ID (PID)
* Whether the login failed or succeeded
* The user and IP address
* The port

The tool can also save its findings as a JSON file (the user picks the name) for deeper analysis or for feeding into other tools. Real logs are messy, so it ignores lines that aren't login attempts, such as `CRON` or `systemd` entries, and warns about failed-login lines it can't read instead of crashing.

It is a small tool, tested on made-up log data and not on real systems.

## How it works

Rule 1 flags any IP with 5 or more failed logins. Rule 2 flags a successful login from an IP that already had 5 or more failures earlier in the log. A login that comes before the failures is not flagged. The limit of 5 can be changed.

Example: 5 failures then a success is flagged. Two failures then a success (most likely a typo) is not.

On my sample log, the tool found:

```
Successful logins after 5 or more failures:

203.0.113.45: root after 8 failures
198.51.100.66: ubuntu after 5 failures
```

## What broke

**1. A missing file looked like a clean log.** My first version caught the "file not found" error inside the analysis function, so the tool carried on and printed "Total failed logins: 0". That looks like all clear when the file was never read. I moved the error handling into `main()`, so the tool now stops with an error message and a failure exit code.

**2. A test passed for the wrong reason.** I wrote a test that expected an empty list, and it passed. The fake log I had written was unreadable, so the function found nothing and the test agreed. Now any test that expects "nothing" also has a second check proving the data was actually read.

**3. My tests broke when the tool changed.** I made the IP pattern stricter and added IPv6. Three older tests failed, because my fake log lines didn't look like real ones. The tool had improved and the tests hadn't kept up, so I fixed the test data.

## What I would improve

**Check the timing.** Counting failures tells me what happened. The timing tells me how. If an IP fails 5 times and then succeeds, the count looks the same in three very different cases:
* 5 attempts in 4 seconds suggests an automated tool like Hydra or Medusa. Most likely hostile.
* 5 attempts spread evenly over 8 hours suggests an attacker staying under a rate limit or a `fail2ban` threshold.
* 5 attempts over 5 minutes, then a pause and a success, is more likely a person struggling with a typo or an expired SSH key.

Right now my tool uses the order of lines in the file and ignores the timestamps.

**Use Python's `ipaddress` module.** My tool finds IPs with a regex and groups them by the text it finds. If the same IPv6 address is ever written in different forms (`2001:db8::1`, `2001:0db8:0000:0000::1`, `2001:DB8::1`), it would count them as three different IPs and split an attacker's failures across them. The `ipaddress` module normalises them.

**Warn on an empty log.** Right now an empty file gives "0 failed logins" and nothing flagged, which looks like everything is fine. An empty log can mean the logging service crashed, a log-forwarding agent lost its connection, log rotation went wrong, or I pointed the tool at the wrong file. On a busy server it could also mean an attacker cleared the log. The tool should warn instead of reporting a quiet result.

## Why it matters

A successful brute-force attack that goes unnoticed is a silent breach. The damage comes from what the attacker does while nobody is looking, which is called dwell time. They can keep access by creating accounts or adding their own SSH key to `~/.ssh/authorized_keys`, even if the password is later changed. They can use weak `sudo` rules or unpatched software to become `root`. From there they can use the server to move into the internal network and reach databases, file shares and Active Directory. The result can be stolen customer data, damaged backups and halted operations.

Next up: auditing identities in Microsoft Entra.