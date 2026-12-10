# Failed Login Counter

Reads an SSH login log and reports failed password attempts, per IP address.

## Run it
`python main.py`

## Example output
```Total number of failed attempts: 35
203.0.113.45: 14
198.51.100.7: 9
192.0.2.88: 5
203.0.113.200: 3
198.51.100.66: 2
10.0.0.15: 2```

## What I learned
- How to separate line items in a text file based on a matching set of keywords.
- Using regular expressions to carve a specific element (such as IP addresses in this case) out from a line consisting of multiple elements
- Grouping items and formatting the output cleanly


## Next Steps
* Convert the script to a command-line tool
* Flag IPs above a threshold
* Add tests

