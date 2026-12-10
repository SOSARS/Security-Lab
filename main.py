import re
# re.search(r"from (\d+\.\d+\.\d+\.\d+)")


SERVER_AUTH_LOG = "auth_sample.log"
failed_count = 0
counts = {}

# Reads the authentication file, line-by-line, and searches for "Failed password" keywords
with open(SERVER_AUTH_LOG, "r+") as file:
    for line in file:
        if "Failed password" in line:  # if a line with "Failed password" is found, increase the count
            failed_count += 1


print(f"Total number of failed attempts: {failed_count}")


with open(SERVER_AUTH_LOG, "r+") as file:
    for line in file:
        if "Failed password" in line:
            ip = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line).group(1)  # Search for IP address after keyword "from"
            counts[ip] = counts.get(ip, 0) + 1  # Take the current count for this IP; add 1

counts_sorted = sorted(counts.items(), key=lambda item: item[1], reverse=True)  # Sort in descending order based on count

for index in counts_sorted:
    print(f"{index[0]}: {index[1]}")



