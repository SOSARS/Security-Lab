SERVER_AUTH_LOG = "auth_sample.log"
failed_count = 0

# Reads the authentication file, line-by-line, and searches for "Failed password" keywords
with open(SERVER_AUTH_LOG, "r+") as file:
    for line in file:
        if "Failed password" in line:  # if a line with "Failed password" is found, increase the count
            failed_count += 1


print(f"Total number of failed attempts: {failed_count}")



