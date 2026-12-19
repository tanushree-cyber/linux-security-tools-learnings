
from collections import Counter
import re

def analyze_logs(file_name):
    failed_attempts = Counter()
    total_lines = 0

    try:
        with open(file_name, "r", encoding="utf-8") as file:
            for line in file:
                total_lines += 1

                if "Failed password" in line:
                    match = re.search(r"from (\d{1,3}(?:\.\d{1,3}){3})", line)

                    if match:
                        ip = match.group(1)
                        failed_attempts[ip] += 1

        print("\n===== CYBERSECURITY LOG ANALYZER =====")
        print("Total log entries:", total_lines)
        print("Failed login attempts:", sum(failed_attempts.values()))

        print("\nSuspicious Login Activity:")

        if not failed_attempts:
            print("No failed login attempts found.")

        for ip, count in failed_attempts.most_common():
            status = "HIGH" if count >= 5 else "NORMAL"
            print(f"IP: {ip} | Attempts: {count} | Status: {status}")

        print("\nAnalysis completed successfully.")

    except FileNotFoundError:
        print("Error: Log file not found.")

    except PermissionError:
        print("Error: Permission denied.")

if __name__ == "__main__":
    analyze_logs("sample.log")
