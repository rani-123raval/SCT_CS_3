import re
import csv
import os
import hashlib
from datetime import datetime
import getpass

REPORT_CSV = "password_report.csv"

def evaluate_password(pwd: str):
    """Evaluate password against several rules and return a dict with details."""
    checks = {
        "length_8": len(pwd) >= 8,
        "length_12": len(pwd) >= 12,
        "uppercase": bool(re.search(r"[A-Z]", pwd)),
        "lowercase": bool(re.search(r"[a-z]", pwd)),
        "digits": bool(re.search(r"\d", pwd)),
        "special": bool(re.search(r"[^\w\s]", pwd)),  # any non-alphanumeric non-space
    }

    # Score: base on the 5 core checks (8 chars, uppercase, lowercase, digits, special)
    score = 0
    score += 1 if checks["length_8"] else 0
    score += 1 if checks["uppercase"] else 0
    score += 1 if checks["lowercase"] else 0
    score += 1 if checks["digits"] else 0
    score += 1 if checks["special"] else 0
    # Extra point for length >= 12
    if checks["length_12"]:
        score += 1

    # Map to label
    if score <= 1:
        label = "Very Weak"
    elif score == 2:
        label = "Weak"
    elif score in (3, 4):
        label = "Medium"
    elif score == 5:
        label = "Strong"
    else:
        label = "Very Strong"

    # Suggestions
    suggestions = []
    if not checks["length_8"]:
        suggestions.append("Make it at least 8 characters (≥12 recommended).")
    elif not checks["length_12"]:
        suggestions.append("Consider increasing length to 12+ characters for extra safety.")
    if not checks["uppercase"]:
        suggestions.append("Add uppercase letters (A-Z).")
    if not checks["lowercase"]:
        suggestions.append("Add lowercase letters (a-z).")
    if not checks["digits"]:
        suggestions.append("Add digits (0-9).")
    if not checks["special"]:
        suggestions.append("Add special characters (e.g. !@#$%^&*).")

    return {
        "score": score,
        "label": label,
        "checks": checks,
        "suggestions": suggestions
    }

def mask_password(pwd: str):
    """Return a masked version of the password for safe logging: keep first & last char, mask middle."""
    if len(pwd) <= 2:
        return "*" * len(pwd)
    return pwd[0] + "*" * (len(pwd) - 2) + pwd[-1]

def hash_password_sha256(pwd: str):
    """Return a SHA-256 hex digest of the password (useful if you must store non-reversible tokens)."""
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()

def save_report(masked_or_hashed_pw: str, kind: str, label: str, suggestions: list, csv_path=REPORT_CSV):
    """Append a report row to CSV. 'kind' is either 'masked' or 'sha256'."""
    header = ["timestamp", "pw_kind", "pw_value", "strength_label", "suggestions"]
    row = [datetime.utcnow().isoformat() + "Z", kind, masked_or_hashed_pw, label, " | ".join(suggestions)]
    write_header = not os.path.exists(csv_path)
    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if write_header:
            writer.writerow(header)
        writer.writerow(row)
    print(f"[+] Report saved to {csv_path}")

def color_text(text, color_code):
    """Simple ANSI color wrapper. color_code: 'red','yellow','green' """
    codes = {"red": 31, "yellow": 33, "green": 32, "cyan": 36}
    code = codes.get(color_code, 0)
    return f"\033[{code}m{text}\033[0m" if code else text

def display_result(result):
    label = result["label"]
    if label in ("Very Weak", "Weak"):
        colored = color_text(label, "red")
    elif label == "Medium":
        colored = color_text(label, "yellow")
    else:
        colored = color_text(label, "green")

    print("\n=== Password Analysis ===")
    print(f"Strength: {colored} (score: {result['score']})")
    print("Checks:")
    for k, v in result["checks"].items():
        status = color_text("✓", "green") if v else color_text("✗", "red")
        print(f" - {k}: {status}")
    if result["suggestions"]:
        print("\nSuggestions to improve:")
        for s in result["suggestions"]:
            print(" •", s)
    else:
        print("\nGreat! No suggestions — your password meets recommended checks.")

def main_menu():
    while True:
        print("\n--- Password Strength Checker ---")
        print("1) Check a single password (hidden input)")
        print("2) Check a single password (visible input)")
        print("3) Check passwords from a text file (one per line) and optionally save")
        print("4) Exit")
        choice = input("Choose an option [1-4]: ").strip()
        if choice == "1":
            pwd = getpass.getpass("Enter password (hidden): ")
            result = evaluate_password(pwd)
            display_result(result)
            ask_save(pwd, result)
        elif choice == "2":
            pwd = input("Enter password (visible): ")
            result = evaluate_password(pwd)
            display_result(result)
            ask_save(pwd, result)
        elif choice == "3":
            path = input("Path to text file: ").strip()
            if not os.path.exists(path):
                print("File not found.")
                continue
            out_choice = input("Save results? [y/N]: ").strip().lower()
            save_each = out_choice == "y"
            if save_each:
                prefer = input("Save as masked or sha256 hash? [masked/sha256] (masked): ").strip().lower()
                if prefer not in ("masked","sha256",""):
                    prefer = "masked"
                if prefer == "":
                    prefer = "masked"
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    pwd = line.rstrip("\n")
                    if not pwd:
                        continue
                    result = evaluate_password(pwd)
                    print("\n---")
                    print(f"Password: {mask_password(pwd)}")
                    display_result(result)
                    if save_each:
                        if prefer == "masked":
                            save_report(mask_password(pwd), "masked", result["label"], result["suggestions"])
                        else:
                            save_report(hash_password_sha256(pwd), "sha256", result["label"], result["suggestions"])
            print("\nBatch processing complete.")
        elif choice == "4":
            print("Goodbye.")
            return
        else:
            print("Invalid option. Try again.")

def ask_save(pwd, result):
    """Ask the user whether to save the checked password's report (mask or hash)."""
    ans = input("Save this check to report CSV? [y/N]: ").strip().lower()
    if ans != "y":
        return
    method = input("Save as masked or sha256 hash? [masked/sha256] (masked): ").strip().lower()
    if method not in ("masked", "sha256", ""):
        method = "masked"
    if method == "" or method == "masked":
        save_report(mask_password(pwd), "masked", result["label"], result["suggestions"])
    else:
        save_report(hash_password_sha256(pwd), "sha256", result["label"], result["suggestions"])

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nInterrupted — exiting.")