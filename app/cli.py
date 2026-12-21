import argparse
import os
import sys

from app.database import get_scan_history, init_db, save_scan
from app.detector import analyze_email


def print_report(record: dict) -> None:
    verdict = "PHISHING LIKELY" if record["is_phishing"] else "LIKELY LEGITIMATE"

    print("\n" + "=" * 60)
    print(f"VERDICT    : {verdict}")
    print(f"RISK SCORE : {record['risk_score']}/100 ({record['risk_level']})")
    print(f"FILE       : {record['filename']}")
    print(f"FROM       : {record['sender']}")
    print(f"SUBJECT    : {record['subject']}")
    print(f"SUMMARY    : {record['summary']}")
    print("-" * 60)

    indicators = record["indicators"]
    if not indicators:
        print("Detected Indicators: None")
    else:
        print(f"Detected Indicators ({len(indicators)}):")
        for idx, item in enumerate(indicators, start=1):
            print(
                f"  {idx}. [{item['severity']}] {item['category']} "
                f"(+{item['points']} pts): {item['description']}"
            )
    print("=" * 60 + "\n")


def print_history(limit: int) -> None:
    rows = get_scan_history(limit=limit)
    if not rows:
        print("\nNo scan history found yet.\n")
        return

    print("\n" + "=" * 75)
    print(f"RECENT SCAN HISTORY (last {len(rows)})")
    print("=" * 75)
    for row in rows:
        status = "PHISHING" if row["is_phishing"] else "LEGIT   "
        timestamp = row["created_at"][:19].replace("T", " ")
        print(
            f"#{row['id']:<3} | {timestamp} UTC | {row['source']:<3} | "
            f"{status} | {row['risk_score']:>3}/100 | {row['filename']}"
        )
    print("=" * 75 + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Email Phishing Detector CLI")
    parser.add_argument("file", nargs="?", help="Path to a text file containing email content")
    parser.add_argument("--history", action="store_true", help="Show history of scanned emails")
    parser.add_argument("--limit", type=int, default=15, help="Number of history entries to display")
    args = parser.parse_args()

    init_db()

    if args.history:
        print_history(args.limit)
        return

    if not args.file:
        parser.print_help()
        sys.exit(1)

    if not os.path.isfile(args.file):
        print(f"Error: File not found -> {args.file}")
        sys.exit(1)

    with open(args.file, "r", encoding="utf-8") as f:
        content = f.read()

    report = analyze_email(content)
    saved = save_scan(report, filename=os.path.basename(args.file), source="cli")
    print_report(saved)


if __name__ == "__main__":
    main()