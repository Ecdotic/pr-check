"""Run the sample pull requests against the sample repo: `python -m pr_check.demo`."""

import json
import sys
from datetime import date
from pathlib import Path

from pr_check import evaluate, plain

HERE = Path(__file__).parent
TODAY = date(2026, 12, 14)  # fixed so the demo reads the same every time


def scenarios():
    for path in sorted((HERE / "scenarios").glob("*.json")):
        yield path.stem, json.loads(path.read_text())


def main() -> int:
    print("Ecdotic PR Check: sample pull requests against a sample payments repo\n")
    ok = True
    for name, event in scenarios():
        result = evaluate(HERE / "repo", event, today=TODAY)
        ok &= result.verdict == event["expect"]
        print(f"── {name}: {event['title']}")
        print(plain(result))
        print()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
