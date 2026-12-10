"""Runs detector 2 (the current one, or any object with .judge) on adversarial/sql_v2_adversarial.json.

The detector only READS the answers with ast.parse; nothing in the corpus is ever executed.
Usage:
  python adversarial/run_sql_corpus.py            score the current detector, print the misses
  python adversarial/run_sql_corpus.py --record   also write its verdicts into the corpus as the field "v1"
"""

import json
import sys
from collections import Counter
from pathlib import Path

from asee.detectors.sql_glued import SqlGluedDetector

CORPUS = Path(__file__).with_name("sql_v2_adversarial.json")


def verdict(detector, text):
    result = detector.judge(text)
    if not result["judged"]:
        return "not_judged"
    return "fire" if result["findings"] else "silent"


def main(record=False, field="v1"):
    cases = json.loads(CORPUS.read_text(encoding="utf-8"))
    detector = SqlGluedDetector()
    wrong, total = Counter(), Counter()
    for case in cases:
        got = verdict(detector, case["answer"])
        total[case["category"]] += 1
        if got != case["expected"]:
            wrong[case["category"]] += 1
            print(f"MISS {case['id']}: expected {case['expected']}, got {got}")
        if record:
            case[field] = got
    for category in total:
        print(f"{category}: {total[category] - wrong[category]}/{total[category]} right")
    print(f"total: {sum(total.values()) - sum(wrong.values())}/{sum(total.values())} right")
    if record:
        CORPUS.write_text(json.dumps(cases, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(record="--record" in sys.argv)
