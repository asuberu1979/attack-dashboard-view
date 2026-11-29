#!/usr/bin/env python3
"""履歴スナップショットの間引き（保持ポリシー）。

- 30日以内：全部残す
- 31〜180日：各日で最初の1件だけ残す
- 181日以降：削除する（長期の推移は DShield 日次系列が別に残る）
"""
import re
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
HIST = BASE / "history"
PAT = re.compile(r"snapshot-(\d{8})-(\d{6})\.json")


def main():
    now = datetime.now()
    by_day = {}
    removed = 0
    for f in sorted(HIST.glob("snapshot-*.json")):
        m = PAT.match(f.name)
        if not m:
            continue
        dt = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S")
        age = (now - dt).days
        if age > 180:
            f.unlink(); removed += 1
        elif age > 30:
            day = m.group(1)
            if day in by_day:
                f.unlink(); removed += 1
            else:
                by_day[day] = f
    kept = len(list(HIST.glob("snapshot-*.json")))
    print(f"prune: kept={kept} removed={removed}")


if __name__ == "__main__":
    main()
