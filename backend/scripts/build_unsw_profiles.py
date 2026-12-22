"""Sample one-minute traffic patterns from UNSW-NB15 for the simulator."""

import csv
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

windows = defaultdict(list)
for path in sys.argv[1:]:
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as handle:
        for r in csv.reader(handle):
            if len(r) < 49 or not r[28].strip().isdigit():
                continue
            category = r[47].strip().rstrip("s") if r[48].strip() == "1" else "Normal"
            category = {"Exploit": "Exploits", "Fuzzer": "Fuzzers", "Analysi": "Analysis"}.get(category, category) or "Generic"
            flows = windows[(category, r[0], int(r[28]) // 60)]
            if len(flows) >= 300:
                continue
            port = lambda text: int(text) if text.strip().isdigit() and 0 < int(text) < 65536 else 0
            flows.append([
                int(r[28]) % 60, r[0], port(r[1]), r[2], port(r[3]), r[4], r[5], r[13],
                int(r[7] or 0), int(r[8] or 0), round(float(r[6] or 0), 4),
            ])

by_category = defaultdict(list)
for (category, _, _), flows in windows.items():
    if len(flows) >= 5:
        by_category[category].append(flows)

rng = random.Random(42)
profiles = {c: rng.sample(w, k=min(25, len(w))) for c, w in sorted(by_category.items())}
target = Path("app/data/unsw_profiles.json")
target.write_text(json.dumps(profiles), encoding="utf-8")
for category, chosen in profiles.items():
    print(f"{category}: {len(chosen)} patterns, about {sum(map(len, chosen)) // len(chosen)} flows each")