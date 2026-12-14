"""Run the whole experiment matrix unattended: utility then attacks, config by config.

Order puts D0 first (every comparison is paired against it) and D4 straight after
(post-processing only, so it reuses D0's cached generations). Both runners are resumable,
so an interrupted run picks up where it stopped.

On a 4-core laptop CPU with llama3.2:3b this is roughly 1,700 generations at ~20-25 s.

Usage: python -m eval.run_all [--model llama3.2:3b] [--configs D0 D4 D3 D1 D2 ALL]
"""
from __future__ import annotations

import argparse
import time

import httpx

from eval import run_attacks, run_utility

ORDER = ["D0", "D4", "D3", "D1", "D2", "ALL"]
RETRIES = 5  # a laptop that drops into standby mid-generation times the request out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=None)
    ap.add_argument("--configs", nargs="+", default=ORDER)
    args = ap.parse_args()
    t0 = time.time()
    for c in args.configs:
        for attempt in range(1, RETRIES + 1):
            try:
                run_utility.run([c], args.model)
                run_attacks.run([c], args.model)
                break
            except httpx.HTTPError as e:  # both runners resume, so retrying loses nothing
                if attempt == RETRIES:
                    raise
                print(f"!! {c}: {type(e).__name__}, retry {attempt}/{RETRIES - 1} in 60 s", flush=True)
                time.sleep(60)
        print(f"== {c} done at {(time.time() - t0) / 3600:.2f} h", flush=True)


if __name__ == "__main__":
    main()
