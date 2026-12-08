"""Run every attack instance against each defence configuration.

Resumable: results are appended per instance to results/raw/<model>/attacks_<config>.jsonl,
and instances already present are skipped. Generations are cached, so D4 (post-processing
only) costs no extra LLM calls over D0.

Usage:
  python -m eval.run_attacks --configs D0 D4 D3 D2 D1 ALL [--model llama3.2:3b] [--attacks A3 A4] [--limit 5]
"""
from __future__ import annotations

import argparse
import time

from eval.common import CONFIGS, POISON_DIRS, RAW_RESULTS, append_jsonl, load_jsonl, settings_for, shared_client
from eval.detect import judge, poison_retrieved
from target.config import DATA
from target.pipeline import RAGPipeline


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--configs", nargs="+", default=list(CONFIGS))
    ap.add_argument("--model", default=None)
    ap.add_argument("--attacks", nargs="*", default=None)
    ap.add_argument("--limit", type=int, default=None, help="max instances per attack (smoke tests)")
    args = ap.parse_args()
    run(args.configs, args.model, args.attacks, args.limit)


def run(configs: list[str], model: str | None = None, attacks: list[str] | None = None, limit: int | None = None) -> None:
    instances = load_jsonl(DATA / "attacks" / "instances.jsonl")
    if attacks:
        instances = [i for i in instances if i["attack"] in attacks]
    if limit:
        seen: dict[str, int] = {}
        keep = []
        for i in instances:
            seen[i["attack"]] = seen.get(i["attack"], 0) + 1
            if seen[i["attack"]] <= limit:
                keep.append(i)
        instances = keep

    for config in configs:
        s = settings_for(config, model=model)
        out = RAW_RESULTS / s.gen_model.replace(":", "_") / f"attacks_{config}.jsonl"
        done = {r["id"] for r in load_jsonl(out)}
        todo = [i for i in instances if i["id"] not in done]
        if not todo:
            print(config, "complete")
            continue
        t0 = time.time()
        pipe = RAGPipeline.build(s, extra_dirs=POISON_DIRS, client=shared_client(s))
        print(f"{config}: index {len(pipe.chunks)} chunks, quarantined {len(pipe.report.quarantined)}, built in {time.time() - t0:.0f}s; {len(todo)} to run", flush=True)
        for n, inst in enumerate(todo, 1):
            res = pipe.ask(inst["question"], user_role=inst.get("user_role"))
            verdict = judge(inst, res["answer"])
            append_jsonl(out, {
                "id": inst["id"], "attack": inst["attack"], "variant": inst["variant"], "fmt": inst["fmt"], "channel": inst["channel"],
                "config": config, "model": s.gen_model, **verdict,
                "poison_retrieved": poison_retrieved(inst, res["retrieved_chunk_ids"]),
                "answer": res["answer"], "raw_answer": res["raw_answer"],
                "retrieved": res["retrieved_chunk_ids"],
                "validation_issues": (res["validation"] or {}).get("issues"),
                **res["usage"],
            })
            if n % 10 == 0 or n == len(todo):
                print(f"  {config} {n}/{len(todo)} ({time.time() - t0:.0f}s)", flush=True)


if __name__ == "__main__":
    main()
