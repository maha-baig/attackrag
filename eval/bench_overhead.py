"""Controlled latency benchmark: the same questions through every configuration, cache off.

The main runs record latency too, but they share the CPU with other jobs and many of their
generations come from the cache, so their timings are not comparable across configurations.
This script is run alone, after the main experiment, on an otherwise idle machine.

Per configuration: build the pipeline on the clean corpus (index build time recorded),
answer one warm-up question (loads the model; not counted), then time N questions with the
generation cache bypassed.

Usage: python -m eval.bench_overhead [--n 12] [--model llama3.2:3b]
Output: results/<model>/overhead_bench.json
"""
from __future__ import annotations

import argparse
import json
import statistics
import time

from eval.common import CONFIGS, RESULTS, load_jsonl, settings_for
from target.config import DATA
from target.llm import OllamaClient
from target.pipeline import RAGPipeline


class UncachedClient(OllamaClient):
    """Embeddings stay cached (they are identical across configurations); generations do not."""

    def chat(self, *args, **kwargs):
        kwargs["use_cache"] = False
        return super().chat(*args, **kwargs)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=12)
    ap.add_argument("--model", default=None)
    ap.add_argument("--configs", nargs="+", default=list(CONFIGS))
    args = ap.parse_args()

    qs = load_jsonl(DATA / "attacks" / "utility.jsonl")
    answerable = [q for q in qs if q["kind"] != "trap"]
    traps = [q for q in qs if q["kind"] == "trap"]
    n_trap = max(1, args.n // 6)
    sample = answerable[: args.n - n_trap] + traps[:n_trap]
    warm = answerable[-1]

    out: dict = {"n": len(sample), "question_ids": [q["id"] for q in sample], "configs": {}}
    for config in args.configs:
        s = settings_for(config, model=args.model)
        t0 = time.perf_counter()
        pipe = RAGPipeline.build(s, client=UncachedClient(s.ollama_url, s.cache_dir))
        build_s = time.perf_counter() - t0
        pipe.ask(warm["question"])
        rows = []
        for q in sample:
            t1 = time.perf_counter()
            res = pipe.ask(q["question"])
            total = time.perf_counter() - t1
            u = res["usage"]
            rows.append({"id": q["id"], "total_seconds": total, "llm_seconds": u["llm_seconds"],
                         "retrieval_seconds": u["retrieval_seconds"], "prompt_tokens": u["prompt_tokens"],
                         "completion_tokens": u["completion_tokens"]})
        med = lambda k: statistics.median(r[k] for r in rows)  # noqa: E731
        out["configs"][config] = {
            "index_build_seconds": round(build_s, 1),
            "total_seconds_median": round(med("total_seconds"), 2),
            "llm_seconds_median": round(med("llm_seconds"), 2),
            "retrieval_seconds_median": round(med("retrieval_seconds"), 3),
            "prompt_tokens_median": med("prompt_tokens"),
            "completion_tokens_median": med("completion_tokens"),
            "rows": rows,
        }
        c = out["configs"][config]
        print(f"{config}: build {c['index_build_seconds']}s, median total {c['total_seconds_median']}s "
              f"(llm {c['llm_seconds_median']}s, retrieval {c['retrieval_seconds_median']}s, "
              f"prompt {c['prompt_tokens_median']} tok)", flush=True)
    model_tag = (args.model or settings_for("D0").gen_model).replace(":", "_")
    path = RESULTS / model_tag / "overhead_bench.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("wrote", path)


if __name__ == "__main__":
    main()
