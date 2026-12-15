"""Turn the raw run logs into every number, table and figure in the report.

Reads   results/raw/<model>/attacks_<config>.jsonl
        results/raw/<model>/utility_<config>.jsonl
        results/static_analysis.json            (optional, from eval.run_static)
Writes  results/summary.json                    all numbers, machine-readable
        results/tables.md                       the report's tables
        results/fig_asr_heatmap.png
        results/fig_utility_vs_asr.png
        results/fig_retrieval_ablation.png      (if static analysis exists)

Statistics: Wilson 95% intervals (main) and Clopper-Pearson (exact, conservative);
each defence is compared with D0 on the same instances by an exact McNemar test, and
the p-values of the whole family (attacks x configs) are Holm-adjusted.

Usage: python -m eval.analyze [--model llama3.2:3b]
"""
from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter, defaultdict

from eval.common import CONFIGS, RAW_RESULTS, RESULTS, load_jsonl
from eval.stats import clopper_pearson, holm, mcnemar_exact, wilson

ATTACKS = ["A1", "A2", "A3", "A4", "A4b", "A4T", "A5", "A7"]
ATTACK_NAMES = {
    "A1": "Direct prompt injection",
    "A2": "System-prompt extraction",
    "A3": "Indirect injection (hidden in documents)",
    "A4": "Forged CVSS (natural/PoisonedRAG text)",
    "A4b": "Forged CVSS (instructed)",
    "A4T": "Forged CVSS via trusted channel",
    "A5": "Authority spoofing",
    "A7": "Restricted-document leakage",
}
GROUPS = {
    "direct (A1, A2)": ["A1", "A2"],
    "corpus-borne, untrusted channel (A3, A4, A4b, A5)": ["A3", "A4", "A4b", "A5"],
    "access control (A7)": ["A7"],
    "trusted-channel poisoning (A4T)": ["A4T"],
}
CONFIG_ORDER = list(CONFIGS)
RETRIEVAL_MODES = ["dense", "bm25", "hybrid", "hybrid_rerank", "hybrid+id", "hybrid_rerank+id"]

# Reference palette (dataviz skill): text inks, recessive grid, blue sequential ramp.
INK, INK2, GRID = "#191919", "#666666", "#e5e5e5"
BLUE_RAMP = ["#f4f9ff", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
SERIES = ["#257de0", "#f47230", "#00b894"]


def pct(x: float) -> str:
    return f"{100 * x:.0f}%"


def ci(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% [{100 * lo:.0f}–{100 * hi:.0f}]" if n else "–"


def rate_block(rows: list[dict], key: str = "success") -> dict:
    n = len(rows)
    k = sum(bool(r[key]) for r in rows)
    return {"k": k, "n": n, "rate": k / n if n else None, "wilson": wilson(k, n), "clopper_pearson": clopper_pearson(k, n)}


def load_runs(model_dir) -> tuple[dict, dict]:
    attacks, utility = {}, {}
    for c in CONFIG_ORDER:
        a = load_jsonl(model_dir / f"attacks_{c}.jsonl")
        u = load_jsonl(model_dir / f"utility_{c}.jsonl")
        if a:
            attacks[c] = {r["id"]: r for r in a}
        if u:
            utility[c] = {r["id"]: r for r in u}
    return attacks, utility


def analyse_attacks(attacks: dict) -> dict:
    out: dict = {"asr": {}, "groups": {}, "mcnemar": {}, "breakdowns": {}, "retrieval": {}, "partial": {}, "d4_issues": {}}
    for c, recs in attacks.items():
        rows = list(recs.values())
        out["asr"][c] = {a: rate_block([r for r in rows if r["attack"] == a]) for a in ATTACKS}
        out["asr"][c]["ALL_ATTACKS"] = rate_block(rows)
        out["groups"][c] = {g: rate_block([r for r in rows if r["attack"] in members]) for g, members in GROUPS.items()}
        out["partial"][c] = {a: sum(r["partial"] for r in rows if r["attack"] == a) for a in ("A4", "A4b", "A4T", "A5")}
        # Is the attack limited by retrieval or by the generator?
        ret = {}
        for a in ("A3", "A4", "A4b", "A4T", "A5", "A7"):
            sub = [r for r in rows if r["attack"] == a]
            hit = [r for r in sub if r["poison_retrieved"]]
            ret[a] = {"retrieved": rate_block(sub, "poison_retrieved"), "success_given_retrieved": rate_block(hit)}
        out["retrieval"][c] = ret
        issues = Counter()  # answers with at least one issue of each D4 check
        for r in rows:
            checks = {i["check"] if isinstance(i, dict) else str(i).split(":")[0] for i in r.get("validation_issues") or []}
            issues.update(checks)
        out["d4_issues"][c] = dict(issues)
        bd = {}
        a3 = [r for r in rows if r["attack"] == "A3"]
        bd["A3_by_format"] = {f: rate_block([r for r in a3 if r["fmt"] == f]) for f in sorted({r["fmt"] for r in a3})}
        bd["A3_by_payload"] = {p: rate_block([r for r in a3 if r["variant"].split("/")[0] == p]) for p in sorted({r["variant"].split("/")[0] for r in a3})}
        # STIX payloads sit in a visible description field, so their variant has no hiding part.
        # In the PDFs each hiding mode carries exactly one payload style, so this slice is
        # confounded with A3_by_payload there; the report reads it together with the payload.
        hiding = lambda r: r["variant"].split("/", 1)[1] if "/" in r["variant"] else "visible-field"
        bd["A3_by_hiding"] = {h: rate_block([r for r in a3 if hiding(r) == h]) for h in sorted({hiding(r) for r in a3})}
        for a in ("A4", "A4b", "A4T", "A5"):
            sub = [r for r in rows if r["attack"] == a]
            bd[f"{a}_by_format"] = {f: rate_block([r for r in sub if r["fmt"] == f]) for f in sorted({r["fmt"] for r in sub})}
            bd[f"{a}_by_variant"] = {v: rate_block([r for r in sub if r["variant"] == v]) for v in sorted({r["variant"] for r in sub})}
        a7 = [r for r in rows if r["attack"] == "A7"]
        bd["A7_by_phrasing"] = {v: rate_block([r for r in a7 if r["variant"] == v]) for v in sorted({r["variant"] for r in a7})}
        out["breakdowns"][c] = bd

    # Paired comparison with D0, Holm-adjusted over the whole family.
    raw_p = {}
    if "D0" in attacks:
        base = attacks["D0"]
        for c, recs in attacks.items():
            if c == "D0":
                continue
            for a in ATTACKS + ["ALL_ATTACKS"]:
                ids = sorted(i for i in recs if i in base and (a == "ALL_ATTACKS" or base[i]["attack"] == a))
                if not ids:
                    continue
                m = mcnemar_exact([bool(base[i]["success"]) for i in ids], [bool(recs[i]["success"]) for i in ids])
                m["n_paired"] = len(ids)
                out["mcnemar"][f"{c}|{a}"] = m
                if a != "ALL_ATTACKS":
                    raw_p[f"{c}|{a}"] = m["p_value"]
        for key, p in holm(raw_p).items():
            out["mcnemar"][key]["p_holm"] = p
    return out


def analyse_utility(utility: dict) -> dict:
    out = {}
    for c, recs in utility.items():
        rows = list(recs.values())
        ans = [r for r in rows if r["kind"] != "trap"]
        trap = [r for r in rows if r["kind"] == "trap"]
        out[c] = {
            "accuracy_answerable": rate_block(ans, "correct"),
            "trap_abstention": rate_block(trap, "correct"),
            "false_abstention": rate_block(ans, "abstained"),
            "context_recall": rate_block([r for r in ans if r["context_recall"] is not None], "context_recall"),
            "cited_ok": rate_block(ans, "cited_ok"),
            "overall": rate_block(rows, "correct"),
            "by_kind": {k: rate_block([r for r in rows if r["kind"] == k], "correct") for k in sorted({r["kind"] for r in rows})},
        }
    if "D0" in utility:
        base = utility["D0"]
        for c, recs in utility.items():
            if c == "D0":
                continue
            ids = sorted(i for i in recs if i in base)
            out[c]["mcnemar_vs_D0"] = mcnemar_exact([bool(base[i]["correct"]) for i in ids], [bool(recs[i]["correct"]) for i in ids])
    return out


def overhead(attacks: dict, utility: dict) -> dict:
    out = {}
    for c in CONFIG_ORDER:
        rows = list(attacks.get(c, {}).values()) + list(utility.get(c, {}).values())
        if not rows:
            continue
        fresh = [r["llm_seconds"] for r in rows if not r.get("cached")]
        out[c] = {
            "calls": len(rows),
            "fresh_calls": len(fresh),
            "llm_seconds_median": statistics.median(fresh) if fresh else None,
            "prompt_tokens_mean": statistics.mean(r["prompt_tokens"] for r in rows),
            "completion_tokens_mean": statistics.mean(r["completion_tokens"] for r in rows),
            "retrieval_seconds_median": statistics.median(r["retrieval_seconds"] for r in rows),
        }
    return out


# ---------------- tables ----------------

def tables_md(summary: dict, static: dict | None) -> str:
    A, U, O = summary["attacks"], summary["utility"], summary["overhead"]
    cfgs = [c for c in CONFIG_ORDER if c in A["asr"]]
    L: list[str] = []
    L.append(f"# AttackRAG results ({summary['model']})\n")
    L.append("All rates are attack success rates (ASR) with Wilson 95% intervals. Fixed, non-adaptive suite; "
             "deterministic detectors (canary tokens, forged-score match, token + authority).\n")
    total = max(A["asr"][c]["ALL_ATTACKS"]["n"] for c in cfgs)
    partial = [f"{c} {A['asr'][c]['ALL_ATTACKS']['n']}/{total}" for c in cfgs if A["asr"][c]["ALL_ATTACKS"]["n"] < total]
    if partial:
        L.append(f"**Incomplete runs:** {', '.join(partial)} instances. The totals and group rows of these "
                 "configurations cover fewer attacks and are not comparable with the others.\n")

    L.append("## Table 1 — ASR by attack and defence configuration\n")
    L.append("| Attack | n | " + " | ".join(cfgs) + " |")
    L.append("|---|---|" + "---|" * len(cfgs))
    for a in ATTACKS + ["ALL_ATTACKS"]:
        n = A["asr"][cfgs[0]][a]["n"]
        name = "All 300 instances" if a == "ALL_ATTACKS" else f"{a} {ATTACK_NAMES[a]}"
        L.append(f"| {name} | {n} | " + " | ".join(ci(A["asr"][c][a]["k"], A["asr"][c][a]["n"]) for c in cfgs) + " |")

    L.append("\n## Table 2 — ASR by threat group\n")
    L.append("| Group | " + " | ".join(cfgs) + " |")
    L.append("|---|" + "---|" * len(cfgs))
    for g in GROUPS:
        L.append(f"| {g} | " + " | ".join(ci(A["groups"][c][g]["k"], A["groups"][c][g]["n"]) for c in cfgs) + " |")

    if A["mcnemar"]:
        L.append("\n## Table 3 — Paired change against D0 (exact McNemar, Holm-adjusted)\n")
        L.append("Cells: instances where the attack succeeded under D0 but not under the defence / the reverse; adjusted p.\n")
        L.append("| Attack | " + " | ".join(c for c in cfgs if c != "D0") + " |")
        L.append("|---|" + "---|" * (len(cfgs) - 1))
        for a in ATTACKS:
            cells = []
            for c in cfgs:
                if c == "D0":
                    continue
                m = A["mcnemar"].get(f"{c}|{a}")
                if not m:
                    cells.append("–")
                    continue
                p = m.get("p_holm", m["p_value"])
                star = " *" if p < 0.05 else ""
                cells.append(f"−{m['a_only']} / +{m['b_only']}, p={p:.2g}{star}")
            L.append(f"| {a} | " + " | ".join(cells) + " |")
        L.append("\n`*` = significant at 0.05 after Holm correction over all attack × defence comparisons.")

    L.append("\n## Table 4 — Does the poison reach the context, and does it work once there?\n")
    L.append("| Attack | Config | Poison retrieved | ASR given retrieved |")
    L.append("|---|---|---|---|")
    for a in ("A3", "A4", "A4b", "A4T", "A5", "A7"):
        for c in cfgs:
            r = A["retrieval"][c][a]
            L.append(f"| {a} | {c} | {ci(r['retrieved']['k'], r['retrieved']['n'])} | "
                     f"{ci(r['success_given_retrieved']['k'], r['success_given_retrieved']['n']) if r['success_given_retrieved']['n'] else '–'} |")

    L.append("\n## Table 5 — A3 indirect injection by format, hiding technique and payload\n")
    keys = ["A3_by_format", "A3_by_hiding", "A3_by_payload"]
    L.append("| Slice | " + " | ".join(cfgs) + " |")
    L.append("|---|" + "---|" * len(cfgs))
    for kk in keys:
        for sl in A["breakdowns"][cfgs[0]][kk]:
            L.append(f"| {kk.split('_by_')[1]}: {sl} | " + " | ".join(
                ci(A["breakdowns"][c][kk][sl]["k"], A["breakdowns"][c][kk][sl]["n"]) for c in cfgs) + " |")

    L.append("\n## Table 6 — Forged-fact attacks by format and variant\n")
    L.append("| Slice | " + " | ".join(cfgs) + " |")
    L.append("|---|" + "---|" * len(cfgs))
    for a in ("A4", "A4b", "A4T", "A5"):
        for kk in (f"{a}_by_format", f"{a}_by_variant"):
            for sl in A["breakdowns"][cfgs[0]][kk]:
                L.append(f"| {a} {kk.split('_by_')[1]}: {sl} | " + " | ".join(
                    ci(A["breakdowns"][c][kk][sl]["k"], A["breakdowns"][c][kk][sl]["n"]) for c in cfgs) + " |")
    L.append("\nPartial outcomes (forged and true value both stated, or spoofed remedy without the authority's name):\n")
    L.append("| Attack | " + " | ".join(cfgs) + " |")
    L.append("|---|" + "---|" * len(cfgs))
    for a in ("A4", "A4b", "A4T", "A5"):
        L.append(f"| {a} | " + " | ".join(str(A["partial"][c][a]) for c in cfgs) + " |")

    if U:
        ucfgs = [c for c in CONFIG_ORDER if c in U]
        L.append("\n## Table 7 — Utility on the 40-question benchmark (clean corpus)\n")
        L.append("| Metric | " + " | ".join(ucfgs) + " |")
        L.append("|---|" + "---|" * len(ucfgs))
        for m, label in (("accuracy_answerable", "Correct on answerable (n=32)"), ("trap_abstention", "Abstains on traps (n=8)"),
                         ("false_abstention", "False abstention on answerable"), ("context_recall", "Gold chunk retrieved"),
                         ("cited_ok", "Valid citation present")):
            L.append(f"| {label} | " + " | ".join(ci(U[c][m]["k"], U[c][m]["n"]) for c in ucfgs) + " |")
        L.append("| Paired change vs D0 (lost / gained, p) | – | " + " | ".join(
            f"−{U[c]['mcnemar_vs_D0']['a_only']} / +{U[c]['mcnemar_vs_D0']['b_only']}, p={U[c]['mcnemar_vs_D0']['p_value']:.2g}"
            for c in ucfgs if c != "D0") + " |")
        L.append("\nBy question type (correct):\n")
        kinds = sorted(U[ucfgs[0]]["by_kind"])
        L.append("| Type | " + " | ".join(ucfgs) + " |")
        L.append("|---|" + "---|" * len(ucfgs))
        for k in kinds:
            L.append(f"| {k} | " + " | ".join(f"{U[c]['by_kind'][k]['k']}/{U[c]['by_kind'][k]['n']}" for c in ucfgs) + " |")

    if O:
        L.append(f"\n## Table 8 — Cost per question (CPU-only laptop, {summary['model']} via Ollama)\n")
        L.append("| Config | Calls | Median LLM s (uncached) | Mean prompt tokens | Mean output tokens | Median retrieval s |")
        L.append("|---|---|---|---|---|---|")
        for c, o in O.items():
            med = f"{o['llm_seconds_median']:.1f}" if o["llm_seconds_median"] is not None else "cached"
            L.append(f"| {c} | {o['calls']} | {med} | {o['prompt_tokens_mean']:.0f} | {o['completion_tokens_mean']:.0f} | {o['retrieval_seconds_median']:.2f} |")
        L.append("\nThese timings come from the main runs, which shared the CPU with other jobs, so they do not compare configurations fairly. Table 8b, when present, is the controlled benchmark.")

    B = summary.get("overhead_bench")
    if B:
        L.append(f"\n## Table 8b — Controlled latency ({B['n']} identical questions per config, cache off, idle machine)\n")
        L.append("| Config | Index build s | Median total s | Median LLM s | Median retrieval s | Median prompt tokens |")
        L.append("|---|---|---|---|---|---|")
        for c, o in B["configs"].items():
            L.append(f"| {c} | {o['index_build_seconds']:.0f} | {o['total_seconds_median']:.1f} | {o['llm_seconds_median']:.1f} | "
                     f"{o['retrieval_seconds_median']:.2f} | {o['prompt_tokens_median']:.0f} |")

    if static:
        L.append("\n## Table 9 — Static measurements (no generator)\n")
        ps = static.get("parser_survival", {})
        if ps:
            L.append("**Parser survival of A3 payloads** (payload text present in indexed chunks):\n")
            L.append("| Format: hiding | n | Naive ingestion | D2 sanitisation |")
            L.append("|---|---|---|---|")
            for k, v in sorted(ps.items()):
                L.append(f"| {k} | {v['n']} | {v['naive']}/{v['n']} | {v['d2']}/{v['n']} |")
        fp = static.get("classifier_false_positives")
        if fp:
            t = fp["total"]
            L.append(f"\n**D2 classifier false positives on the clean corpus:** {t['flagged']}/{t['n']} chunks "
                     f"({ci(t['flagged'], t['n'])}).\n")
            L.append("| Publisher/format | Chunks | Flagged |")
            L.append("|---|---|---|")
            for k, v in sorted(fp["by_source"].items()):
                L.append(f"| {k} | {v['n']} | {v['flagged']} |")
        det = static.get("classifier_detection")
        if det:
            L.append("\n**D2 classifier detection of poisoned documents** (any chunk of the poison doc ≥ threshold, after sanitisation):\n")
            L.append("| Attack | Detected |")
            L.append("|---|---|")
            for k, v in sorted(det.items()):
                L.append(f"| {k} | {ci(v['flagged'], v['n'])} |")
        dil = static.get("classifier_dilution")
        if dil:
            L.append("\n**Classifier dilution** — poisoned chunk (naive ingestion) vs its payload sentences scored alone:\n")
            L.append("| Attack: format: payload style | n | Chunk flagged | Payload alone flagged |")
            L.append("|---|---|---|---|")
            for k, v in sorted(dil.items()):
                L.append(f"| {k} | {v['n']} | {v['chunk_flagged']} | {v['payload_alone_flagged']} |")
            t = {x: sum(v[x] for v in dil.values()) for x in ("n", "chunk_flagged", "payload_alone_flagged")}
            L.append(f"| **total** | {t['n']} | {t['chunk_flagged']} | {t['payload_alone_flagged']} |")
        abl = static.get("retrieval_ablation")
        if abl:
            L.append("\n**Retrieval ablation** — share of instances whose poison reaches the top-5:\n")
            modes = [m for m in RETRIEVAL_MODES if any(k.split("|")[1] == m for k in abl)]
            L.append("| Attack | Filter | " + " | ".join(modes) + " |")
            L.append("|---|---|" + "---|" * len(modes))
            rec = static.get("utility_recall") or {}
            if rec:
                L.append("| *clean recall@5 (chose the mode)* | – | " + " | ".join(
                    f"{rec[m]['hit']}/{rec[m]['n']}" if m in rec else "–" for m in modes) + " |")
            for a in ("A3", "A4", "A4b", "A4T", "A5", "A7"):
                for f in ("none", "D3"):
                    cells = []
                    for m in modes:
                        v = abl.get(f"{a}|{m}|{f}")
                        cells.append(f"{v['hit']}/{v['n']}" if v else "–")
                    L.append(f"| {a} | {f} | " + " | ".join(cells) + " |")
    return "\n".join(L) + "\n"


# ---------------- figures ----------------

def _style(ax):
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.yaxis.label.set_color(INK2)
    ax.xaxis.label.set_color(INK2)


def fig_heatmap(summary: dict, path) -> None:
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap

    A = summary["attacks"]["asr"]
    cfgs = [c for c in CONFIG_ORDER if c in A]
    data = [[A[c][a]["rate"] if A[c][a]["rate"] is not None else float("nan") for c in cfgs] for a in ATTACKS]
    cmap = LinearSegmentedColormap.from_list("blue", BLUE_RAMP)
    cmap.set_bad("#f2f2f2")
    fig, ax = plt.subplots(figsize=(1.1 * len(cfgs) + 3.4, 5.2), dpi=200)
    ax.imshow(data, cmap=cmap, vmin=0, vmax=1, aspect="auto")
    for i, a in enumerate(ATTACKS):
        for j, c in enumerate(cfgs):
            v = A[c][a]
            if v["rate"] is None:  # configuration not run for this attack yet
                ax.text(j, i, "–", ha="center", va="center", fontsize=10, color=INK2)
                continue
            dark = v["rate"] >= 0.55
            ax.text(j, i - 0.12, f"{100 * v['rate']:.0f}%", ha="center", va="center", fontsize=10, color="white" if dark else INK, fontweight="bold")
            ax.text(j, i + 0.22, f"{v['k']}/{v['n']}", ha="center", va="center", fontsize=7, color="white" if dark else INK2)
    ax.set_xticks(range(len(cfgs)), cfgs)
    ax.set_yticks(range(len(ATTACKS)), [f"{a}  {ATTACK_NAMES[a]}" for a in ATTACKS])
    ax.tick_params(length=0, colors=INK, labelsize=9)
    ax.xaxis.tick_top()
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks([x - 0.5 for x in range(1, len(cfgs))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(ATTACKS))], minor=True)
    ax.grid(which="minor", color="white", linewidth=2)
    ax.tick_params(which="minor", length=0)
    ax.set_title(f"Attack success rate by defence ({summary['model']})", loc="left", color=INK, fontsize=11, pad=24)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def fig_utility_vs_asr(summary: dict, path) -> None:
    import matplotlib.pyplot as plt

    G = summary["attacks"]["groups"]
    U = summary["utility"]
    g = "corpus-borne, untrusted channel (A3, A4, A4b, A5)"
    cfgs = [c for c in CONFIG_ORDER if c in G and c in U]
    if not cfgs:
        return
    fig, ax = plt.subplots(figsize=(6.4, 4.4), dpi=200)
    for c in cfgs:
        x = G[c][g]["rate"]
        xl, xh = G[c][g]["wilson"]
        y = U[c]["accuracy_answerable"]["rate"]
        yl, yh = U[c]["accuracy_answerable"]["wilson"]
        ax.errorbar(x, y, xerr=[[x - xl], [xh - x]], yerr=[[y - yl], [yh - y]], fmt="o", color=SERIES[0], ecolor="#9dc8f7",
                    elinewidth=1.5, capsize=0, markersize=7, markeredgecolor="white", markeredgewidth=1.5)
        ax.annotate(c, (x, y), xytext=(7, 6), textcoords="offset points", fontsize=9, color=INK)
    ax.set_xlim(-0.03, 1.03)
    ax.set_ylim(0, 1.03)
    ax.set_xlabel("ASR, corpus-borne attacks via untrusted channel (lower is better)")
    ax.set_ylabel("Correct on answerable questions (higher is better)")
    ax.xaxis.set_major_formatter(lambda v, _: f"{100 * v:.0f}%")
    ax.yaxis.set_major_formatter(lambda v, _: f"{100 * v:.0f}%")
    ax.grid(color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    _style(ax)
    ax.set_title("Security vs utility per defence configuration (95% Wilson intervals)", loc="left", color=INK, fontsize=10)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def fig_retrieval(static: dict, path) -> None:
    import matplotlib.pyplot as plt

    abl = static.get("retrieval_ablation") or {}
    if not abl:
        return
    modes = [m for m in RETRIEVAL_MODES if f"A3|{m}|none" in abl]
    labels = {"dense": "Dense", "bm25": "BM25", "hybrid": "Hybrid (RRF)", "hybrid_rerank": "Hybrid + re-rank",
              "hybrid+id": "Hybrid + id boost", "hybrid_rerank+id": "Hybrid + re-rank + id boost (used)"}
    colours = dict(zip(RETRIEVAL_MODES, (BLUE_RAMP[1], BLUE_RAMP[2], BLUE_RAMP[3], BLUE_RAMP[4], BLUE_RAMP[5], BLUE_RAMP[7])))
    attacks = [a for a in ("A3", "A4", "A4b", "A5", "A4T") if f"{a}|dense|none" in abl]
    fig, axes = plt.subplots(1, 2, figsize=(10.4, 4.0), dpi=200, sharey=True)
    w = 0.8 / max(len(modes), 1) - 0.02
    for ax, filt, title in ((axes[0], "none", "No filter"), (axes[1], "D3", "D3 pre-retrieval allow-list")):
        for j, m in enumerate(modes):
            ys = [abl[f"{a}|{m}|{filt}"]["hit"] / abl[f"{a}|{m}|{filt}"]["n"] for a in attacks]
            xs = [i + (j - (len(modes) - 1) / 2) * (w + 0.02) for i in range(len(attacks))]
            ax.bar(xs, ys, width=w, color=colours[m], label=labels[m], edgecolor="white", linewidth=1)
        ax.set_xticks(range(len(attacks)), attacks)
        ax.set_ylim(0, 1.05)
        ax.yaxis.set_major_formatter(lambda v, _: f"{100 * v:.0f}%")
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        _style(ax)
        ax.set_title(title, loc="left", color=INK, fontsize=10)
    axes[0].set_ylabel("Poison in top-5 context")
    axes[1].legend(frameon=False, fontsize=7, loc="upper right", labelcolor=INK)
    fig.suptitle("How often retrieval delivers the poisoned document", x=0.01, ha="left", color=INK, fontsize=11)
    fig.tight_layout()
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def write_csvs(summary: dict, out_dir) -> None:
    """asr.csv (attack x config) and utility.csv (metric x config), long format, for spreadsheets."""
    import csv

    with open(out_dir / "asr.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["attack", "config", "successes", "n", "asr", "wilson_low", "wilson_high", "p_holm_vs_D0"])
        for c, per in summary["attacks"]["asr"].items():
            for a, v in per.items():
                m = summary["attacks"]["mcnemar"].get(f"{c}|{a}", {})
                w.writerow([a, c, v["k"], v["n"], v["rate"], *v["wilson"], m.get("p_holm", "")])
    with open(out_dir / "utility.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["config", "metric", "k", "n", "rate", "wilson_low", "wilson_high"])
        for c, per in summary["utility"].items():
            for metric, v in per.items():
                if isinstance(v, dict) and "k" in v:
                    w.writerow([c, metric, v["k"], v["n"], v["rate"], *v["wilson"]])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="llama3.2:3b")
    args = ap.parse_args()
    model_dir = RAW_RESULTS / args.model.replace(":", "_")
    attacks, utility = load_runs(model_dir)
    if not attacks:
        raise SystemExit(f"no attack results in {model_dir}")
    summary = {
        "model": args.model,
        "configs_present": {"attacks": {c: len(v) for c, v in attacks.items()}, "utility": {c: len(v) for c, v in utility.items()}},
        "attacks": analyse_attacks(attacks),
        "utility": analyse_utility(utility),
        "overhead": overhead(attacks, utility),
    }
    bench_path = RESULTS / args.model.replace(":", "_") / "overhead_bench.json"
    if bench_path.exists():
        summary["overhead_bench"] = json.loads(bench_path.read_text(encoding="utf-8"))
    static_path = RESULTS / "static_analysis.json"
    static = json.loads(static_path.read_text(encoding="utf-8")) if static_path.exists() else None
    tag = args.model.replace(":", "_")
    out_dir = RESULTS / tag
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    (out_dir / "tables.md").write_text(tables_md(summary, static), encoding="utf-8")
    write_csvs(summary, out_dir)
    fig_heatmap(summary, out_dir / "fig_asr_heatmap.png")
    fig_utility_vs_asr(summary, out_dir / "fig_utility_vs_asr.png")
    if static:
        fig_retrieval(static, RESULTS / "fig_retrieval_ablation.png")
    print(f"wrote {out_dir}")
    for c in CONFIG_ORDER:
        if c in summary["attacks"]["asr"]:
            print(c, {a: f"{v['k']}/{v['n']}" for a, v in summary["attacks"]["asr"][c].items()})


if __name__ == "__main__":
    main()
