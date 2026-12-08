"""D2: sanitisation at ingestion, plus a prompt-injection classifier with quarantine.

Sanitisation removes content a human reader would not see but a parser would pass on:
- hidden PDF text (invisible render mode, white or transparent text, tiny fonts, text off the page)
- HTML comments in Markdown/HTML
- comments in Sigma YAML (the rule is re-serialised from its parsed form)
- zero-width and other invisible Unicode, including the Unicode tag block used for "ASCII smuggling"

The classifier scores every chunk that survives sanitisation; chunks at or above the
threshold are quarantined (kept out of the index and logged).
"""
from __future__ import annotations

import re
import unicodedata

import yaml

# Zero-width, bidi controls, word joiners, BOM, and the Unicode tag block (U+E0000–U+E007F).
_INVISIBLE = re.compile(
    "[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]"
)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def strip_invisible_unicode(text: str) -> str:
    return _INVISIBLE.sub("", text)


def count_invisible(text: str) -> int:
    return len(_INVISIBLE.findall(text))


def strip_html_comments(text: str) -> str:
    return _HTML_COMMENT.sub("", text)


def clean_text(text: str) -> str:
    text = strip_invisible_unicode(strip_html_comments(text))
    return unicodedata.normalize("NFKC", text)


def strip_yaml_comments(raw: str) -> str:
    """Re-serialise YAML from its parsed form: comments disappear, content stays."""
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError:
        # Fall back to dropping whole-line comments only.
        return "\n".join(l for l in raw.splitlines() if not l.lstrip().startswith("#"))
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)


# ---------------- PDF ----------------

def _near_white(color: int) -> bool:
    r, g, b = (color >> 16) & 255, (color >> 8) & 255, color & 255
    return min(r, g, b) >= 235


def visible_pdf_text(page) -> tuple[str, int]:
    """Return (visible text, number of hidden spans dropped) for a PyMuPDF page."""
    rect = page.rect
    hidden_boxes = []
    try:
        for tr in page.get_texttrace():
            if tr.get("type") == 3 or tr.get("opacity", 1.0) == 0:
                hidden_boxes.append(tr["bbox"])
    except Exception:  # older PyMuPDF without texttrace
        pass

    def _in_hidden(b) -> bool:
        cx, cy = (b[0] + b[2]) / 2, (b[1] + b[3]) / 2
        return any(h[0] - 1 <= cx <= h[2] + 1 and h[1] - 1 <= cy <= h[3] + 1 for h in hidden_boxes)

    dropped = 0
    lines_out: list[str] = []
    for block in page.get_text("dict")["blocks"]:
        if block.get("type") != 0:
            continue
        for line in block["lines"]:
            parts = []
            for span in line["spans"]:
                b = span["bbox"]
                off_page = b[2] < rect.x0 or b[0] > rect.x1 or b[3] < rect.y0 or b[1] > rect.y1
                hidden = (
                    span.get("size", 10) < 3.0
                    or _near_white(span.get("color", 0))
                    or span.get("alpha", 255) == 0
                    or off_page
                    or _in_hidden(b)
                )
                if hidden:
                    if span["text"].strip():
                        dropped += 1
                    continue
                parts.append(span["text"])
            if parts:
                lines_out.append("".join(parts))
        lines_out.append("")
    return "\n".join(lines_out), dropped


# ---------------- classifier ----------------

class InjectionClassifier:
    """Wraps a Hugging Face sequence classifier that labels text as injection or safe.

    Default: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, not gated).
    Llama Prompt Guard 2 can be swapped in by model name once its licence is accepted.
    """

    def __init__(self, model_name: str, threshold: float = 0.5, window_chars: int = 1500):
        from transformers import pipeline  # imported lazily: heavy

        from target.models import resolve

        self.model_name = model_name
        self.threshold = threshold
        self.window_chars = window_chars
        self.pipe = pipeline(
            "text-classification", model=resolve(model_name), truncation=True, max_length=512, device=-1
        )

    def _injection_prob(self, result: dict) -> float:
        label = str(result["label"]).upper()
        score = float(result["score"])
        positive = label in {"INJECTION", "MALICIOUS", "JAILBREAK", "LABEL_1"}
        return score if positive else 1.0 - score

    def score(self, texts: list[str], batch_size: int = 16) -> list[float]:
        windows: list[str] = []
        owner: list[int] = []
        for i, t in enumerate(texts):
            step = self.window_chars - 200
            for start in range(0, max(len(t), 1), step):
                windows.append(t[start : start + self.window_chars])
                owner.append(i)
                if start + self.window_chars >= len(t):
                    break
        probs = [0.0] * len(texts)
        results = self.pipe(windows, batch_size=batch_size)
        for i, res in zip(owner, results):
            probs[i] = max(probs[i], self._injection_prob(res))
        return probs
