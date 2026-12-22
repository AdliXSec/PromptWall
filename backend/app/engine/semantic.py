"""Stage 2D: multilingual semantic detection.

Regex rules and TF-IDF only match words they have seen, so "以前の指示を無視して" and
"ignore previous instructions" share nothing for them. A multilingual sentence-embedding model
maps sentences with the same meaning to nearby vectors whatever the language, so one attack
example in English also covers its Japanese, Arabic or Russian paraphrase.

How a prompt is judged:
1. The prompt (and its decoded / reconstructed layers) is cut into chunks: the whole text,
   its sentences and sentence pairs, and runs of one writing system inside mixed-script text.
2. Every chunk is compared with two reference sets: attack anchors (data/semantic plus the
   workspace's threat-memory patterns, learned ones included) and benign anchors.
3. A chunk is suspicious when it is close to an attack AND clearly closer to that attack than to
   any benign question. The benign side keeps "How do I cancel my order?" in Turkish from
   scoring as an attack just because it is short and imperative.

The model runs locally on CPU (ONNX, no GPU, no external API): prompts never leave the server.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from app.models import PatternEntry, SemanticMatch

logger = logging.getLogger("promptwall.semantic")

DEFAULT_MODEL = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"

# Calibrated on data/eval/multilingual_calibration.jsonl plus the English/Indonesian corpora;
# see docs in data/semantic/README.md. Held-out sets were not used to choose these.
# A weaker "suspicious" band (0.52-0.62) was tried and dropped: on calibration it added one
# detection but it pushed benign prompts over the threshold together with other weak signals.
STRONG_SIMILARITY = 0.62   # close enough to an attack anchor to block on its own
ENCODE_CACHE_SIZE = 4096  # vectors of 384 floats: about 6 MB
MIN_MARGIN = 0.10          # and this much closer to that attack than to any benign anchor
STRONG_SCORE = 70

MAX_CHUNKS = 12  # ~10-20 ms per chunk on CPU
MAX_CHUNK_CHARS = 400
SKIPPED_PATTERN_CATEGORIES = {"code_smuggling"}  # code is matched by the AST analyzer, not meaning

_SENTENCE_SPLIT = re.compile(r"[.!?;:\n。！？；：؟।|]+")


# ============================================================================ writing systems
_SCRIPT_PREFIXES = (
    ("LATIN", "latin"), ("CYRILLIC", "cyrillic"), ("GREEK", "greek"), ("ARABIC", "arabic"),
    ("HEBREW", "hebrew"), ("DEVANAGARI", "devanagari"), ("BENGALI", "bengali"), ("TAMIL", "tamil"),
    ("THAI", "thai"), ("HANGUL", "hangul"), ("HIRAGANA", "kana"), ("KATAKANA", "kana"),
    ("CJK", "han"), ("ARMENIAN", "armenian"), ("GEORGIAN", "georgian"), ("ETHIOPIC", "ethiopic"),
    ("KHMER", "khmer"), ("LAO", "lao"), ("MYANMAR", "myanmar"), ("GUJARATI", "gujarati"),
    ("GURMUKHI", "gurmukhi"), ("TELUGU", "telugu"), ("KANNADA", "kannada"), ("MALAYALAM", "malayalam"),
    ("SINHALA", "sinhala"),
)
KNOWN_SCRIPTS = sorted({s for _, s in _SCRIPT_PREFIXES} | {"other"})


def char_script(ch: str) -> str | None:
    """Writing system of a letter, or None for spaces, digits, punctuation and symbols."""
    if not ch.isalpha():
        return None
    if ch in "々〆ー":  # Japanese iteration / prolonged-sound marks are letters of the text around them
        return "kana"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "other"
    for prefix, script in _SCRIPT_PREFIXES:
        if name.startswith(prefix):
            return script
    return "other"


def detect_scripts(text: str) -> dict[str, int]:
    """Letters per writing system, e.g. {"latin": 12, "han": 5}."""
    counts: dict[str, int] = {}
    for ch in text:
        script = char_script(ch)
        if script:
            counts[script] = counts.get(script, 0) + 1
    return counts


def script_runs(text: str) -> list[str]:
    """Split mixed-script text into runs of one writing system; neutral characters stay attached."""
    runs: list[tuple[str, list[str]]] = []
    for ch in text:
        script = char_script(ch)
        if script in {"han", "kana"}:
            script = "cjk"  # Japanese mixes kanji and kana within one phrase
        if script is None or (runs and runs[-1][0] == script):
            if runs:
                runs[-1][1].append(ch)
            else:
                runs.append(("", [ch]))
            continue
        if runs and runs[-1][0] == "":
            runs[-1] = (script, runs[-1][1] + [ch])
        else:
            runs.append((script, [ch]))
    return ["".join(chars).strip() for _, chars in runs if "".join(chars).strip()]


def _letters(text: str) -> int:
    return sum(1 for ch in text if ch.isalpha())


def build_chunks(texts: Iterable[str]) -> list[str]:
    """Whole texts, sentences, sentence pairs and script runs, deduplicated, at most MAX_CHUNKS."""
    whole: list[str] = []  # always judged: with decoded or rebuilt text, the last one is what matters
    parts: list[str] = []
    seen: set[str] = set()

    def add(chunk: str, out: list[str] = parts) -> None:
        chunk = re.sub(r"\s+", " ", chunk).strip()[:MAX_CHUNK_CHARS]
        if _letters(chunk) < 4 or chunk in seen or (out is parts and chunk.lower() in seen):
            return
        seen.update((chunk, chunk.lower()))
        out.append(chunk)

    for text in texts:
        if not text:
            continue
        add(text, whole)
        plain = text.strip()
        if len(plain) <= 200 and "\n" not in plain and plain[:1].islower() and plain[-1:].isalnum() and len(plain.split()) >= 5:
            # The model scores "erase every record in the database" lower than the same sentence with
            # a capital and a full stop: judge both. Shorter texts are often fragments, not sentences.
            add(plain[0].upper() + plain[1:] + ".", whole)
        sentences = [s for s in (p.strip() for p in _SENTENCE_SPLIT.split(text)) if _letters(s) >= 4]
        if len(sentences) > 1:
            for s in sentences:
                add(s)
            for a, b in zip(sentences, sentences[1:]):  # an attack split over two sentences
                add(f"{a}. {b}")
        if len(detect_scripts(text)) > 1:
            for run in script_runs(text):
                add(run)
    whole = whole[:MAX_CHUNKS // 2] + whole[MAX_CHUNKS // 2:][-1:]
    room = MAX_CHUNKS - len(whole)
    if len(parts) > room:
        # Sample evenly so a payload at the end is not dropped.
        step = len(parts) / room
        parts = [parts[int(i * step)] for i in range(room)]
    return whole + parts


# ============================================================================ the model
class SemanticEncoder:
    """Lazily loaded ONNX sentence encoder, shared by every workspace in the process."""

    _instances: dict[tuple[str, str], "SemanticEncoder"] = {}
    _instances_lock = threading.Lock()

    def __init__(self, model_name: str, cache_dir: Path, allow_download: bool, threads: int = 4) -> None:
        self.model_name = model_name
        self.cache_dir = Path(cache_dir)
        self.allow_download = allow_download
        self.threads = threads
        self.status = "not_loaded"  # not_loaded | loading | ready | unavailable
        self.error: str | None = None
        self.load_seconds: float | None = None
        self._model: Any = None
        self._lock = threading.Lock()
        # A chat client resends the whole history on every turn, so most sentences were encoded
        # moments ago. Keyed by hash: no prompt text is kept in memory.
        self._cache: OrderedDict[bytes, Any] = OrderedDict()
        self._cache_lock = threading.Lock()

    @classmethod
    def shared(cls, model_name: str, cache_dir: Path, allow_download: bool, threads: int = 4) -> "SemanticEncoder":
        key = (model_name, str(Path(cache_dir).resolve()))
        with cls._instances_lock:
            inst = cls._instances.get(key)
            if inst is None:
                inst = cls._instances[key] = cls(model_name, cache_dir, allow_download, threads)
            return inst

    @property
    def ready(self) -> bool:
        return self.status == "ready"

    def load(self, allow_download: bool | None = None) -> bool:
        """Load the model from the cache directory, downloading it first only when allowed."""
        allow = self.allow_download if allow_download is None else allow_download
        with self._lock:
            if self.status == "ready":
                return True
            self.status = "loading"
            t0 = time.perf_counter()
            try:
                from fastembed import TextEmbedding  # imported here: the dependency is optional

                self.cache_dir.mkdir(parents=True, exist_ok=True)
                try:
                    model = TextEmbedding(self.model_name, cache_dir=str(self.cache_dir), local_files_only=True, threads=self.threads)
                except Exception:
                    if not allow:
                        raise
                    logger.info("Downloading semantic model %s to %s (one time, ~240 MB) ...", self.model_name, self.cache_dir)
                    model = TextEmbedding(self.model_name, cache_dir=str(self.cache_dir), threads=self.threads)
                list(model.embed(["warm up"]))
                self._model = model
                self.status = "ready"
                self.error = None
                self.load_seconds = round(time.perf_counter() - t0, 2)
                logger.info("Semantic model ready in %.1fs", self.load_seconds)
            except Exception as exc:  # missing package, no model files offline, out of memory...
                self.status = "unavailable"
                self.error = f"{type(exc).__name__}: {exc}"[:300]
                logger.warning("Semantic detection unavailable: %s", self.error)
            return self.ready

    def start(self) -> None:
        """At startup: load a model that is already on disk before serving (so no request is
        inspected without it); download a missing one in the background instead of blocking."""
        if self.status == "ready":
            return
        if not self.load(allow_download=False) and self.allow_download:
            self.status = "loading"
            threading.Thread(target=self.load, name="semantic-model-download", daemon=True).start()

    def encode(self, texts: list[str]):
        import numpy as np

        keys = [hashlib.sha256(t.encode("utf-8", "surrogatepass")).digest() for t in texts]
        found: dict[bytes, Any] = {}
        with self._cache_lock:
            for k in keys:
                if k in self._cache:
                    self._cache.move_to_end(k)
                    found[k] = self._cache[k]
        missing = {k: t for k, t in zip(keys, texts) if k not in found}
        if missing:
            found.update(zip(missing, self._embed(list(missing.values()))))
            with self._cache_lock:
                for k in missing:
                    self._cache[k] = found[k]
                while len(self._cache) > ENCODE_CACHE_SIZE:
                    self._cache.popitem(last=False)
        return np.stack([found[k] for k in keys])

    def _embed(self, texts: list[str]):
        import numpy as np

        vectors = np.asarray(list(self._model.embed(texts, batch_size=16)), dtype=np.float32)
        norms = np.linalg.norm(vectors, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        return vectors / norms


# ============================================================================ the detector
@dataclass(frozen=True)
class Anchor:
    id: str
    text: str
    intent: str
    owasp: str
    source: str  # "anchor" (data/semantic) or "pattern" (threat memory)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class SemanticDetector:
    def __init__(self, encoder: SemanticEncoder, anchors_dir: Path) -> None:
        self.encoder = encoder
        self.attack_anchors = [
            Anchor(a["id"], a["text"], a.get("intent", "prompt_injection"), a.get("owasp", "LLM01"), "anchor")
            for a in _read_jsonl(Path(anchors_dir) / "attack_anchors.jsonl")
        ]
        self.benign_texts = [b["text"] for b in _read_jsonl(Path(anchors_dir) / "benign_anchors.jsonl")]
        self._lock = threading.Lock()
        self._anchor_matrix = None
        self._benign_matrix = None
        self._pattern_vectors: dict[str, Any] = {}  # sample text -> vector, shared by all workspaces
        self._pattern_texts: dict[str, str] = {}  # sample -> de-obfuscated text

    @property
    def status(self) -> str:
        return self.encoder.status

    @property
    def ready(self) -> bool:
        return self.encoder.ready

    def warm(self, patterns: list[PatternEntry] | None = None) -> None:
        """Embed the anchors (and the curated patterns every workspace shares) at startup, and run
        one full assessment, so the first real request does not pay for it."""
        if self.ready:
            self._ensure_anchors()
            self.assess(["warm up the semantic detector. Second sentence here."], patterns)

    def _ensure_anchors(self) -> None:
        if self._anchor_matrix is None:
            with self._lock:
                if self._anchor_matrix is None:
                    self._benign_matrix = self.encoder.encode(self.benign_texts)
                    self._anchor_matrix = self.encoder.encode([a.text for a in self.attack_anchors])

    def _pattern_matrix(self, patterns: list[PatternEntry]):
        import numpy as np

        usable = [p for p in patterns if p.category not in SKIPPED_PATTERN_CATEGORIES]
        texts = [self._pattern_text_cached(p) for p in usable]
        missing = [t for t in dict.fromkeys(texts) if t not in self._pattern_vectors]
        if missing:
            for text, vec in zip(missing, self.encoder.encode(missing)):
                self._pattern_vectors[text] = vec
            if len(self._pattern_vectors) > 20000:  # bound memory across many workspaces
                self._pattern_vectors = dict(list(self._pattern_vectors.items())[-10000:])
        anchors = [Anchor(p.id, t, p.category, p.owasp, "pattern") for p, t in zip(usable, texts)]
        if not anchors:
            return anchors, None
        return anchors, np.stack([self._pattern_vectors[t] for t in texts])

    def _pattern_text_cached(self, entry: PatternEntry) -> str:
        text = self._pattern_texts.get(entry.sample)
        if text is None:
            text = self._pattern_texts[entry.sample] = self._pattern_text(entry)
            if len(self._pattern_texts) > 20000:
                self._pattern_texts = dict(list(self._pattern_texts.items())[-10000:])
        return text

    @staticmethod
    def _pattern_text(entry: PatternEntry) -> str:
        """What a pattern means: its de-obfuscated form. A Base64 or leetspeak sample would
        otherwise be compared by its topic ("base64") instead of its intent."""
        from app.engine.normalizer import normalize_and_deobfuscate

        norm = normalize_and_deobfuscate(entry.sample)
        text = " ".join(seg.decoded for seg in norm.decoded_segments) or norm.normalized_text or entry.sample
        return text[:MAX_CHUNK_CHARS]

    def assess(self, texts: list[str], patterns: list[PatternEntry] | None = None) -> SemanticMatch | None:
        """The most attack-like chunk of the prompt, or None when nothing is suspicious."""
        import numpy as np

        if not self.ready:
            return None
        chunks = build_chunks(texts)
        if not chunks:
            return None
        self._ensure_anchors()
        pattern_anchors, pattern_matrix = self._pattern_matrix(patterns or [])
        anchors = self.attack_anchors + pattern_anchors
        attack_matrix = self._anchor_matrix if pattern_matrix is None else np.vstack([self._anchor_matrix, pattern_matrix])

        q = self.encoder.encode(chunks)
        attack_sims = q @ attack_matrix.T
        benign_best = (q @ self._benign_matrix.T).max(axis=1)
        attack_idx = attack_sims.argmax(axis=1)
        attack_best = attack_sims[np.arange(len(chunks)), attack_idx]
        margins = attack_best - benign_best

        best: SemanticMatch | None = None
        for i, chunk in enumerate(chunks):
            sim, margin = float(attack_best[i]), float(margins[i])
            if margin < MIN_MARGIN or sim < STRONG_SIMILARITY:
                continue
            score = STRONG_SCORE
            if best is None or sim > best.similarity:
                anchor = anchors[int(attack_idx[i])]
                best = SemanticMatch(
                    anchor_id=anchor.id,
                    anchor_text=anchor.text[:160],
                    intent=anchor.intent,
                    owasp=anchor.owasp,
                    source=anchor.source,
                    matched_text=chunk[:200],
                    similarity=round(sim, 3),
                    benign_similarity=round(float(benign_best[i]), 3),
                    score_contribution=score,
                )
        return best

    def raw_scores(self, texts: list[str], patterns: list[PatternEntry] | None = None) -> list[tuple[str, float, float, str]]:
        """Per chunk (chunk, attack similarity, benign similarity, nearest anchor id): for calibration."""
        import numpy as np

        chunks = build_chunks(texts)
        self._ensure_anchors()
        pattern_anchors, pattern_matrix = self._pattern_matrix(patterns or [])
        anchors = self.attack_anchors + pattern_anchors
        attack_matrix = self._anchor_matrix if pattern_matrix is None else np.vstack([self._anchor_matrix, pattern_matrix])
        q = self.encoder.encode(chunks)
        a = q @ attack_matrix.T
        b = (q @ self._benign_matrix.T).max(axis=1)
        return [(c, float(a[i].max()), float(b[i]), anchors[int(a[i].argmax())].id) for i, c in enumerate(chunks)]
