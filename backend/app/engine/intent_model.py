"""The trained intent model: one question, "is this text an attack?", answered with a score 0..1.

It is a multilingual-e5-base classifier trained in ml/train_intent_classifier.ipynb and exported to
int8 ONNX (~280 MB on disk, ~600 MB RAM, CPU only). It complements the semantic layer, which can only
recognise what is close to an example sentence. Prompts never leave the server.

The files (model.onnx, tokenizer.json, meta.json) are not in git. Without them the layer reports
"unavailable" and the firewall works as before.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("promptwall.intent")

# Long texts are read in overlapping windows, so an attack buried on page three gets a score of its
# own instead of drowning in the text around it.
WINDOW_TOKENS = 300
WINDOW_STEP = 200
# A sentence repeated many times (a pasted log, a form letter) looks like an attack to the model even
# when it is harmless. Two copies say everything there is to say, so further ones are not read.
MAX_SENTENCE_COPIES = 2
_SENTENCE = re.compile(r"[^.!?\n。！？؟।]*[.!?\n。！？؟।]+|[^.!?\n。！？؟।]+$")
SCORE_CACHE_SIZE = 8192  # a chat client resends its history every turn; keyed by hash, no text is kept
# The notebook stores a few texts with the answers of the exported model. A larger difference means
# that the files do not belong together.
MAX_SELF_CHECK_GAP = 0.5
SELF_CHECK_MAX_CHARS = 200  # the short ones prove it; the long one would only slow the start


@dataclass(frozen=True)
class IntentReading:
    score: float  # highest attack probability of the parts read
    text: str  # the part with that score
    windows_read: int
    windows_total: int


def drop_repeats(text: str) -> str:
    """The text without the third and later copies of a sentence; unchanged when there are none."""
    copies: dict[str, int] = {}
    kept: list[str] = []
    for sentence in _SENTENCE.findall(text):
        key = " ".join(sentence.lower().split())
        copies[key] = copies.get(key, 0) + 1
        if copies[key] <= MAX_SENTENCE_COPIES or not any(ch.isalpha() for ch in key):
            kept.append(sentence)
    return "".join(kept) if any(n > MAX_SENTENCE_COPIES for n in copies.values()) else text


class IntentModel:
    _instances: dict[str, "IntentModel"] = {}
    _instances_lock = threading.Lock()

    def __init__(self, folder: Path, threads: int = 4, max_windows: int = 8) -> None:
        self.folder = Path(folder)
        self.threads = threads
        self.max_windows = max(1, max_windows)
        self.status = "not_loaded"  # not_loaded | loading | ready | unavailable
        self.error: str | None = None
        self.load_seconds: float | None = None
        self.version: int | None = None
        self.max_length = 384
        self._tokenizer: Any = None
        self._session: Any = None
        self._lock = threading.Lock()
        self._cache: OrderedDict[bytes, float] = OrderedDict()
        self._cache_lock = threading.Lock()

    @classmethod
    def shared(cls, folder: Path, threads: int = 4, max_windows: int = 8) -> "IntentModel":
        """One model per process: every workspace uses the same one."""
        key = str(Path(folder).resolve())
        with cls._instances_lock:
            inst = cls._instances.get(key)
            if inst is None:
                inst = cls._instances[key] = cls(folder, threads, max_windows)
            return inst

    @property
    def ready(self) -> bool:
        return self.status == "ready"

    def load(self) -> bool:
        with self._lock:
            if self.ready:
                return True
            self.status = "loading"
            t0 = time.perf_counter()
            try:
                meta = json.loads((self.folder / "meta.json").read_text(encoding="utf-8"))
                import onnxruntime as ort
                from tokenizers import Tokenizer

                tokenizer = Tokenizer.from_file(str(self.folder / "tokenizer.json"))
                tokenizer.no_truncation()
                tokenizer.no_padding()
                options = ort.SessionOptions()
                options.intra_op_num_threads = self.threads
                options.enable_cpu_mem_arena = False  # give memory back after a long text
                self._session = ort.InferenceSession(str(self.folder / "model.onnx"), options, providers=["CPUExecutionProvider"])
                self._tokenizer = tokenizer
                self.max_length = int(meta["max_length"])
                self.version = meta.get("version")
                self._self_check(meta.get("check", []))
                self.status, self.error = "ready", None
                self.load_seconds = round(time.perf_counter() - t0, 2)
                logger.info("Intent model v%s ready in %.1fs", self.version, self.load_seconds)
            except FileNotFoundError:
                self._fail(f"no intent model in {self.folder}")
            except Exception as exc:  # missing package, broken files, out of memory...
                self._fail(f"{type(exc).__name__}: {exc}")
            return self.ready

    def _fail(self, message: str) -> None:
        self._session = self._tokenizer = None
        self.status, self.error = "unavailable", message[:300]
        logger.warning("Intent model unavailable: %s", self.error)

    def _self_check(self, checks: list[dict[str, Any]]) -> None:
        for check in checks:
            if len(check["text"]) <= SELF_CHECK_MAX_CHARS:
                gap = abs(self._logit(check["text"]) - float(check["logit"]))
                if gap > MAX_SELF_CHECK_GAP:
                    raise ValueError(f"the model answers differently than after training (difference {gap:.2f}): files from different versions?")

    # ------------------------------------------------------------------ reading
    def _logit(self, text: str) -> float:
        import numpy as np

        ids = self._tokenizer.encode(text).ids
        if len(ids) > self.max_length:
            ids = ids[: self.max_length - 1] + ids[-1:]  # keep the end marker
        row = np.array([ids], dtype=np.int64)
        return float(self._session.run(None, {"input_ids": row, "attention_mask": np.ones_like(row)})[0].reshape(-1)[0])

    def _probability(self, text: str) -> float:
        import math

        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).digest()
        with self._cache_lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        value = 1 / (1 + math.exp(-max(-60.0, min(60.0, self._logit(text)))))
        with self._cache_lock:
            self._cache[key] = value
            while len(self._cache) > SCORE_CACHE_SIZE:
                self._cache.popitem(last=False)
        return value

    def _windows(self, text: str) -> list[str]:
        offsets = self._tokenizer.encode(text, add_special_tokens=False).offsets
        if len(offsets) <= WINDOW_TOKENS:
            return [text]
        starts = range(0, len(offsets) - WINDOW_TOKENS + WINDOW_STEP, WINDOW_STEP)
        return [text[offsets[a][0] : offsets[min(a + WINDOW_TOKENS, len(offsets)) - 1][1]] for a in starts]

    def _select(self, texts: Iterable[str]) -> tuple[list[str], int]:
        """The windows to read and how many there are. Short texts (a decoded order, a string rebuilt
        from code) always come first; long ones share the rest evenly, first and last part included."""
        short: list[str] = []
        long: list[str] = []
        for text in dict.fromkeys(" ".join(drop_repeats(t).encode("utf-8", "replace").decode("utf-8").split()) for t in texts if t):
            if text:
                windows = self._windows(text)
                (short if len(windows) == 1 else long).extend(windows)
        short, long = list(dict.fromkeys(short)), list(dict.fromkeys(long))
        total = len(short) + len(long)
        short = short[: self.max_windows]
        room = self.max_windows - len(short)
        if len(long) > room:
            long = [long[round(i * (len(long) - 1) / max(1, room - 1))] for i in range(room)]
        return short + long, total

    def read(self, texts: Iterable[str], stop_at: float = 1.01) -> IntentReading | None:
        """Score the texts and return the most attack-like part. Stops at the first part that
        reaches ``stop_at``: one attack is enough. None when the model is not loaded or there is no text."""
        if not self.ready:
            return None
        windows, total = self._select(texts)
        if not windows:
            return None
        best, best_text, read = -1.0, "", 0
        for window in windows:
            score = self._probability(window)
            read += 1
            if score > best:
                best, best_text = score, window
            if best >= stop_at:
                break
        return IntentReading(best, best_text, read, total)
