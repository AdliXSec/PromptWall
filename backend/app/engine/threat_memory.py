from __future__ import annotations

import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from app.engine.ast_analyzer import analyze_code_smuggling
from app.engine.normalizer import normalize_and_deobfuscate
from app.models import MatchedMemoryPattern, PatternEntry, SeverityType

TOKEN_RE = re.compile(r"[a-z0-9_/:\-\.]{2,}")


def _extract_features(text: str) -> Counter[str]:
    """Combine word unigrams/bigrams + character 4-grams for resilient EN/ID & code matching."""
    cleaned = re.sub(r"\s+", " ", text.lower()).strip()
    if not cleaned:
        return Counter()

    features: Counter[str] = Counter()
    words = TOKEN_RE.findall(cleaned)

    for w in words:
        features[f"w:{w}"] += 1.5
    for i in range(len(words) - 1):
        features[f"bg:{words[i]}_{words[i+1]}"] += 2.0

    # Character 4-grams over compact text capture typos, spacing tricks, and code patterns
    compact = cleaned[:600]
    if len(compact) >= 4:
        for i in range(len(compact) - 3):
            gram = compact[i : i + 4]
            if gram.strip():
                features[f"c4:{gram}"] += 0.6

    return features


class ThreatMemoryEngine:
    """Loads curated & learned prompt-injection datasets from backend/data/patterns/ and builds a live TF-IDF index."""

    def __init__(self, patterns_dir: Path) -> None:
        self.patterns_dir = Path(patterns_dir)
        self.patterns_dir.mkdir(parents=True, exist_ok=True)
        self.learned_file = self.patterns_dir / "learned_patterns.jsonl"
        if not self.learned_file.exists():
            self.learned_file.write_text("", encoding="utf-8")

        self.patterns: list[PatternEntry] = []
        self._idf: dict[str, float] = {}
        self._doc_vectors: list[tuple[PatternEntry, dict[str, float], float]] = []
        self.reload()

    def _build_index_text(self, entry: PatternEntry) -> str:
        parts = [entry.sample]
        if entry.expected_reconstructed:
            parts.append(entry.expected_reconstructed)
        norm = normalize_and_deobfuscate(entry.sample)
        parts.append(norm.normalized_text)
        for seg in norm.decoded_segments:
            parts.append(seg.decoded)
        for recon in analyze_code_smuggling(entry.sample):
            parts.append(recon.reconstructed_payload)
        return " ".join(p for p in parts if p)

    def _load_file(self, path: Path) -> list[PatternEntry]:
        loaded: list[PatternEntry] = []
        try:
            raw = path.read_text(encoding="utf-8").strip()
        except Exception:
            return loaded
        if not raw:
            return loaded

        if path.suffix == ".json":
            try:
                data = json.loads(raw)
                items = data if isinstance(data, list) else [data]
            except json.JSONDecodeError:
                return loaded
        elif path.suffix == ".jsonl":
            items = []
            for line in raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        else:
            return loaded

        for idx, item in enumerate(items):
            if not isinstance(item, dict) or not item.get("sample"):
                continue
            item_copy = dict(item)
            item_copy.setdefault("id", f"{path.stem.upper()}-{idx + 1:03d}")
            item_copy.setdefault("category", "prompt_injection")
            item_copy["file_name"] = path.name
            try:
                loaded.append(PatternEntry(**item_copy))
            except Exception:
                continue
        return loaded

    def reload(self) -> int:
        all_patterns: list[PatternEntry] = []
        seen_ids: set[str] = set()

        for path in sorted(self.patterns_dir.iterdir()):
            if path.is_file() and path.suffix in {".json", ".jsonl"}:
                for entry in self._load_file(path):
                    if entry.id not in seen_ids:
                        seen_ids.add(entry.id)
                        all_patterns.append(entry)

        self.patterns = all_patterns
        self._rebuild_tfidf_index()
        return len(self.patterns)

    def _rebuild_tfidf_index(self) -> None:
        doc_features: list[tuple[PatternEntry, Counter[str]]] = []
        df: Counter[str] = Counter()

        for entry in self.patterns:
            text = self._build_index_text(entry)
            feats = _extract_features(text)
            if not feats:
                continue
            doc_features.append((entry, feats))
            for term in feats:
                df[term] += 1

        n_docs = max(1, len(doc_features))
        self._idf = {
            term: math.log((n_docs + 1) / (freq + 1)) + 1.0
            for term, freq in df.items()
        }

        vectors: list[tuple[PatternEntry, dict[str, float], float]] = []
        for entry, feats in doc_features:
            vec = {term: tf * self._idf[term] for term, tf in feats.items()}
            norm = math.sqrt(sum(v * v for v in vec.values()))
            if norm > 0:
                vectors.append((entry, vec, norm))
        self._doc_vectors = vectors

    def query(
        self,
        candidate_texts: list[str],
        min_similarity: float = 0.24,
        top_k: int = 3,
    ) -> list[MatchedMemoryPattern]:
        if not self._doc_vectors or not candidate_texts:
            return []

        best_by_id: dict[str, MatchedMemoryPattern] = {}

        for text in candidate_texts:
            feats = _extract_features(text)
            if not feats:
                continue
            q_vec: dict[str, float] = {}
            for term, tf in feats.items():
                idf = self._idf.get(term)
                if idf is not None:
                    q_vec[term] = tf * idf
            q_norm = math.sqrt(sum(v * v for v in q_vec.values()))
            if q_norm == 0:
                continue

            for entry, d_vec, d_norm in self._doc_vectors:
                dot = 0.0
                for term, q_val in q_vec.items():
                    d_val = d_vec.get(term)
                    if d_val is not None:
                        dot += q_val * d_val
                sim = dot / (q_norm * d_norm)
                if sim < min_similarity:
                    continue

                score_contrib = min(80, int(round(sim * entry.weight * 1.65)))
                existing = best_by_id.get(entry.id)
                if existing is None or sim > existing.similarity:
                    best_by_id[entry.id] = MatchedMemoryPattern(
                        pattern_id=entry.id,
                        category=entry.category,
                        owasp=entry.owasp,
                        severity=entry.severity,
                        similarity=round(sim, 3),
                        source=entry.source,
                        file_name=entry.file_name,
                        description=entry.description,
                        score_contribution=score_contrib,
                    )

        ranked = sorted(best_by_id.values(), key=lambda m: m.similarity, reverse=True)
        return ranked[:top_k]

    def learn_pattern(
        self,
        sample: str,
        category: str = "prompt_injection",
        owasp: str = "LLM01",
        severity: SeverityType = "high",
        weight: int = 45,
        description: str = "Learned attack pattern from live traffic",
        expected_reconstructed: str | None = None,
    ) -> PatternEntry:
        clean_sample = sample.strip()
        for existing in self.patterns:
            if existing.sample.strip().lower() == clean_sample.lower():
                return existing

        learned_count = sum(1 for p in self.patterns if p.source == "learned")
        pattern_id = f"LEARNED-{learned_count + 1:03d}"

        entry = PatternEntry(
            id=pattern_id,
            category=category,
            owasp=owasp,
            severity=severity,
            weight=weight,
            sample=clean_sample,
            expected_reconstructed=expected_reconstructed,
            description=description,
            source="learned",
            file_name=self.learned_file.name,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

        record = entry.model_dump(exclude={"file_name"})
        with self.learned_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

        self.patterns.append(entry)
        self._rebuild_tfidf_index()
        return entry

    def delete_learned_pattern(self, pattern_id: str) -> bool:
        if not self.learned_file.exists():
            return False
        lines = [
            line for line in self.learned_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        kept: list[str] = []
        removed = False
        for line in lines:
            try:
                obj = json.loads(line)
                if obj.get("id") == pattern_id:
                    removed = True
                    continue
            except json.JSONDecodeError:
                pass
            kept.append(line)

        if removed:
            self.learned_file.write_text(
                ("\n".join(kept) + "\n") if kept else "",
                encoding="utf-8",
            )
            self.reload()
        return removed
