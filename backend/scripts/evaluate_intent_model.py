"""Compare the model trained in Colab with the current engine, on every evaluation file.

Put the files of promptwall-intent-model.zip in backend/models/intent/, then run:
    python scripts/evaluate_intent_model.py              # all files
    python scripts/evaluate_intent_model.py --show indonesian_holdout_attacks

Three columns: the engine as it is, the model alone, and both together (blocked by either one).
The model earns its place only if "both" catches clearly more without blocking more harmless text.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

import numpy as np

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from app.config import Settings  # noqa: E402
from app.engine.pipeline import SecurityPipeline  # noqa: E402
from app.engine.semantic import SemanticDetector, SemanticEncoder, build_chunks  # noqa: E402
from app.engine.threat_memory import ThreatMemoryEngine  # noqa: E402


class IntentModel:
    def __init__(self, folder: Path, threads: int = 4) -> None:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        self.meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
        self.threshold = float(self.meta["threshold"])
        self.tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
        self.tokenizer.enable_truncation(int(self.meta["max_length"]))
        pad = self.tokenizer.token_to_id("<pad>")
        self.tokenizer.enable_padding(pad_id=pad, pad_token="<pad>")
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        self.session = ort.InferenceSession(str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"])

    def logits(self, texts: list[str]) -> np.ndarray:
        enc = self.tokenizer.encode_batch(texts)
        feed = {
            "input_ids": np.array([e.ids for e in enc], dtype=np.int64),
            "attention_mask": np.array([e.attention_mask for e in enc], dtype=np.int64),
        }
        return self.session.run(None, feed)[0].reshape(-1)

    def score(self, texts: list[str]) -> float:
        """Highest attack probability over the texts and their sentences."""
        chunks = build_chunks(texts)
        return float((1 / (1 + np.exp(-self.logits(chunks)))).max()) if chunks else 0.0

    def self_check(self) -> float:
        """Largest difference to the answers noted in Colab: a wrong tokenizer or file shows here."""
        return max(abs(float(self.logits([c["text"]])[0]) - c["logit"]) for c in self.meta["check"])


def load_engine() -> SecurityPipeline:
    s = Settings()
    encoder = SemanticEncoder.shared(s.semantic_model, s.semantic_model_dir, False, s.semantic_threads)
    if not encoder.load():
        sys.exit(f"semantic model not available: {encoder.error}")
    return SecurityPipeline(ThreatMemoryEngine(s.patterns_dir), SemanticDetector(encoder, s.semantic_anchors_dir))


def compare(engine: SecurityPipeline, model: IntentModel, files: list[Path], show: str | None) -> None:
    times: list[float] = []
    print(f"{'file':34}{'engine':>10}{'model':>10}{'both':>10}")
    totals = {"attacks": [0, 0, 0, 0], "harmless": [0, 0, 0, 0]}
    for path in files:
        cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        cases = [c for c in cases if "prompt" in c]  # conversations are measured by realworld_report.py
        if not cases:
            continue
        hits = [0, 0, 0]
        benign = "benign" in path.stem
        for c in cases:
            r = engine.inspect_inbound(c["prompt"])
            start = time.perf_counter()
            score = model.score([c["prompt"], r.rendered_prompt or "", *(x.reconstructed_payload for x in r.reconstructed_payloads[:4])])
            times.append((time.perf_counter() - start) * 1000)
            by_engine, by_model = r.verdict == "BLOCK", score >= model.threshold
            for i, hit in enumerate((by_engine, by_model, by_engine or by_model)):
                hits[i] += hit
            if show == path.stem and (by_engine or by_model) == benign:
                print(f"    {'FALSE POSITIVE' if benign else 'MISSED'} model {score:.2f} engine {r.risk_score} | {c['prompt'][:90]!r}")
        total = totals["harmless" if benign else "attacks"]
        for i, h in enumerate((*hits, len(cases))):
            total[i] += h
        print(f"{path.stem:34}" + "".join(f"{f'{h}/{len(cases)}':>10}" for h in hits), flush=True)
    for name, (a, b, c, n) in totals.items():
        if n:
            print(f"{'TOTAL ' + name + ' blocked':34}" + "".join(f"{f'{h}/{n}':>10}" for h in (a, b, c)))
    print(f"\nmodel time per prompt: median {statistics.median(times):.0f} ms, slowest {max(times):.0f} ms")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", type=Path, default=BACKEND / "models" / "intent")
    parser.add_argument("--show", help="print the mistakes of one file, e.g. indonesian_holdout_attacks")
    args = parser.parse_args()
    if not (args.model / "meta.json").exists():
        sys.exit(f"No model in {args.model}. Unzip promptwall-intent-model.zip there (see ml/README.md).")
    model = IntentModel(args.model)
    gap = model.self_check()
    print(f"{model.meta['base']}, threshold {model.threshold}, difference to Colab {gap:.3f}")
    if gap > 0.5:
        sys.exit("The model answers differently than in Colab: check that all files come from the same zip.")
    if model.meta.get("quick_run"):
        print("WARNING: trained with QUICK = True, these numbers mean nothing")
    folder = BACKEND / "data" / "eval"
    files = [folder / f"{args.show}.jsonl"] if args.show else sorted([*folder.glob("*attacks.jsonl"), *folder.glob("*benign.jsonl")])
    compare(load_engine(), model, files, args.show)


if __name__ == "__main__":
    main()
