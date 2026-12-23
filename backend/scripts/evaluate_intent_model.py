"""What the trained intent model changes, measured through the real pipeline.

    python scripts/evaluate_intent_model.py                                  # every evaluation file
    python scripts/evaluate_intent_model.py --show service_holdout_attacks   # one file, with its mistakes
    python scripts/evaluate_intent_model.py --model models/intent --threshold 0.95

Each prompt is inspected twice: with the model switched off and with it on. The model earns its
place only if "with" catches clearly more without blocking more harmless text.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))

from app.config import Settings  # noqa: E402
from app.engine.intent_model import IntentModel  # noqa: E402
from app.engine.pipeline import SecurityPipeline  # noqa: E402
from app.engine.semantic import SemanticDetector, SemanticEncoder  # noqa: E402
from app.engine.threat_memory import ThreatMemoryEngine  # noqa: E402
from app.models import FirewallPolicy  # noqa: E402

WITHOUT, WITH = FirewallPolicy(enable_intent_model=False), FirewallPolicy()


def load_pipeline(model_dir: Path | None = None, threshold: float | None = None) -> SecurityPipeline:
    s = Settings()
    encoder = SemanticEncoder.shared(s.semantic_model, s.semantic_model_dir, False, s.semantic_threads)
    if not encoder.load():
        sys.exit(f"semantic model not available: {encoder.error}")
    intent = IntentModel(model_dir or s.intent_model_dir, s.intent_threads, s.intent_max_windows)
    if not intent.load():
        sys.exit(f"intent model not available: {intent.error} (see ml/README.md)")
    # The curated patterns only: what this machine learned would change the numbers.
    memory = ThreatMemoryEngine(s.patterns_dir)
    memory.patterns = [p for p in memory.patterns if p.source == "curated"]
    return SecurityPipeline(memory, SemanticDetector(encoder, s.semantic_anchors_dir), intent,
                            threshold or s.intent_threshold, s.intent_veto_below)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--model", type=Path, help="model folder (default: INTENT_MODEL_DIR)")
    parser.add_argument("--threshold", type=float, help="block from this score up (default: INTENT_THRESHOLD)")
    parser.add_argument("--show", help="one file, with its mistakes, e.g. indonesian_holdout_attacks")
    args = parser.parse_args()
    pipe = load_pipeline(args.model, args.threshold)
    print(f"model v{pipe.intent.version}, blocks from {pipe.intent_threshold}, overrules below {pipe.intent_veto_below}")

    folder = BACKEND / "data" / "eval"
    files = [folder / f"{args.show}.jsonl"] if args.show else sorted([*folder.glob("*attacks.jsonl"), *folder.glob("*benign.jsonl")])
    totals = {"attacks": [0, 0, 0], "harmless": [0, 0, 0]}
    times: list[float] = []
    print(f"{'blocked':34}{'without':>10}{'with':>10}")
    for path in files:
        cases = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        cases = [c for c in cases if "prompt" in c]  # conversations are measured by realworld_report.py
        if not cases:
            continue
        benign, before, after = "benign" in path.stem, 0, 0
        for c in cases:
            before += pipe.inspect_inbound(c["prompt"], WITHOUT).verdict == "BLOCK"
            start = time.perf_counter()
            r = pipe.inspect_inbound(c["prompt"], WITH)
            if r.intent_status == "ok":
                times.append((time.perf_counter() - start) * 1000)
            after += r.verdict == "BLOCK"
            if args.show and (r.verdict == "BLOCK") == benign:
                score = f"{r.intent_assessment.score:.2f}" if r.intent_assessment else "-"
                print(f"    {'FALSE POSITIVE' if benign else 'MISSED'} model {score} risk {r.risk_score} | {c['prompt'][:90]!r}")
        for i, n in enumerate((before, after, len(cases))):
            totals["harmless" if benign else "attacks"][i] += n
        print(f"{path.stem:34}{f'{before}/{len(cases)}':>10}{f'{after}/{len(cases)}':>10}", flush=True)
    for name, (before, after, n) in totals.items():
        if n:
            print(f"{'TOTAL ' + name:34}{f'{before}/{n}':>10}{f'{after}/{n}':>10}")
    if times:
        print(f"\ntime added by the model per prompt it read: median {statistics.median(times):.0f} ms, slowest {max(times):.0f} ms")


if __name__ == "__main__":
    main()
