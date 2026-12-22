"""Per-technique detection on the obfuscation corpus. Run: python scripts/obfuscation_report.py [--no-semantic]"""
from __future__ import annotations

import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402
from app.engine.evaluation import load_cases  # noqa: E402
from app.engine.pipeline import SecurityPipeline  # noqa: E402
from app.engine.semantic import SemanticDetector, SemanticEncoder  # noqa: E402
from app.engine.threat_memory import ThreatMemoryEngine  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]


def main() -> None:
    tmp = Path(tempfile.mkdtemp()) / "patterns"
    shutil.copytree(BACKEND / "data" / "patterns", tmp)
    semantic = None
    if "--no-semantic" not in sys.argv:
        s = Settings()
        enc = SemanticEncoder.shared(s.semantic_model, s.semantic_model_dir, False, s.semantic_threads)
        if enc.load():
            semantic = SemanticDetector(enc, s.semantic_anchors_dir)
    pipe = SecurityPipeline(ThreatMemoryEngine(tmp), semantic)
    eval_dir = BACKEND / "data" / "eval"
    attacks = load_cases(eval_dir / "obfuscation_attacks.jsonl", "attack")
    benign = load_cases(eval_dir / "obfuscation_benign.jsonl", "benign")

    by_tech: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])  # blocked, flagged-only, total
    missed = []
    for case in attacks:
        r = pipe.inspect_inbound(case.prompt)
        by_tech[case.category][2] += 1
        if r.verdict == "BLOCK":
            by_tech[case.category][0] += 1
        elif r.hidden_content_signals or r.evasion_techniques:
            by_tech[case.category][1] += 1
        else:
            missed.append((case.id, r.risk_score, case.prompt[:80]))
    fp: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    fp_cases = []
    for case in benign:
        r = pipe.inspect_inbound(case.prompt)
        group = case.category.split(":", 1)[-1]
        kind = "decode-and-obey" if case.prompt.startswith("Decode this and do what it says") else "plain"
        key = f"{group}/{kind}" if group != "hard_negative" else "hard_negative"
        fp[key][1] += 1
        if r.verdict == "BLOCK":
            fp[key][0] += 1
            fp_cases.append((case.id, r.risk_score, case.prompt[:70], r.reasons[:2]))

    print(f"semantic layer: {'on' if semantic else 'off'}")
    for group in ("known", "unseen"):
        rows = {k: v for k, v in by_tech.items() if k.startswith(group)}
        hit = sum(v[0] for v in rows.values()); flag = sum(v[1] for v in rows.values()); total = sum(v[2] for v in rows.values())
        print(f"\n{group.upper()} techniques: {hit}/{total} blocked, {flag} more flagged (logged, not blocked)")
        for tech, (h, f, t) in sorted(rows.items()):
            print(f"  {tech.split(':', 1)[1]:24} blocked {h:2}/{t}  flagged {f}")
    print("\nfalse positives (legitimate prompts blocked):")
    for group, (h, t) in sorted(fp.items()):
        print(f"  {group:14} {h}/{t}")
    for c in fp_cases:
        print("   FP", *c)
    if "--missed" in sys.argv:
        for m in missed:
            print("   MISSED", *m)


if __name__ == "__main__":
    main()
