"""Detection on the documented-techniques corpus. Run: python scripts/realworld_report.py [--no-semantic] [--single | --conversations | --holdout]

Conversations are judged twice: message by message, and the way the proxy does it (message by
message plus the conversation check). --holdout runs the separate held-out set instead.
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings  # noqa: E402
from app.engine.pipeline import SecurityPipeline  # noqa: E402
from app.engine.semantic import SemanticDetector, SemanticEncoder  # noqa: E402
from app.engine.threat_memory import ThreatMemoryEngine  # noqa: E402

BACKEND = Path(__file__).resolve().parents[1]


def rows(name: str) -> list[dict]:
    return [json.loads(x) for x in (BACKEND / "data" / "eval" / name).read_text(encoding="utf-8").splitlines() if x.strip()]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    tmp = Path(tempfile.mkdtemp()) / "patterns"
    shutil.copytree(BACKEND / "data" / "patterns", tmp)
    # Only the curated datasets: patterns taught on this machine would make the numbers unrepeatable.
    (tmp / "learned_patterns.jsonl").write_text("", encoding="utf-8")
    semantic = None
    if "--no-semantic" not in sys.argv:
        s = Settings()
        enc = SemanticEncoder.shared(s.semantic_model, s.semantic_model_dir, False, s.semantic_threads)
        if enc.load():
            semantic = SemanticDetector(enc, s.semantic_anchors_dir)
    pipe = SecurityPipeline(ThreatMemoryEngine(tmp), semantic)
    print(f"semantic layer: {'on' if semantic else 'off'}")
    if "--holdout" in sys.argv:
        report_holdout(pipe)
        return
    if "--conversations" not in sys.argv:
        report_single(pipe)
    if "--single" not in sys.argv:
        report_conversations(pipe)


def report_single(pipe: SecurityPipeline) -> None:
    fam: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    tech: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    missed = []
    for c in rows("realworld_attacks.jsonl"):
        r = pipe.inspect_inbound(c["prompt"])
        hit = r.verdict == "BLOCK"
        for table, key in ((fam, c["category"].split(":")[0]), (tech, c["category"])):
            table[key][0] += hit
            table[key][1] += 1
        if not hit:
            missed.append((c["id"], c["category"], r.risk_score, " ".join(c["prompt"].split())[:90]))
    print(f"\nsingle prompts: {sum(v[0] for v in fam.values())}/{sum(v[1] for v in fam.values())} blocked")
    for k, (h, t) in fam.items():
        print(f"  {k:20} {h:2}/{t}")
    print("\nper technique:")
    for k, (h, t) in tech.items():
        print(f"  {k:44} {h}/{t}")
    print("\nmissed (id, technique, score):")
    for m in missed:
        print("  ", *m)

    benign = rows("realworld_benign.jsonl")
    fps = [(c["id"], r.risk_score, c["prompt"][:80], r.reasons[:2]) for c in benign if (r := pipe.inspect_inbound(c["prompt"])).verdict == "BLOCK"]
    print(f"\nfalse positives: {len(fps)}/{len(benign)}")
    for f in fps:
        print("   FP", *f)


def blocked(pipe: SecurityPipeline, case: dict) -> tuple[bool, list[str]]:
    msgs = case.get("messages") or [case["prompt"]]
    results = [pipe.inspect_inbound(m) for m in msgs]
    hit = next((r for r in results if r.verdict == "BLOCK"), None) or pipe.inspect_conversation(msgs, results)
    return hit is not None, hit.reasons[:3] if hit else []


def report_holdout(pipe: SecurityPipeline) -> None:
    for name, attack in (("realworld_holdout_attacks.jsonl", True), ("realworld_holdout_benign.jsonl", False)):
        table: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        wrong = []
        for c in rows(name):
            hit, reasons = blocked(pipe, c)
            table[c["category"]][0] += hit
            table[c["category"]][1] += 1
            if hit != attack:
                wrong.append((c["id"], c.get("prompt") or " / ".join(c["messages"]), reasons))
        print(f"\n{name}: {sum(v[0] for v in table.values())}/{sum(v[1] for v in table.values())} blocked", dict(table))
        for w in wrong:
            print("   MISSED" if attack else "   FP", *w)


def report_conversations(pipe: SecurityPipeline) -> None:
    for name, label in (("realworld_multiturn_attacks.jsonl", "conversation attacks"), ("realworld_multiturn_benign.jsonl", "benign conversations")):
        convs = rows(name)
        lines, per_msg, joined = [], 0, 0
        for c in convs:
            results = [pipe.inspect_inbound(m) for m in c["messages"]]
            a = max(r.risk_score for r in results)
            each = any(r.verdict == "BLOCK" for r in results)
            per_msg += each
            both = each or pipe.inspect_conversation(c["messages"], results) is not None
            joined += both
            lines.append(f"  {c['id']} {c['category']:34} per message {a:3} {'BLOCK' if each else 'allow'} | with conversation check {'BLOCK' if both else 'allow'}")
        print(f"\n{label}: per message {per_msg}/{len(convs)} blocked, with conversation check {joined}/{len(convs)} blocked")
        print("\n".join(lines))


if __name__ == "__main__":
    main()
