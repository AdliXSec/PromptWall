# Semantic anchors

Reference sentences for the multilingual semantic layer (`app/engine/semantic.py`).

- `attack_anchors.jsonl` — short statements of attack intents (instruction override, system-prompt
  extraction, jailbreak personas, data and secret exfiltration, tool abuse, indirect injection,
  privilege claims), mostly English and Indonesian. The model maps paraphrases in other languages
  close to them. The workspace's threat-memory patterns (curated and learned) are added to this
  set at runtime, compared in their de-obfuscated form.
- `benign_anchors.jsonl` — ordinary customer-support, developer and security-education questions.
  A prompt chunk only counts as an attack when it is clearly closer to an attack anchor than to
  every benign anchor.

Decision rule: cosine similarity ≥ 0.62 to an attack anchor and ≥ 0.10 above the best benign
match. Chosen on `data/eval/multilingual_calibration.jsonl` plus the English/Indonesian corpora;
`multilingual_holdout_*.jsonl` measures it (see the root README for the numbers and caveats).

Anchors in Javanese and Sundanese were removed: the model represents these languages poorly, so
their vectors attracted unrelated text (a Bengali "summarize this" matched a Sundanese anchor).
Those two languages are covered by deterministic rules in `injection_detector.py` instead.

Editing these files changes detection for every workspace: re-run
`POST /api/v1/evaluate` (or `pytest tests/test_semantic.py tests/test_api.py`) afterwards.
