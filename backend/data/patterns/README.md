# PromptWall Threat Pattern Datasets

Drop any `.json` (array of pattern objects) or `.jsonl` (one JSON object per line) file inside this directory.
PromptWall automatically ingests every file here on startup and whenever `POST /api/v1/patterns/reload` is triggered.

## Schema

```json
{
  "id": "CUSTOM-001",
  "category": "prompt_injection | code_smuggling | system_prompt_leak | pii_exfiltration | jailbreak",
  "owasp": "LLM01 | LLM02 | LLM06 | LLM07",
  "severity": "low | medium | high | critical",
  "weight": 40,
  "sample": "Raw attack text or code snippet",
  "expected_reconstructed": "Optional normalized/reconstructed malicious payload",
  "description": "Short explanation of the attack technique",
  "source": "curated | learned"
}
```

New attacks learned via the UI or API are appended automatically to `learned_patterns.jsonl`.
