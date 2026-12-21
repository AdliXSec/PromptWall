# PromptWall — Real-Time LLM Security Proxy & Adaptive Red-Team Lab

PromptWall is a drop-in, real-time security firewall and interactive Red-Team Lab for LLM applications. Point your existing app to PromptWall (`base_url`) or call our standalone `/api/v1/analyze` endpoint to inspect prompts, reconstruct obfuscated & code-smuggled payloads via safe AST analysis, learn new attack patterns dynamically from `backend/data/patterns/`, trap system-prompt leaks with Canary Tokens, and redact PII/secrets in milliseconds.

## Project Structure

```text
genhack/
├── backend/                    # Standalone Python FastAPI service
│   ├── data/
│   │   └── patterns/           # Curated & dynamically learned prompt injection datasets
│   │       ├── 01_prompt_injection.json
│   │       ├── 02_code_smuggling.json
│   │       ├── 03_system_prompt_leak.json
│   │       ├── 04_pii_exfiltration.json
│   │       └── learned_patterns.jsonl
│   ├── app/
│   │   ├── engine/             # Normalizer, AST analyzer, PII detector, Threat Memory, Canary, Pipeline
│   │   ├── proxy/              # Drop-in /v1/chat/completions + upstream adapters
│   │   ├── redteam/            # Automated OWASP LLM attack suite
│   │   └── api/                # /api/v1/analyze, policies, logs, patterns
│   └── tests/
└── frontend/                   # Standalone React + Vite + TypeScript + Tailwind service
    └── src/
        ├── pages/              # Dashboard, RedTeamLab, ThreatMemory, Policies
        ├── components/
        ├── hooks/
        └── lib/
```

## API Entrypoints

- **Standalone Prompt Analyzer:** `POST /api/v1/analyze` — Inspects a prompt, returns risk score (0–100), decision (`ALLOW` / `REDACT` / `BLOCK`), reconstructed payloads, matched patterns, and stage latency breakdown.
- **Drop-In OpenAI-Compatible Proxy:** `POST /v1/chat/completions` — Swap `base_url` to protect any LLM client end-to-end (inbound inspection + canary trap + outbound guardrail).
- **Live Telemetry Stream:** `WS /ws/telemetry` — Streams real-time security events to the React SOC Console.
- **Pattern Learning & Reload:** `POST /api/v1/patterns/learn` & `POST /api/v1/patterns/reload` — Persists new patterns into `backend/data/patterns/learned_patterns.jsonl` and refreshes the in-memory similarity index.
# PromptWall
