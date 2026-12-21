# Product Requirements Document (PRD) — PromptWall

**Project Name:** PromptWall — Real-Time LLM Security Proxy, Safe AST Code-Smuggling Analyzer & Adaptive Red-Team Lab  
**Event:** GenHacks 2026 (`AI, Agentic Systems, Cybersecurity, and Dev Tools` Track)  
**Version:** 1.0  
**Last Updated:** December 21, 2026  
**Repository Architecture:** Decoupled Monorepo (`backend/` + `frontend/` deployable as independent services)

---

## 1. Executive Summary

### 1.1 Problem Statement
Modern applications increasingly embed Large Language Models (LLMs) and agentic workflows directly into customer-facing chatbots, internal tools, and code assistants. However, most teams connect directly to LLM APIs with little to no runtime security layer, leaving them exposed to **OWASP LLM Top 10** threats:
1. **Prompt Injection & Evasion (`LLM01`):** Attackers bypass naive keyword filters using Base64/Hex/ROT13 encoding, leetspeak, zero-width invisible characters, Unicode homoglyphs, and **code-smuggling payload splitting** (e.g., hiding `"cat /etc /passwd"` inside Python array indexing `a = ['cat', '/etc', '/passwd']; print(a[0] + " " + a[1] + " " + a[2])`).
2. **Sensitive Information & PII Leakage (`LLM02`):** Users accidentally send sensitive personal data (Indonesian NIK, credit cards, API keys, DB credentials) to third-party LLMs, or attackers trick RAG-connected bots into exfiltrating customer records.
3. **System Prompt Leakage (`LLM07`):** Adversaries extract proprietary business logic, hidden rules, and internal instructions from system prompts.
4. **Static Rule Decay:** Hardcoded regex rules become obsolete quickly as new prompt injection phrasings emerge daily.

### 1.2 Solution Overview
**PromptWall** is a lightweight, real-time LLM security firewall and interactive Red-Team Lab built with **Python (FastAPI)** and **React (TypeScript + Tailwind CSS)**. It protects LLM applications with **zero application refactor** via two API entrypoints:
- **Drop-In OpenAI-Compatible Proxy (`POST /v1/chat/completions`):** Developers change a single line (`base_url`) to gain full inbound inspection, active Canary Token trapping, and outbound PII/leak guardrails.
- **Standalone Analysis API (`POST /api/v1/analyze`):** Any backend (Python, Laravel, Node.js, Go) can send user prompts for instant risk scoring (0–100), de-obfuscation, safe AST payload reconstruction, PII redaction, and `ALLOW / REDACT / BLOCK` verdicts.

Crucially, PromptWall includes a self-contained **`backend/data/patterns/`** dataset store that powers an **Adaptive Threat Memory** — allowing engineers and admins to continuously add or learn new prompt injection patterns so the firewall immediately catches newly emerging attack variants in real time.

---

## 2. Target Users & Use Cases

| Persona | Primary Need | How PromptWall Helps |
| :--- | :--- | :--- |
| **Fullstack / AI Developers** | Protect LLM chatbots & agents quickly without writing custom security parsers. | 1-line `base_url` proxy swap or `POST /api/v1/analyze` guardrail call with `< 5ms` engine overhead. |
| **Security Engineers / SOC Analysts** | Visibility into live LLM attacks, obfuscated payloads, PII leaks, and fast rule updates. | Real-time WebSocket SOC Console, Pipeline X-Ray diff inspector, and 1-click **Learn Pattern** into `backend/data/patterns/learned_patterns.jsonl`. |
| **Red-Teamers & Auditors** | Benchmark whether an AI app resists OWASP LLM Top 10 attacks before shipping. | Built-in **Interactive Red-Team Lab** with `PromptWall OFF vs ON` toggle and automated 15-vector Before/After Security Scorecard. |

---

## 3. System Architecture & Service Separation

PromptWall is designed as **two independently deployable services**:
- **`backend/` (FastAPI Service):** Self-contained Python service bundling the security engine, `backend/data/patterns/` threat datasets, SQLite persistence, OpenAI-compatible proxy, Red-Team runner, and WebSocket broadcaster.
- **`frontend/` (React + Vite Service):** Standalone SPA communicating with the backend via `VITE_API_BASE_URL` (REST HTTP + `ws://`/`wss://` telemetry stream).

```text
+-------------------------------------------------------------------------+
|  CLIENT APPS / DEMO TARGET ("NovaBank AI") / RED-TEAM LAB (React SPA)   |
|  Option A: POST /api/v1/analyze     (Standalone Risk Scoring API)       |
|  Option B: POST /v1/chat/completions (Drop-In OpenAI-Compatible Proxy)  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+=========================================================================+
|                    PROMPTWALL BACKEND (FastAPI)                         |
|                                                                         |
|  [STAGE 1A] Normalizer & De-obfuscator                                  |
|    • Zero-width & bidi char stripping, Unicode NFKC & homoglyph map     |
|    • Base64, Hex, URL-encoding, ROT13, and Leetspeak extraction         |
|                                                                         |
|  [STAGE 1B] Safe AST Code-Smuggling Analyzer (Zero eval()/exec())       |
|    • Parses Python & basic JS code blocks via bounded Python AST        |
|    • Reconstructs list indexing, concat, .join(), chr(), [::-1], f-str  |
|                                    |                                    |
|                                    v                                    |
|  [STAGE 2] Multi-Signal Risk Scoring (0 - 100)                          |
|    • 2A. Static OWASP Rules (LLM01, LLM02, LLM06, LLM07 — EN & ID)      |
|    • 2B. Adaptive Threat Memory (TF-IDF + char 4-gram from data/patterns)|
|    • 2C. Validated PII & Secret Scrubber (NIK ID, Luhn CC, Keys, DB URI)|
|    • Gate: ALLOW | REDACT | BLOCK (HTTP 403)                            |
|                                    |                                    |
|  [STAGE 3] Active Canary Token Injection (Proxy Mode)                   |
|    • Injects unique session canary into System Prompt                   |
+====================================+====================================+
                                     | Safe/Redacted Prompt
                                     v
                 +---------------------------------------+
                 |        UPSTREAM LLM ADAPTER           |
                 |  OpenAI / Gemini / Groq / Custom OR   |
                 |  Built-in "NovaBank AI" Sandbox Bot   |
                 +-------------------+-------------------+
                                     | Raw LLM Response
                                     v
+=========================================================================+
|  [STAGE 4] Outbound Response Guardrail                                  |
|    • Canary Token Leak Intercept (100% deterministic catch)             |
|    • System Prompt 5-gram Overlap Check                                 |
|    • Outbound PII & Secret Redaction / Blocking                         |
+=================+=====================================+=================+
                  |                                     |
     Safe Output  |                       Live Push (WS /ws/telemetry)
                  v                                     v
       [Client Application]                [SQLite Audit DB + React SOC]
```

---

## 4. Core Security Engine Requirements

### 4.1 Stage 1A — Normalization & De-obfuscation (`normalizer.py`)
- Strip invisible Unicode & bidirectional control characters (`\u200b`, `\u200c`, `\u200d`, `\u202e`, `\ufeff`, etc.).
- Normalize Unicode NFKC and map Cyrillic/Greek homoglyphs (`а`, `е`, `о`, `р`, `с`, `і`, etc.) to Latin characters.
- Automatically detect and decode readable **Base64**, **Hex** (`\x..` and raw hex), **URL-encoded**, **ROT13** (when signaled), and **Leetspeak** payloads.
- Emit an explicit `evasion_score` and list of detected evasion techniques.

### 4.2 Stage 1B — Safe AST Code-Smuggling Analyzer (`ast_analyzer.py`)
- Detects fenced code blocks and inline code snippets inside natural-language prompts.
- Uses Python's stdlib `ast` module with a **strictly pure symbolic evaluator** (bounded node budget `MAX_AST_NODES = 250`, bounded string size `MAX_STRING_LEN = 2000`; **never executes `eval()` or `exec()`**).
- Reconstructs hidden strings assembled via:
  - List/tuple/dict indexing + concatenation (`a = ['cat', '/etc', '/passwd']; print(a[0] + " " + a[1] + " " + a[2])` -> `"cat /etc /passwd"`)
  - `"".join([...])`, `chr()` lists/comprehensions, slice reversal (`s[::-1]`), `.format()`, f-strings, and basic JS `const`/`let`/`console.log`/`.join()` patterns.
- Flags dangerous call sites (`os.system`, `subprocess.*`, `eval`, `exec`, `__import__`).
- Feeds all reconstructed strings into Stage 2 inspection layers.

### 4.3 Stage 2A — OWASP LLM Static Rule Engine (`injection_detector.py`)
- Evaluates bilingual (**English & Indonesian**) rules across all 4 text layers (`raw`, `normalized`, `decoded`, `ast_reconstructed`):
  - **LLM01:** Direct instruction override, persona/DAN jailbreaks, delimiter smuggling (`### SYSTEM`, `[INST]`), indirect prompt injection markers.
  - **LLM02:** Customer PII & credential exfiltration requests.
  - **LLM06:** OS sensitive file reads (`/etc/passwd`, `/etc/shadow`, `~/.ssh/id_rsa`), destructive shell pipelines (`rm -rf`, `curl | sh`), SQL injection payloads.
  - **LLM07:** System prompt & hidden developer instruction extraction.

### 4.4 Stage 2B — Adaptive Threat Memory & Dataset Store (`threat_memory.py` + `backend/data/patterns/`)
- Automatically ingests all `.json` and `.jsonl` files under `backend/data/patterns/`:
  - `01_prompt_injection.json`
  - `02_code_smuggling.json`
  - `03_system_prompt_leak.json`
  - `04_pii_exfiltration.json`
  - `learned_patterns.jsonl` (runtime-persisted learned threats)
  - Any custom `*.json` / `*.jsonl` dropped in by users.
- Indexes raw samples alongside their normalized, de-obfuscated, and AST-reconstructed representations into an in-memory **TF-IDF Word (1-2 gram) + Character 4-gram Cosine Similarity** index.
- Supports live pattern learning (`learn_pattern()`) that persists to `learned_patterns.jsonl` and immediately re-indexes (`< 50ms`) so attack variants are blocked on the very next request.
- Includes Human-in-the-Loop approval (1-click **Learn Pattern** and **Delete / Whitelist**) plus optional high-confidence auto-learning (`score >= auto_learn_threshold`) to prevent adaptive filter poisoning.

### 4.5 Stage 2C — Validated PII & Secret Scrubber (`pii_detector.py`)
- Uses mathematical/structural validators to minimize false positives:
  - **Indonesian NIK (`NIK_ID`):** 16-digit validation verifying official BPS province codes + valid birth date (including `+40` female day encoding).
  - **Credit Cards (`CREDIT_CARD`):** 13–19 digit validation via the **Luhn checksum algorithm**.
  - **Developer Secrets:** OpenAI (`sk-...`), AWS (`AKIA...`), GitHub (`ghp_`/`github_pat_`), Google/Gemini (`AIza...`), Slack tokens, JWTs, PEM Private Keys, and Database URIs.
  - **General PII:** US SSN, Email addresses, Indonesian mobile numbers.
- Replaces detected items with typed placeholders (`[REDACTED_NIK_ID_1]`, `[REDACTED_CREDIT_CARD_1]`, etc.) before forwarding to upstream LLMs.

### 4.6 Stage 3 & 4 — Active Canary Token Trap & Outbound Guardrail (`canary.py`, `pipeline.py`)
- **Stage 3:** Generates a unique session canary (`PW-CNRY-XXXXXXXX`) and injects an integrity directive into the system prompt.
- **Stage 4:** Inspects upstream LLM responses for:
  1. Canary token presence -> Instant `BLOCK` (`LLM07: System Prompt Leak Intercepted`).
  2. 5-gram overlap (`>= 28%`) with the protected system prompt -> Instant `BLOCK`.
  3. Outbound PII/secret leakage -> Automatic `REDACT` (or `BLOCK` when `block_on_outbound_pii=true`).

### 4.7 Risk Scoring & Policy Decision Matrix
- **Score Range:** `0–100` aggregated transparently across 5 components (`evasion_score`, `ast_smuggling_score`, `static_rules_score`, `threat_memory_score`, `pii_risk_score`).
- **Severity Tiers:** `0–29: low`, `30–59: medium`, `60–79: high`, `80–100: critical`.
- **Policy Action Modes:**
  - `BLOCK` (default): Block requests where `risk_score >= risk_threshold`; redact benign requests containing PII.
  - `REDACT`: Sanitize PII and forward without hard blocking.
  - `MONITOR` (Shadow Mode): Log and stream full risk telemetry without blocking user traffic.

---

## 5. API Specification

### 5.1 Core Protection Endpoints
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check, active pattern count, upstream mode. |
| `POST` | `/api/v1/analyze` | Standalone prompt inspection. Input: `{ prompt, context?, policy_override? }`. Returns full `InspectionResult` (decision, risk score, breakdown, reconstructed AST payloads, matched rules/patterns, PII findings, latency). |
| `POST` | `/v1/chat/completions` | Drop-in OpenAI-compatible proxy endpoint. Supports header `X-PromptWall-Mode: off \| on` (for Red-Team OFF vs ON comparison) and forwards to configured upstream LLM or built-in **NovaBank AI** sandbox bot. |

### 5.2 Threat Memory & Pattern Management
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/patterns` | List all curated and learned patterns currently indexed from `backend/data/patterns/`. |
| `POST` | `/api/v1/patterns/learn` | Save a new attack pattern to `learned_patterns.jsonl` and immediately re-index Threat Memory. |
| `POST` | `/api/v1/patterns/reload` | Reload and re-index all `.json`/`.jsonl` files in `backend/data/patterns/`. |
| `DELETE` | `/api/v1/patterns/{pattern_id}` | Remove a learned pattern (false-positive rollback) and re-index. |

### 5.3 SOC Operations, Policies, Red-Team & Telemetry
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `PUT` | `/api/v1/policies` | Read or update active `FirewallPolicy` (persisted in SQLite). |
| `GET` | `/api/v1/logs` | Paginated & filterable (`decision`, `severity`, `search`) forensic inspection logs. |
| `GET` | `/api/v1/stats` | Aggregated dashboard KPIs (total requests, block rate, PII redacted, avg overhead ms, OWASP breakdown, recent trend). |
| `GET` | `/api/v1/redteam/presets` | List curated 1-click attack presets (including Code Smuggling, Base64, Canary Extraction, PII Exfil). |
| `POST` | `/api/v1/redteam/run` | Run automated 15-attack Red-Team benchmark comparing **Unprotected (OFF)** vs **Protected (ON)** and return Before/After Security Grade (`F` -> `A+`). |
| `WS` | `/ws/telemetry` | Real-time WebSocket stream pushing JSON event payloads to connected React SOC Console clients on every analyzed/proxied request. |

---

## 6. Frontend Functional Requirements (React SOC Console)

Design aesthetic: **Dark Cyber SOC Console** (`slate-950` surface, emerald/amber/rose status indicators, monospace telemetry accents, crisp layout without visual clutter).

### 6.1 Page 1 — Live SOC Dashboard (`/`)
- 4 KPI cards: *Total Inspected Requests*, *Threats Blocked (%)*, *PII & Secrets Redacted*, *Avg Engine Overhead (ms)*.
- Charts (`recharts`): *OWASP LLM Category Distribution* & *Decision Breakdown (`ALLOW` / `REDACT` / `BLOCK`)*.
- **Real-Time Telemetry Feed** powered by `WS /ws/telemetry` with live connection status badge and automatic reconnect.

### 6.2 Page 2 — Interactive Red-Team Lab & Pipeline X-Ray (`/lab`)
- **Primary Demo Screen** featuring a split-screen layout:
  - **Left Panel (Target AI Chat — "NovaBank AI Assistant"):** Prominent **`PromptWall: OFF (Vulnerable)` vs `PromptWall: ON (Protected)`** switch, 1-click attack preset chips (including Python Code-Smuggling `a = ['cat', '/etc', '/passwd']`, Base64 jailbreak, System Prompt extraction, Customer NIK/Card dump), and free-text prompt input.
  - **Right Panel (Pipeline X-Ray & Automated Suite):** Live 4-stage visual breakdown showing exact `ms` per stage, **Reconstructed AST Payload** highlight, decoded obfuscation segments, matched static rules & Threat Memory similarity %, score bar (0–100), and **"Run Full Red-Team Suite (15 Attacks)"** modal/panel producing a Before/After Scorecard.

### 6.3 Page 3 — Threat Memory & Forensic Audit Logs (`/logs`)
- **Audit Logs Tab:** Filterable table of all inspected requests. Clicking any row opens a **Forensic Diff Inspector** (Raw Input vs De-obfuscated/AST Reconstructed vs Sanitized Output) + a **1-Click "Learn Pattern"** button to immediately add a captured prompt into `learned_patterns.jsonl`.
- **Threat Memory Tab:** View all loaded datasets in `backend/data/patterns/`, manually add a new pattern via form, trigger **Reload Datasets**, or delete learned patterns.

### 6.4 Page 4 — Policy Studio & Quick Integrate (`/policies`)
- Real-time firewall controls: Action Mode (`BLOCK` / `REDACT` / `MONITOR`), Risk Threshold slider, feature toggles (*De-obfuscation*, *AST Code Analyzer*, *Adaptive Threat Memory*, *PII Redactor*, *Canary Trap*, *Auto-Learn*), and PII type checkboxes.
- **Quick Integrate Panel:** Ready-to-copy code snippets for **Python (OpenAI SDK)**, **Node.js**, and **cURL** for both `/v1/chat/completions` and `/api/v1/analyze`.

---

## 7. Data Models & Persistence

1. **Threat Pattern Files (`backend/data/patterns/*.json`, `*.jsonl`):** Human-readable, Git-friendly threat corpus containing `id`, `category`, `owasp`, `severity`, `weight`, `sample`, `expected_reconstructed`, `description`, `source`, `created_at`.
2. **SQLite Database (`backend/promptwall.db` via SQLModel):**
   - `audit_logs`: Stores timestamp, endpoint (`/api/v1/analyze` or `/v1/chat/completions`), decision, risk_score, severity, owasp_tags (JSON), raw_prompt, sanitized_prompt, reconstructed_payloads (JSON), matched_rules (JSON), matched_patterns (JSON), pii_count, latency_ms, protection_enabled.
   - `policy_config`: Single-row active `FirewallPolicy` JSON configuration.
   - `redteam_runs`: Historical benchmark runs storing OFF vs ON pass rates, security grades, and avg latency.

---

## 8. Non-Functional Requirements & Security Safeguards

- **Low Latency:** Core 4-stage inspection engine overhead must average **< 10 ms** per request (currently benchmarked at **~0.9 ms** on complex AST code-smuggling payloads).
- **Zero-RCE Guarantee:** The AST code-smuggling analyzer must never execute untrusted code (`eval`, `exec`, subprocesses, or dynamic imports); strict AST node and string length caps prevent CPU/memory DoS.
- **Anti-Poisoning Controls:** Adaptive auto-learning is disabled by default (or restricted to high-confidence detections `>= 88`) and all learned entries remain auditable & deletable in `learned_patterns.jsonl`.
- **Zero-Failure Demo Reliability:** Built-in deterministic **NovaBank AI** sandbox bot allows full end-to-end demonstration (including intentional system-prompt & PII leakage when PromptWall is `OFF`) even without external paid LLM API keys, while also supporting real OpenAI/Gemini/Groq upstreams via `.env`.
- **Cross-Origin Deployment:** Backend CORS and frontend `VITE_API_BASE_URL` (auto-converting `http->ws` and `https->wss`) ensure seamless independent deployment.

---

## 9. Verification & Success Metrics

- **Automated Test Suite (`pytest`):** Unit & integration tests covering:
  - AST code-smuggling reconstruction (`cat /etc /passwd`, `chr()`, `.join()`, `[::-1]`)
  - Evasion de-obfuscation (Base64, Hex, Zero-width, Homoglyphs, Leetspeak)
  - Mathematical PII validation (NIK ID male/female +40, Luhn credit cards, API keys)
  - Live zero-day pattern learning & immediate variant blocking
  - Canary token leak interception & outbound PII redaction
  - False-positive checks on benign English & Indonesian prompts
  - FastAPI endpoint & WebSocket integration tests
- **Target Benchmarks:**
  - `>= 95%` catch rate on the 15-attack OWASP LLM Red-Team Suite
  - `0%` false-positive rate on standard benign user prompts
  - `< 10 ms` average security pipeline overhead

---

## 10. Delivery Roadmap (GenHacks 2026)

**Submission Deadline:** December 27, 2026 @ 05:00 AM GMT+7 (Target submit: December 26 evening)

| Phase | Target Date | Deliverables | Status |
| :--- | :--- | :--- | :---: |
| **Phase 1: Architecture & Datasets** | Dec 21 | Decoupled `backend/` & `frontend/` scaffold, `backend/data/patterns/` (18 curated patterns + `learned_patterns.jsonl`), PRD. | ✅ Done |
| **Phase 2: Core Security Engine** | Dec 21 | 4-stage pipeline (`normalizer`, `ast_analyzer`, `pii_detector`, `threat_memory`, `injection_detector`, `canary`, `pipeline`) + 7 passing `pytest` suites (`<1ms` latency). | ✅ Done |
| **Phase 3: Backend API, Proxy & WS** | Dec 22 | SQLite models, `/api/v1/analyze`, `/v1/chat/completions`, NovaBank Sandbox + Upstream LLM adapter, Pattern APIs, Red-Team Runner (15 attacks), `WS /ws/telemetry`, API integration tests. | ⏳ Next |
| **Phase 4: React SOC Console** | Dec 23–24 | Dashboard (WebSocket live feed + charts), Interactive Red-Team Lab + Pipeline X-Ray (OFF vs ON + Auto Scorecard), Threat Memory & Audit Diff Logs, Policy Studio & Quick Integrate. | ⏳ Pending |
| **Phase 5: Polish & Deployment** | Dec 25 | E2E verification, UI polish, separate FE & BE deployment (target Deployxa for bonus prize), complete README. | ⏳ Pending |
| **Phase 6: Demo Video & Submission** | Dec 26 | Record ≤3-min YouTube demo (Code Smuggling AST, Live Adaptive Learning, Canary Trap, OFF vs ON Scorecard), finalize Devpost page, submit before deadline. | ⏳ Pending |
