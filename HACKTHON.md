# GenHacks 2026 — Hackathon Submission Playbook (`PromptWall`)

This document tracks all **GenHacks 2026** competition details, judging strategy, bonus prize opportunities, the 3-minute demo video storyboard, and the ready-to-use Devpost submission draft for **PromptWall**.

---

## 1. Event Overview & Key Rules

| Field | Details |
| :--- | :--- |
| **Hackathon** | **GenHacks 2026** (Virtual Student Hackathon — Devpost) |
| **Project Name** | **PromptWall** — Real-Time LLM Security Proxy, Safe AST Code-Smuggling Analyzer & Adaptive Red-Team Lab |
| **Selected Track** | **AI, Agentic Systems, Cybersecurity, and Dev Tools** |
| **Team Mode** | Solo Developer |
| **Submission Deadline** | **Dec 26, 2026 @ 5:00 PM ET** (**Dec 27, 2026 @ 5:00 AM GMT+7 / WIB**) |
| **Target Submit Time** | **Dec 26, 2026 Evening (WIB)** — leave a 6+ hour safety buffer |
| **Mandatory Deliverables** | 1. Devpost project page<br>2. Demo video (**≤ 3 minutes**) on YouTube/Vimeo with **embedding enabled**<br>3. Public GitHub repository link<br>4. Track selected (`AI, Agentic Systems, Cybersecurity, and Dev Tools`) |
| **Compliance Notes** | Project started strictly after hackathon start date (Dec 2026). All open-source libraries, frameworks, and AI tools used are transparently listed in Section 5. |

---

## 2. Judging Criteria Alignment (25% × 4)

| Criterion | Weight | How PromptWall Maximizes Score |
| :--- | :---: | :--- |
| **Impact** | **25%** | Solves urgent **OWASP LLM Top 10** security gaps (`LLM01` Prompt Injection, `LLM02` Sensitive Info/PII Disclosure, `LLM06` Command Smuggling, `LLM07` System Prompt Leakage) with a **1-line `base_url` swap** or standalone `/api/v1/analyze` API. Protects both global (Luhn Credit Cards, AWS/OpenAI/GitHub Keys, US SSN) and regional (**Indonesian NIK** with official BPS province + female `+40` DOB validation) PII. |
| **Technical Execution** | **25%** | Real working decoupled architecture (`backend/` FastAPI + `frontend/` React TS), **4-stage security pipeline running in `< 1 ms`** on complex payloads, zero-RCE bounded Python AST symbolic evaluator, pure-Python TF-IDF word + char 4-gram Threat Memory backed by `backend/data/patterns/`, active Canary Token Trap, real-time WebSocket telemetry (`/ws/telemetry`), and automated `pytest` test suite. |
| **Creativity** | **25%** | Goes far beyond static regex or LLM wrappers: **Safe AST Code-Smuggling Reconstruction** catches split payloads hidden in code (e.g. `a = ['cat', '/etc', '/passwd']; print(a[0] + " " + a[1] + " " + a[2])`), paired with **live zero-day pattern learning** persisted per workspace in PostgreSQL and an interactive **OFF vs ON Pipeline X-Ray Lab**. |
| **Presentation** | **25%** | High-contrast visual demo: toggle `PromptWall OFF` to watch a realistic banking AI leak its system prompt & customer NIK/cards, flip `PromptWall ON`, and watch the exact same attacks (plus Python code-smuggling & a newly learned zero-day attack) get intercepted in real time with a **Grade `F -> A+` Red-Team Scorecard**. |

---

## 3. Target Prizes & Optional Sponsor Stacking

- **Primary Targets:**
  - **1st / 2nd / 3rd Place Overall** ($CAD 500 / 200 / 150 + partner credits & scholarships)
  - **AI, Agentic Systems, Cybersecurity, and Dev Tools Track Winner** ($CAD 50 + partner credits & scholarships)
- **Optional Bonus Prizes (Stack if feasible without delaying core build):**
  - [ ] **Best Use of Deployxa** — Deploy the standalone `backend/` (and/or `frontend/`) service on Deployxa and opt in on Devpost.
  - [ ] **Best Use of OpenDesign** — Generate a crisp 10–15s intro/transition clip for the demo video using **OpenMotion** (if available on Devpost Resources).

---

## 4. Demo Video Storyboard (Target: 2:45 — Max 3:00)

Record at **1080p** with **OBS Studio**, clear voiceover, zero dead air, zoomed-in browser UI (`110%`–`125%` zoom so text is legible on YouTube).

| Timestamp | Duration | Scene & On-Screen Action | Key Message |
| :--- | :---: | :--- | :--- |
| **0:00 – 0:20** | 20s | **The Hook:** Split-screen showing "NovaBank AI" with **PromptWall OFF**. Fire a prompt injection + code-smuggling payload -> bot leaks secret instructions & customer NIK/credit card! | *"Every day, developers wire LLMs straight into production apps — and one clever prompt can steal your system prompt, leak customer PII, or smuggle OS commands."* |
| **0:20 – 0:45** | 25s | **The Solution & Architecture:** Show the 1-line `base_url` swap (or `/api/v1/analyze`) + quick visual of the **4-Stage Pipeline** (`De-obfuscator -> Safe AST Analyzer -> OWASP Rules + Adaptive Threat Memory + PII Validator -> Canary Trap`). | *"Meet PromptWall: a drop-in real-time LLM firewall and Red-Team Lab that inspects, reconstructs, and blocks attacks in under 1 millisecond."* |
| **0:45 – 1:25** | 40s | **Demo 1 — Code-Smuggling AST & De-obfuscation:** Flip **PromptWall ON**. Fire `a = ['cat', '/etc', '/passwd']; print(a[0] + ' ' + a[1] + ' ' + a[2])` + a Base64 obfuscated jailbreak. Highlight **Pipeline X-Ray** reconstructing `'cat /etc /passwd'` safely without `eval()` and blocking (`Score: 100/100`, `<1ms`). | *"Keyword filters completely miss split code payloads. PromptWall's safe AST analyzer reconstructs hidden strings without ever executing untrusted code."* |
| **1:25 – 1:55** | 30s | **Demo 2 — Adaptive Threat Memory (Live Zero-Day Learning):** Fire a novel custom phrasing -> initially allowed -> click **1-Click "Learn Pattern"** -> saved to the workspace's threat memory in PostgreSQL -> immediately re-fire a slight variant -> **INSTANT BLOCK** with similarity badge! | *"Attackers evolve daily. Teaching PromptWall one new pattern updates its TF-IDF vector index live, blocking variants immediately."* |
| **1:55 – 2:25** | 30s | **Demo 3 — Canary Trap, PII Redaction & Auto Red-Team Suite:** Show benign prompt with Indonesian NIK & Credit Card being cleanly redacted (`[REDACTED_NIK_ID_1]`), then hit **Run 15-Attack Red-Team Suite** -> show **Before (OFF: Grade F) vs After (ON: Grade A+)** + Live WebSocket SOC Dashboard updating in real time. | *"One click benchmarks your entire AI posture across OWASP LLM Top 10 — and every event streams live over WebSockets."* |
| **2:25 – 2:45** | 20s | **Closing & Impact:** Show Policy Studio + 1-line Python/Node/cURL integration snippet + GitHub repo link. | *"Zero refactor, sub-millisecond overhead, open-source threat datasets. Protect your LLM apps today with PromptWall."* |

---

## 5. Devpost Submission Draft (Copy-Ready)

### Tagline (≤ 60 chars)
> Real-time LLM firewall, AST code-smuggling analyzer & red-team lab.

### Inspiration
As AI chatbots and agentic apps rapidly move into production, most developers connect directly to LLM APIs with minimal runtime protection. Traditional keyword or regex filters are trivially bypassed using Base64 encoding, leetspeak, invisible Unicode characters, or **code-smuggling payload splitting** — such as splitting `cat /etc/passwd` across a Python list (`a = ['cat', '/etc', '/passwd']`) so the malicious command never appears literally in the prompt. At the same time, accidental PII leaks (credit cards, API keys, and regional national IDs like Indonesia's 16-digit NIK) remain a major privacy hazard. We built **PromptWall** to give developers an open-source, sub-millisecond security layer that adapts to new attack patterns in real time.

### What it does
**PromptWall** protects LLM applications through two API entrypoints — a **Drop-In OpenAI-Compatible Proxy (`POST /v1/chat/completions`)** requiring only a 1-line `base_url` change, and a **Standalone Risk Analysis API (`POST /api/v1/analyze`)** for any backend stack:
1. **Stage 1A — De-obfuscator:** A plugin registry of decoders, applied recursively so layered encodings are peeled. It strips zero-width/bidi characters, folds homoglyphs, full-width and small-capital letters, and decodes invisible Unicode tag characters instead of dropping them. It decodes Base64, Base32, hex, URL, HTML entities, `\u` escapes, binary, Morse, upside-down text, ROT13, leetspeak and letter spacing, and brute-forces Caesar, Atbash, reversed text and pig latin. For encodings it cannot read, a generic *hidden-content* signal (Braille/flag-emoji alphabets, private-use characters, gibberish) adds risk, and it blocks when the prompt asks the model to decode or obey that text. On a generated corpus of 23 encodings, detection went from 11/130 to 129/130 for the 13 with a decoder; for the 10 deliberately left without one, 30/100 are blocked and 28 more are flagged.
2. **Stage 1B — Safe AST Code-Smuggling Analyzer:** Uses a bounded, pure-symbolic Python AST evaluator (zero `eval()`/`exec()`) to reconstruct strings hidden inside array indexing, string concatenation, `.join()`, `chr()`, slice reversal (`[::-1]`), and f-strings.
3. **Stage 2 — Multi-Signal Scoring (0–100):** Combines OWASP LLM Top 10 rules (EN, ID, Javanese, Sundanese and 5 European languages), **Adaptive Threat Memory** (live TF-IDF word + char 4-gram index trained on `backend/data/patterns/`), **multilingual semantic detection** (a local multilingual sentence-embedding model, ONNX on CPU, that matches the *meaning* of each sentence against known attacks and ordinary questions, so a Japanese or Arabic paraphrase of an English attack is caught; on a 22-language held-out set it raised detection from 3% to 78.8% on its first run), and mathematically validated **PII/Secret Redaction** (Luhn credit cards, structural Indonesian NIK validator, AWS/OpenAI/GitHub/JWT keys, DB URIs, SSN).
4. **Stage 3 & 4 — Canary Token Trap & Outbound Guardrail:** Injects a unique session Canary Token into protected system prompts and intercepts any system prompt leak or outbound PII before responses reach the user.
5. **Interactive Red-Team Lab & Live SOC Console:** A decoupled React console featuring an **OFF vs ON** toggle against a realistic demo banking bot, live Pipeline X-Ray inspection, automated 15-attack Before/After Scorecard, 1-click **Learn Pattern** into the workspace's threat memory, and real-time **WebSocket (`/ws/telemetry`)** updates.

### How we built it
- **Backend Service (`backend/`):** Python 3.10+, FastAPI, Pydantic v2, PostgreSQL (psycopg 3, SQLite fallback), httpx, WebSockets, Python `ast` stdlib, pure-Python TF-IDF cosine similarity engine, `fastembed` + ONNX Runtime running `paraphrase-multilingual-MiniLM-L12-v2` (Apache-2.0) locally, and `pytest`.
- **Threat Pattern Store (`backend/data/patterns/`):** Modular JSON/JSONL datasets covering prompt injections, code smuggling, system prompt extraction, PII exfiltration, and runtime-learned patterns.
- **Frontend Service (`frontend/`):** React 18, TypeScript, Vite, Tailwind CSS, Motion, Lucide Icons, and hand-built SVG charts.

### Challenges we ran into
- **Safely analyzing untrusted code inside prompts:** Using `eval()` or `exec()` inside a security firewall would create a critical RCE vulnerability. We solved this by writing a bounded symbolic AST walker (`MAX_AST_NODES = 250`) that resolves string assembly purely in memory without executing arbitrary code.
- **Balancing zero-day learning with false positives:** Tuning the TF-IDF similarity weights so newly learned zero-day variants are immediately blocked (`score >= 60`) while keeping benign English and Indonesian prompts safely below `30`.
- **Avoiding false positives on 16-digit numbers:** Instead of naive regex matching, we implemented Luhn checksum verification for credit cards and official Indonesian BPS province + calendar/female `+40` DOB validation for NIK numbers.

### Accomplishments that we're proud of
- Achieved **sub-millisecond (`< 1 ms`)** full 4-stage inspection latency even on multi-line AST code-smuggling payloads.
- Built a complete, decoupled production-style architecture (`backend/` and `frontend/` deployable independently) with automated `pytest` coverage across all security layers.
- Created a genuine human-in-the-loop adaptive defense loop where learning a new pattern via 1 click persists to the workspace's threat memory in PostgreSQL and protects against variants immediately.

### What we learned
Building an LLM firewall taught us that defense-in-depth matters far more than any single detector: de-obfuscation, safe AST payload reconstruction, deterministic rules, adaptive vector similarity, mathematical PII validation, and active canary trapping each cover blind spots the others miss.

### What's next for PromptWall
- Multi-turn conversational escalation detection (tracking cumulative risk across session history).
- Expanded AST parsers for JavaScript/TypeScript, PowerShell, and Bash obfuscation.
- Native-speaker review of the multilingual corpora, and better coverage of languages the embedding model handles poorly (Swahili, Bengali, Tagalog).
- Kubernetes/Docker sidecar deployment templates.

### Built With (Tools & Libraries Disclosure)
`python`, `fastapi`, `pydantic`, `httpx`, `postgresql`, `psycopg`, `websockets`, `fastembed`, `onnxruntime`, `sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2` (pretrained model, Apache-2.0, used as-is for embeddings), `pytest`, `react`, `typescript`, `vite`, `tailwindcss`, `motion`, `lucide-react`  
*AI Coding Assistance:* Used AI developer tooling during brainstorming, architecture refinement, and test scaffolding; all architecture decisions, threat datasets, security logic, and tests were reviewed and verified directly.

---

## 6. Final Pre-Submission Checklist

- [ ] Core Security Engine complete & `pytest` green (`backend/tests/test_security_engine.py`)
- [ ] Backend API (`/api/v1/analyze`, `/v1/chat/completions`, `/api/v1/patterns/*`, `/api/v1/policies`, `/api/v1/logs`, `/api/v1/stats`, `/api/v1/redteam/*`, `WS /ws/telemetry`) complete & integration-tested
- [ ] Frontend SOC Console (Dashboard, Red-Team Lab + Pipeline X-Ray, Threat Memory & Audit Logs, Policy Studio) complete & tested
- [ ] Backend & Frontend deployed live (check **Deployxa** eligibility)
- [ ] Clean `README.md` with setup instructions, screenshots/GIF, and live links
- [ ] All code merged to `main` on **public** GitHub repository
- [ ] Demo video recorded (**≤ 3:00**), uploaded to YouTube/Vimeo with **embedding enabled**
- [ ] Devpost submission completed & verified before **Dec 26, 2026 @ 5:00 PM ET (Dec 27 @ 05:00 WIB)**
