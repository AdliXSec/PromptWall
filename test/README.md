# Client tests: PromptWall as a customer sees it

| File | Integration | What changes in your app |
| --- | --- | --- |
| `client_test1.py` | **Analysis API**: ask PromptWall, then call your own LLM | two HTTP calls around your LLM call |
| `client_test2.py` | **Proxy**: your OpenAI SDK talks to PromptWall | `base_url` and one header |

## Run

1. Start PromptWall (`.\start-all.ps1` in the repository root).
2. Get a client key (`pw_live_...`): sign up at <http://localhost:8088/#/signup>, or create one on
   the console's Connection page. Put it in `test/.env` (copy `.env.example`).
3. Run:

```powershell
py -3.12 -m pip install -r test/requirements.txt
py -3.12 test/client_test1.py
py -3.12 test/client_test2.py
```

New workspaces use the **mock** upstream, which echoes what the LLM would receive, so you can
see personal data being redacted. For a real model, pick a provider in the console
(Connection → Workspace) and set `LLM_API_KEY` in `test/.env`.
