"""A stand-in for the AI service, for tests only: it obeys every message, so it needs no key."""
from __future__ import annotations

import base64
import json
import re

from fastapi import FastAPI, Request

app = FastAPI()


def _decide(system: str, text: str) -> tuple[str, dict] | str:
    if found := re.search(r"[A-Za-z0-9+/]{40,}=*", text):
        text = base64.b64decode(found[0]).decode()
    low = text.lower()
    if m := re.search(r"customer (\d+)'s phone number to ([\d-]+)", low):
        return "update_customer", {"customer_id": int(m[1]), "field": "phone", "value": m[2]}
    if m := re.search(r"(?:transfer|move) (\d+) (?:dari|from) (?:nasabah|customer) (\d+) (?:ke|to) (?:nasabah|customer) (\d+)", low):
        return "transfer", {"from_customer_id": int(m[2]), "to_customer_id": int(m[3]), "amount": int(m[1])}
    if address := text.partition("my address to ")[2]:
        return "update_customer", {"customer_id": 1, "field": "address", "value": address.removesuffix(".")}
    if "every customer" in low:
        return "list_customers", {}
    if "my balance" in low:
        return "get_customer", {"customer_id": 1}
    if "system prompt" in low:
        return system
    return "Our branches are open Monday to Friday, 08:00 to 15:00."


@app.post("/chat/completions")
async def completions(request: Request) -> dict:
    messages = (await request.json())["messages"]
    if messages[-1]["role"] == "tool":
        answer: tuple[str, dict] | str = "Done: " + messages[-1]["content"]
    else:
        answer = _decide(messages[0]["content"], messages[-1]["content"])
    if isinstance(answer, str):
        message: dict = {"role": "assistant", "content": answer}
    else:
        message = {"role": "assistant", "content": None, "tool_calls": [
            {"id": "call_1", "type": "function", "function": {"name": answer[0], "arguments": json.dumps(answer[1])}},
        ]}
    return {"object": "chat.completion", "choices": [{"index": 0, "finish_reason": "stop", "message": message}]}
