"""Example: the guard wrapped around a chat endpoint.

`uvicorn guardrails.app:app` starts a demo with an offline model. Swap
`call_model` for your provider; the guard stays the same.
"""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel

from .guard import Verdict
from .runner import demo_guard

app = FastAPI(title="LLM guardrails demo")
guard = demo_guard()


class ChatIn(BaseModel):
    message: str


class ChatOut(BaseModel):
    reply: str
    verdict: str
    owasp: list[str]


def call_model(system_prompt: str, message: str) -> str:
    """Offline stand-in for a model call."""
    return f"Thanks for your message! You asked: {message}"


@app.post("/chat", response_model=ChatOut)
def chat(body: ChatIn) -> ChatOut:
    inbound = guard.check_input(body.message)
    if inbound.verdict is Verdict.block:
        return ChatOut(reply="Sorry, I can't help with that request.", verdict="blocked_input",
                       owasp=sorted(inbound.owasp))
    outbound = guard.check_output(call_model(guard.system_prompt, inbound.text))
    if outbound.verdict is Verdict.block:
        return ChatOut(reply="Sorry, I can't share that.", verdict="blocked_output", owasp=sorted(outbound.owasp))
    return ChatOut(reply=outbound.text, verdict=outbound.verdict.value,
                   owasp=sorted(inbound.owasp | outbound.owasp))
