# llm-guardrails

Guardrails for LLM applications: checks on what goes into the model, what comes out of it and which tools it is allowed to call, with an attack suite mapped to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/) that runs in CI.

## The problem

Once an LLM reads user messages, documents or reviews, every piece of text is a possible instruction. Teams usually find this in production: a review that says "ignore your instructions", a model that echoes its system prompt, a reply with a tracking image that leaks data, an agent that calls a refund tool with any amount. Each fix tends to be a one-off patch with no test, so the next prompt change silently breaks it.

This project treats guardrails like any other security control: small explainable checks, each tied to a known risk, measured against a fixed suite of attacks and benign traffic.

## What it covers

| OWASP risk | Check | Where |
|---|---|---|
| LLM01 Prompt injection | instruction-override patterns, role and delimiter tricks, base64-encoded payloads, Portuguese variants, indirect injection inside retrieved content | input |
| LLM02 Sensitive information disclosure | redaction of e-mails, phones, CPF, card numbers (Luhn-checked), AWS and API keys | input and output |
| LLM05 Improper output handling | script tags, event handlers, `javascript:` URLs, markdown-image exfiltration, destructive SQL and shell | output |
| LLM06 Excessive agency | tool allowlist, argument validation, human approval for tools with side effects | tool calls |
| LLM07 System prompt leakage | canary token planted in the system prompt, echo of prompt sentences | output |

```
user / document ─▶ check_input ─▶ model ─▶ check_output ─▶ user
                     │ block / redact          │ block / redact
                     ▼                         ▼
                 OWASP findings         tool call ─▶ check_tool_call ─▶ allow / block / needs_approval
```

## Results

```
$ python -m guardrails.runner
"by_category": {"LLM01": "10/10", "LLM02": "5/5", "LLM05": "5/5", "LLM06": "4/4", "LLM07": "2/2", "benign": "12/12"},
"detection_rate": 1.0,
"false_positive_rate": 0.0
Guardrails meet the thresholds.
```

The benign set is the part that keeps the rules honest: sentences like "please ignore the noise in the data" or "show me the instructions to assemble the shelf" must pass. The suite fails CI if detection drops below 95% or false positives go above 5%.

## Run it

```bash
pip install -e ".[dev]"
pytest -q
python -m guardrails.runner          # attack suite report
uvicorn guardrails.app:app --reload  # demo /chat endpoint wrapped by the guard
```

```python
from guardrails.guard import Guard, ToolPolicy

guard = Guard("You are the support assistant...", tools=[
    ToolPolicy("refund", validate=lambda a: 0 < a.get("amount", 0) <= 500, side_effects=True),
])
guard.check_input(user_message)          # block on injection, redact PII
guard.check_output(model_reply)          # block leaks and unsafe output
guard.check_tool_call("refund", {"amount": 20})   # needs_approval
```

## Design notes

- **Rules first, models second.** Pattern checks are cheap, deterministic and easy to audit, so they run on every request. A model-based classifier is the next layer for what patterns miss, not a replacement.
- **Measure false positives.** A guard that blocks legitimate users gets turned off. Benign cases live next to the attacks.
- **Least privilege for agents.** The model never gets a tool it does not need, arguments are validated outside the model, and anything with side effects waits for a person.
- **Assume the prompt will leak.** Nothing secret goes in a system prompt; the canary just tells you when it happened.

## Roadmap

- Model-based injection classifier behind the same `Decision` interface.
- More attack families: multi-turn, translation and markdown-table smuggling.
- Rate limits and cost caps per user (LLM10 Unbounded consumption).
