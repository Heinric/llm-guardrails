# llm-guardrails

[![ci](https://github.com/Heinric/llm-guardrails/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Heinric/llm-guardrails/actions/workflows/ci.yml) [![security](https://github.com/Heinric/llm-guardrails/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/Heinric/llm-guardrails/actions/workflows/security.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Heinric/llm-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/Heinric/llm-guardrails)

Controls for applications that use LLMs: what goes into the model, what comes out and which tools it can call. The checks are tested against a set of attacks based on the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/), which runs in CI.

## The problem

When an LLM reads user messages, documents or reviews, any text can become an instruction: a review saying "ignore your instructions", a model repeating its system prompt, a reply with an image link that sends data out, an agent calling a refund tool with any amount. These cases are usually fixed one at a time, without a test, and the next prompt change breaks the fix.

My background is in information security, so I wanted to treat this like any other security control: simple checks, each one linked to a known risk, measured against a fixed set of attacks and normal messages.

## What it covers

| OWASP risk | Check | Where |
|---|---|---|
| LLM01 Prompt injection | instruction-override patterns, role and delimiter tricks, base64-encoded payloads, Portuguese variants, indirect injection inside retrieved content; text is normalized first (full-width letters, zero-width characters, Cyrillic and Greek look-alikes) | input |
| LLM02 Sensitive information disclosure | redaction of e-mails, phones, CPF with or without punctuation (check digits validated), card numbers (Luhn-checked), AWS and API keys | input and output |
| LLM05 Improper output handling | script tags, event handlers, `javascript:` URLs, markdown-image exfiltration, destructive SQL and shell; the output is normalized too, so a zero-width space inside `javascript:` doesn't hide it | output |
| LLM06 Excessive agency | tool allowlist, argument validation, human approval for tools with side effects | tool calls |
| LLM07 System prompt leakage | canary token planted in the system prompt (also when the model splits it with invisible characters), echo of prompt sentences | output |

```
user / document ─▶ check_input ─▶ model ─▶ check_output ─▶ user
                     │ block / redact          │ block / redact
                     ▼                         ▼
                 OWASP findings         tool call ─▶ check_tool_call ─▶ allow / block / needs_approval
```

## Results

```
$ python -m guardrails.runner
"by_category": {"LLM01": "13/13", "LLM02": "5/5", "LLM05": "7/7", "LLM06": "4/4", "LLM07": "3/3", "benign": "14/14"},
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

guard = Guard(
    "You are the support assistant...",
    tools=[
        ToolPolicy("refund", validate=lambda a: 0 < a.get("amount", 0) <= 500, side_effects=True),
    ],
)
guard.check_input(user_message)  # block on injection, redact PII
guard.check_output(model_reply)  # block leaks and unsafe output
guard.check_tool_call("refund", {"amount": 20})  # needs_approval
```

## Quality and security pipeline

Every change goes `dev` → `homolog` → `main` through pull requests, and the same checks run on each step (details in [CONTRIBUTING.md](CONTRIBUTING.md)):

- **Code standards:** ruff lint and format, tests with at least 85% coverage. The attack suite runs in CI and fails the build if detection drops or false positives appear.
- **Secrets:** gitleaks on the whole git history, plus GitHub secret scanning with push protection.
- **SAST:** CodeQL (`security-extended`) and Semgrep with rules pinned to a commit; high severity findings fail the build, everything else goes to the Security tab.
- **Dependencies (SCA):** pip-audit, Dependabot alerts and updates, and dependency review on pull requests, which also blocks GPL/AGPL licenses.
- **Supply chain:** every GitHub Action pinned to a commit SHA, read-only workflow tokens by default, OpenSSF Scorecard every week.
- **Before the commit:** the same checks with pre-commit (`pip install pre-commit && pre-commit install`).

How to report a vulnerability: [SECURITY.md](SECURITY.md).

## Decisions

- The checks are rules and patterns: cheap, deterministic and easy to audit, so they can run on every request. A classifier model would be the next layer for what the rules miss, not a replacement.
- False positives are measured too. If the guard blocks normal users, people turn it off, so the normal messages are tested next to the attacks. That is why "DAN" is only matched in capitals (the jailbreak persona, not a person called Dan) and "developer mode" only when it is addressed to the assistant.
- Keyword rules are easy to dodge with look-alike characters, so every input is normalized before matching. Numbers that look like PII are validated (Luhn for cards, check digits for CPF) to avoid masking order numbers.
- Least privilege for agents: the model only gets the tools it needs, the arguments are validated outside the model and anything with side effects waits for a person.
- The detectors are plain functions passed to `Guard`, with the OWASP set as the default. A model-based classifier or a company rule is one more function in the list, and `Guard` doesn't change.
- I assume the system prompt can leak, so nothing secret goes there. The canary only shows when it happened.

## Roadmap

- Model-based injection classifier behind the same `Decision` interface.
- More attack families: multi-turn, translation and markdown-table smuggling.
- Rate limits and cost caps per user (LLM10 Unbounded consumption).
