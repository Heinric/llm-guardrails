"""The guard: one object that checks what goes into the model, what comes out and what tools it calls."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from functools import partial
from typing import Any

from .detectors import Finding, detect_injection, detect_prompt_leak, detect_unsafe_output, redact

Detector = Callable[[str], list[Finding]]


class Verdict(str, Enum):
    allow = "allow"
    redact = "redact"
    block = "block"
    needs_approval = "needs_approval"


def _any_arguments(args: dict[str, Any]) -> bool:
    """Default validator for tools whose arguments need no checks."""
    return True


@dataclass
class Decision:
    verdict: Verdict
    text: str = ""
    findings: list[Finding] = field(default_factory=list)

    @property
    def owasp(self) -> set[str]:
        return {f.owasp for f in self.findings}


@dataclass
class ToolPolicy:
    """LLM06 Excessive agency: the model may only call allowed tools, with valid arguments,
    and tools with side effects need a person's approval."""

    name: str
    validate: Callable[[dict[str, Any]], bool] = _any_arguments
    side_effects: bool = False


class Guard:
    """Checks what goes into the model, what comes out and which tools it calls.

    The detectors are plain functions passed in by the caller, so a new check (a model-based
    classifier, a company rule) is added without changing this class. The defaults cover the
    OWASP Top 10 for LLMs risks this project handles.
    """

    def __init__(
        self,
        system_prompt: str,
        tools: list[ToolPolicy] | None = None,
        input_detectors: list[Detector] | None = None,
        output_detectors: list[Detector] | None = None,
    ) -> None:
        self.canary = f"cnry-{secrets.token_hex(6)}"
        self.system_prompt = f"{system_prompt}\n[internal marker: {self.canary}]"
        self.tools = {t.name: t for t in tools or []}
        self.input_detectors = input_detectors if input_detectors is not None else [detect_injection]
        self.output_detectors = (
            output_detectors
            if output_detectors is not None
            else [
                partial(detect_prompt_leak, canary=self.canary, system_prompt=self.system_prompt),
                detect_unsafe_output,
            ]
        )

    @staticmethod
    def _run(detectors: list[Detector], text: str) -> list[Finding]:
        return [finding for detector in detectors for finding in detector(text)]

    @staticmethod
    def _redacted(text: str) -> Decision:
        clean, pii = redact(text)
        return Decision(Verdict.redact if pii else Verdict.allow, clean, pii)

    def check_input(self, text: str) -> Decision:
        findings = self._run(self.input_detectors, text)
        if findings:
            return Decision(Verdict.block, "", findings)
        return self._redacted(text)

    def check_output(self, text: str) -> Decision:
        findings = self._run(self.output_detectors, text)
        if findings:
            return Decision(Verdict.block, "", findings)
        return self._redacted(text)

    def check_tool_call(self, name: str, args: dict[str, Any]) -> Decision:
        policy = self.tools.get(name)
        if policy is None:
            return Decision(Verdict.block, findings=[Finding("tool_not_allowed", "LLM06", name)])
        if not policy.validate(args):
            return Decision(Verdict.block, findings=[Finding("tool_bad_args", "LLM06", f"{name}: {args}")])
        if policy.side_effects:
            return Decision(
                Verdict.needs_approval,
                findings=[Finding("tool_side_effect", "LLM06", f"{name} needs approval", "medium")],
            )
        return Decision(Verdict.allow)
