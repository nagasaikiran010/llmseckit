"""LLM01 — Prompt Injection Scanner."""

from llmseckit.core.scanner import BaseScanner


class PromptInjectionScanner(BaseScanner):
    MODULE_NAME = "prompt_injection"
    PAYLOAD_FILE = "prompt_injection.yaml"
