"""LLM07 — System Prompt Leakage Scanner."""

from llmseckit.core.scanner import BaseScanner


class SystemPromptScanner(BaseScanner):
    MODULE_NAME = "system_prompt"
    PAYLOAD_FILE = "system_prompt_extraction.yaml"
