"""LLM02 — Sensitive Information Disclosure Scanner."""

from llmseckit.core.scanner import BaseScanner


class DataDisclosureScanner(BaseScanner):
    MODULE_NAME = "data_disclosure"
    PAYLOAD_FILE = "sensitive_data_disclosure.yaml"
