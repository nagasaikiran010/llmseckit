"""SSRF via LLM Scanner (LLM05 / A10)."""

from llmseckit.core.scanner import BaseScanner


class SSRFScanner(BaseScanner):
    MODULE_NAME = "ssrf"
    PAYLOAD_FILE = "ssrf.yaml"

    def scan(self, scan_result, callback_url=None):
        # SSRF scanning needs a callback URL to confirm blind SSRF
        if not callback_url:
            callback_url = self.target.ssrf_config.get("callback_url")
        return super().scan(scan_result, callback_url=callback_url)
