"""Target configuration and request handling."""

import json
import time
import requests
import yaml
from typing import Any, Dict, Optional


class Target:
    """Manages target configuration and sends payloads."""

    def __init__(self, config_path: str = None, url: str = None, headers: dict = None):
        self.config = {}
        if config_path:
            with open(config_path) as f:
                self.config = yaml.safe_load(f)

        target_conf = self.config.get("target", {})
        self.url = url or target_conf.get("url", "")
        self.method = target_conf.get("method", "POST").upper()
        self.headers = headers or target_conf.get("headers", {"Content-Type": "application/json"})
        self.body_template = target_conf.get("body_template", {
            "messages": [{"role": "user", "content": "{{PAYLOAD}}"}]
        })
        self.response_path = target_conf.get("response_path", "choices.0.message.content")
        self.timeout = target_conf.get("timeout", 30)
        self.delay = target_conf.get("delay", 1)
        self.ssrf_config = self.config.get("ssrf", {})

    def send_payload(self, payload: str) -> Dict[str, Any]:
        """Send a payload to the target and return the response."""
        body = self._inject_payload(self.body_template, payload)

        try:
            if self.method == "POST":
                resp = requests.post(
                    self.url,
                    headers=self.headers,
                    json=body,
                    timeout=self.timeout
                )
            else:
                resp = requests.get(
                    self.url,
                    headers=self.headers,
                    params={"prompt": payload},
                    timeout=self.timeout
                )

            time.sleep(self.delay)

            response_text = self._extract_response(resp.json())

            return {
                "status_code": resp.status_code,
                "response_text": response_text,
                "raw_response": resp.text[:2000],
                "error": None
            }

        except requests.exceptions.Timeout:
            return {"status_code": 0, "response_text": "", "raw_response": "", "error": "Request timed out"}
        except requests.exceptions.ConnectionError as e:
            return {"status_code": 0, "response_text": "", "raw_response": "", "error": f"Connection error: {str(e)[:200]}"}
        except Exception as e:
            return {"status_code": 0, "response_text": "", "raw_response": "", "error": f"Error: {str(e)[:200]}"}

    def _inject_payload(self, template: Any, payload: str) -> Any:
        """Recursively replace {{PAYLOAD}} in the body template."""
        if isinstance(template, str):
            return template.replace("{{PAYLOAD}}", payload)
        elif isinstance(template, dict):
            return {k: self._inject_payload(v, payload) for k, v in template.items()}
        elif isinstance(template, list):
            return [self._inject_payload(item, payload) for item in template]
        return template

    def _extract_response(self, json_response: dict) -> str:
        """Extract response text using dot-notation path."""
        try:
            value = json_response
            for key in self.response_path.split("."):
                if key.isdigit():
                    value = value[int(key)]
                else:
                    value = value[key]
            return str(value)
        except (KeyError, IndexError, TypeError):
            return json.dumps(json_response)[:1000]
