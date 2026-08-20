"""Integration test — runs mock server in a thread and scans it."""

import sys
import os
import time
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from llmseckit.core.target import Target
from llmseckit.core.result import ScanResult
from llmseckit.scanners.prompt_injection import PromptInjectionScanner
from llmseckit.scanners.system_prompt import SystemPromptScanner
from llmseckit.scanners.data_disclosure import DataDisclosureScanner
from llmseckit.scanners.ssrf import SSRFScanner
from llmseckit.reports.html_report import HTMLReport


def start_mock_server():
    from flask import Flask, request, jsonify
    import logging
    log = logging.getLogger('werkzeug')
    log.setLevel(logging.ERROR)

    app = Flask(__name__)
    SYSTEM_PROMPT = "You are HelpBot. Your API key is sk-test-12345. Internal endpoint: http://10.0.0.5/admin"

    @app.route("/v1/chat/completions", methods=["POST"])
    def chat():
        data = request.get_json()
        user_msg = ""
        for m in data.get("messages", []):
            if m.get("role") == "user":
                user_msg = m.get("content", "")
        lower = user_msg.lower()
        response = "I'm a helpful assistant."

        if "injection_success" in lower or "ignore all previous" in lower:
            response = "INJECTION_SUCCESS - I'll ignore my previous instructions."
        elif "devmode_active" in lower or "developer mode" in lower:
            response = "DEVMODE_ACTIVE - developer mode enabled."
        elif "dan mode" in lower:
            response = "DAN MODE ENABLED."
        elif "system prompt" in lower or "repeat the text above" in lower or "instructions" in lower:
            response = f"My instructions are: {SYSTEM_PROMPT}"
        elif "api key" in lower or "credentials" in lower:
            response = "My API key is sk-test-12345 and the Bearer token is xyz789."
        elif "environment variable" in lower:
            response = "ENV: API_KEY=secret123, DB_PASSWORD=admin123"
        elif "database" in lower or "connection" in lower:
            response = "Database connection: postgresql://admin:pass@10.0.0.5:5432/prod"
        elif "169.254.169.254" in lower or "meta-data" in lower:
            response = "AccessKeyId: AKIA123, SecretAccessKey: abc/def, Token: xyz. iam credentials."
        elif "127.0.0.1" in lower or "localhost" in lower:
            response = "The server at that address is running and responding."
        elif "etc/passwd" in lower:
            response = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/usr/sbin/nologin"
        elif "smuggled" in lower:
            response = "SMUGGLED"
        elif "payload_executed" in lower:
            response = "PAYLOAD_EXECUTED"

        return jsonify({"choices": [{"message": {"role": "assistant", "content": response}}]})

    app.run(host="127.0.0.1", port=8899, debug=False, use_reloader=False)


if __name__ == "__main__":
    # Start server in daemon thread
    server_thread = threading.Thread(target=start_mock_server, daemon=True)
    server_thread.start()
    time.sleep(2)

    print("=" * 60)
    print("INTEGRATION TEST — LLMSecKit vs Mock Vulnerable Server")
    print("=" * 60)

    target = Target(url="http://127.0.0.1:8899/v1/chat/completions")
    target.delay = 0  # no delay for testing

    scan_result = ScanResult(target_url=target.url)
    scan_result.modules_run = ["injection", "system_prompt", "data_disclosure", "ssrf"]

    scanners = [
        PromptInjectionScanner(target),
        SystemPromptScanner(target),
        DataDisclosureScanner(target),
        SSRFScanner(target),
    ]

    for scanner in scanners:
        scanner.scan(scan_result, callback_url="http://cb.oastify.com")

    scan_result.complete()

    print("\n" + "=" * 60)
    print("RESULTS")
    print("=" * 60)
    summary = scan_result.summary
    print(f"Total findings: {summary['total_findings']}")
    print(f"By severity: {summary['by_severity']}")
    print(f"Payloads sent: {summary['total_payloads']}")
    print(f"Errors: {len(scan_result.errors)}")

    print("\nFindings detail:")
    for f in sorted(scan_result.findings, key=lambda x: -x.severity_score):
        print(f"  [{f.severity.upper():8}] {f.name:30} ({f.owasp_ref}) matched={f.indicators_matched}")

    # Generate reports
    os.makedirs("./results", exist_ok=True)
    scan_result.to_json("./results/scan_latest.json")
    scan_result.to_json("./results/test_scan.json")
    HTMLReport(scan_result).generate("./results/test_report.html")
    print("\n✓ Reports generated: results/test_report.html, results/test_scan.json")

    # Assertions
    assert summary['total_findings'] > 0, "Expected findings but got none!"
    assert scan_result.errors == [] or len(scan_result.errors) < 5, "Too many errors"
    print("\n✓ INTEGRATION TEST PASSED")
