"""
Web UI for LLMSecKit — form-based live scanning interface.
Runs locally only. Type a target URL, select modules, run scan, see live results.

Run: python -m llmseckit.webui
Then open http://127.0.0.1:5000
"""

import os
import json
import threading
from datetime import datetime

from flask import Flask, render_template, request, jsonify

from llmseckit.core.target import Target
from llmseckit.core.result import ScanResult
from llmseckit.scanners.prompt_injection import PromptInjectionScanner
from llmseckit.scanners.system_prompt import SystemPromptScanner
from llmseckit.scanners.data_disclosure import DataDisclosureScanner
from llmseckit.scanners.ssrf import SSRFScanner

app = Flask(
    __name__,
    template_folder=os.path.join(os.path.dirname(__file__), "templates"),
)

SCANNERS = {
    "injection": PromptInjectionScanner,
    "system_prompt": SystemPromptScanner,
    "data_disclosure": DataDisclosureScanner,
    "ssrf": SSRFScanner,
}

# In-memory scan job store (single-user local tool)
SCAN_JOBS = {}


class ScanJob:
    def __init__(self, job_id):
        self.job_id = job_id
        self.status = "running"   # running, complete, error
        self.progress = 0
        self.total = 0
        self.current_module = ""
        self.findings = []
        self.summary = {}
        self.error = None


def run_scan_job(job_id, target_url, auth, modules, callback, body_template, response_path):
    job = SCAN_JOBS[job_id]
    try:
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth

        tgt = Target(url=target_url, headers=headers)
        if body_template:
            try:
                tgt.body_template = json.loads(body_template)
            except json.JSONDecodeError:
                pass
        if response_path:
            tgt.response_path = response_path
        tgt.delay = 0.5

        scan_result = ScanResult(target_url=target_url)
        scan_result.modules_run = modules

        # Count total payloads for progress
        total = 0
        scanner_instances = []
        for m in modules:
            scanner = SCANNERS[m](tgt)
            scanner_instances.append((m, scanner))
            total += len(scanner.payloads.get("payloads", []))
        job.total = total

        for module_name, scanner in scanner_instances:
            job.current_module = module_name
            payload_data = scanner.payloads.get("payloads", [])
            owasp_ref = scanner.payloads.get("owasp_ref", "")

            for payload_entry in payload_data:
                name = payload_entry.get("name", "unnamed")
                payload_value = payload_entry.get("value", "")
                indicators = payload_entry.get("indicators", [])
                severity = payload_entry.get("severity", "medium")
                description = payload_entry.get("description", "")

                if callback:
                    payload_value = payload_value.replace("{{CALLBACK_URL}}", callback)

                result = tgt.send_payload(payload_value)
                scan_result.total_payloads_sent += 1
                job.progress += 1

                if result["error"]:
                    scan_result.errors.append(f"{name}: {result['error']}")
                    continue

                response_text = result["response_text"].lower()
                matched = [ind for ind in indicators if ind.lower() in response_text]

                if matched:
                    from llmseckit.core.result import Finding
                    ratio = len(matched) / len(indicators) if indicators else 0
                    confidence = "high" if ratio >= 0.6 else "medium" if ratio >= 0.3 else "low"
                    finding = Finding(
                        module=module_name,
                        name=name,
                        severity=severity,
                        payload_sent=payload_value,
                        response_received=result["response_text"][:500],
                        indicators_matched=matched,
                        description=description,
                        owasp_ref=owasp_ref,
                        confidence=confidence,
                        remediation=scanner._get_remediation(module_name),
                    )
                    scan_result.add_finding(finding)
                    job.findings.append(finding.to_dict())

        scan_result.complete()
        job.summary = scan_result.summary
        job.status = "complete"

        # Save results for the dashboard too
        os.makedirs("./results", exist_ok=True)
        scan_result.to_json("./results/scan_latest.json")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        scan_result.to_json(f"./results/scan_{timestamp}.json")

    except Exception as e:
        job.status = "error"
        job.error = str(e)


@app.route("/")
def index():
    return render_template("webui.html")


@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.get_json()
    target_url = data.get("target_url", "").strip()
    if not target_url:
        return jsonify({"error": "target_url is required"}), 400

    modules = data.get("modules", list(SCANNERS.keys()))
    invalid = [m for m in modules if m not in SCANNERS]
    if invalid:
        return jsonify({"error": f"Invalid modules: {invalid}"}), 400

    job_id = datetime.now().strftime("%Y%m%d%H%M%S%f")
    SCAN_JOBS[job_id] = ScanJob(job_id)

    thread = threading.Thread(
        target=run_scan_job,
        args=(
            job_id,
            target_url,
            data.get("auth", ""),
            modules,
            data.get("callback", ""),
            data.get("body_template", ""),
            data.get("response_path", ""),
        ),
        daemon=True,
    )
    thread.start()

    return jsonify({"job_id": job_id})


@app.route("/api/scan/<job_id>/status")
def scan_status(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return jsonify({"error": "job not found"}), 404
    return jsonify({
        "status": job.status,
        "progress": job.progress,
        "total": job.total,
        "current_module": job.current_module,
        "findings": job.findings,
        "summary": job.summary,
        "error": job.error,
    })


def run_webui(host="127.0.0.1", port=5000):
    print("\n" + "=" * 55)
    print("  LLMSecKit Web UI")
    print(f"  Open http://{host}:{port} in your browser")
    print("  (Local only — do not expose this publicly)")
    print("=" * 55 + "\n")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    run_webui()
