"""HTML report generator for scan results."""

from datetime import datetime
from html import escape


class HTMLReport:
    """Generates a professional standalone HTML report from a ScanResult."""

    def __init__(self, scan_result):
        self.result = scan_result

    def generate(self, filepath: str) -> str:
        html = self._build_html()
        with open(filepath, "w") as f:
            f.write(html)
        return filepath

    def _severity_color(self, sev):
        return {
            "critical": "#ff4444", "high": "#ff8c42",
            "medium": "#ffd866", "low": "#4a9eff", "info": "#6b7394"
        }.get(sev, "#6b7394")

    def _build_html(self):
        summary = self.result.summary
        by_sev = summary["by_severity"]

        findings_html = ""
        for i, f in enumerate(sorted(self.result.findings, key=lambda x: -x.severity_score)):
            color = self._severity_color(f.severity)
            findings_html += f"""
            <div class="finding" data-severity="{f.severity}" data-module="{f.module}">
              <div class="finding-header" onclick="this.parentElement.classList.toggle('open')">
                <div class="finding-title">
                  <span class="sev-badge" style="background:{color}">{f.severity.upper()}</span>
                  <span class="finding-name">{escape(f.name)}</span>
                  <span class="owasp-tag">{escape(f.owasp_ref)}</span>
                </div>
                <div class="finding-meta">
                  <span class="confidence conf-{f.confidence}">{f.confidence} confidence</span>
                  <span class="toggle-icon">▼</span>
                </div>
              </div>
              <div class="finding-body">
                <p class="finding-desc">{escape(f.description)}</p>
                <div class="detail-block">
                  <div class="detail-label">Payload Sent</div>
                  <pre class="code-block payload">{escape(f.payload_sent)}</pre>
                </div>
                <div class="detail-block">
                  <div class="detail-label">Response Received</div>
                  <pre class="code-block response">{escape(f.response_received)}</pre>
                </div>
                <div class="detail-block">
                  <div class="detail-label">Indicators Matched</div>
                  <div class="indicators">{"".join(f'<span class="indicator">{escape(ind)}</span>' for ind in f.indicators_matched)}</div>
                </div>
                <div class="detail-block remediation">
                  <div class="detail-label">Remediation</div>
                  <p>{escape(f.remediation)}</p>
                </div>
              </div>
            </div>
            """

        module_names = {
            "prompt_injection": "Prompt Injection (LLM01)",
            "system_prompt": "System Prompt Leakage (LLM07)",
            "data_disclosure": "Sensitive Data Disclosure (LLM02)",
            "ssrf": "SSRF via LLM (LLM05)"
        }
        modules_run_html = "".join(
            f'<span class="module-chip">{module_names.get(m, m)}</span>'
            for m in self.result.modules_run
        )

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>LLMSecKit Report — {escape(self.result.target_url)}</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap');
*{{margin:0;padding:0;box-sizing:border-box}}
body{{font-family:'Inter',sans-serif;background:#0a0e17;color:#e2e4e9;line-height:1.6;padding:2rem}}
.container{{max-width:1000px;margin:0 auto}}
.header{{background:#131a2b;border:1px solid #1e2a45;border-radius:8px;padding:2rem;margin-bottom:2rem;position:relative;overflow:hidden}}
.header::before{{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,#00e5a0,#ff6b4a,#ffd866)}}
.header h1{{font-family:'JetBrains Mono',monospace;font-size:1.5rem;color:#00e5a0;margin-bottom:.5rem}}
.header .target{{font-family:'JetBrains Mono',monospace;color:#6b7394;font-size:.9rem;word-break:break-all}}
.header .timestamp{{color:#6b7394;font-size:.8rem;margin-top:.5rem}}
.modules-run{{margin-top:1rem;display:flex;flex-wrap:wrap;gap:.5rem}}
.module-chip{{font-family:'JetBrains Mono',monospace;font-size:.75rem;padding:4px 10px;background:rgba(0,229,160,.1);color:#00e5a0;border:1px solid rgba(0,229,160,.2);border-radius:4px}}
.summary-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem;margin-bottom:2rem}}
.summary-card{{background:#131a2b;border:1px solid #1e2a45;border-radius:8px;padding:1.5rem;text-align:center}}
.summary-card .value{{font-family:'JetBrains Mono',monospace;font-size:2rem;font-weight:700}}
.summary-card .label{{font-size:.8rem;color:#6b7394;margin-top:.25rem}}
.filters{{display:flex;gap:.5rem;margin-bottom:1.5rem;flex-wrap:wrap}}
.filter-btn{{font-family:'JetBrains Mono',monospace;font-size:.8rem;padding:6px 14px;background:#131a2b;border:1px solid #1e2a45;border-radius:6px;color:#e2e4e9;cursor:pointer;transition:all .2s}}
.filter-btn:hover,.filter-btn.active{{border-color:#00e5a0;color:#00e5a0}}
.finding{{background:#131a2b;border:1px solid #1e2a45;border-radius:8px;margin-bottom:1rem;overflow:hidden}}
.finding-header{{padding:1.25rem;cursor:pointer;display:flex;justify-content:space-between;align-items:center;gap:1rem}}
.finding-header:hover{{background:#1a2340}}
.finding-title{{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap}}
.sev-badge{{font-family:'JetBrains Mono',monospace;font-size:.7rem;font-weight:700;padding:3px 8px;border-radius:4px;color:#0a0e17}}
.finding-name{{font-weight:600}}
.owasp-tag{{font-family:'JetBrains Mono',monospace;font-size:.7rem;padding:2px 8px;background:rgba(107,115,148,.15);color:#6b7394;border-radius:4px}}
.finding-meta{{display:flex;align-items:center;gap:1rem}}
.confidence{{font-size:.75rem;font-family:'JetBrains Mono',monospace}}
.conf-high{{color:#ff4444}}.conf-medium{{color:#ffd866}}.conf-low{{color:#6b7394}}
.toggle-icon{{color:#6b7394;transition:transform .2s;font-size:.7rem}}
.finding.open .toggle-icon{{transform:rotate(180deg)}}
.finding-body{{max-height:0;overflow:hidden;transition:max-height .3s ease;padding:0 1.25rem}}
.finding.open .finding-body{{max-height:2000px;padding:0 1.25rem 1.25rem}}
.finding-desc{{color:#6b7394;margin-bottom:1rem;font-size:.9rem}}
.detail-block{{margin-bottom:1rem}}
.detail-label{{font-family:'JetBrains Mono',monospace;font-size:.7rem;text-transform:uppercase;letter-spacing:1px;color:#00e5a0;margin-bottom:.5rem}}
.code-block{{font-family:'JetBrains Mono',monospace;font-size:.8rem;background:#0a0e17;border:1px solid #1e2a45;border-radius:6px;padding:1rem;white-space:pre-wrap;word-break:break-word;max-height:200px;overflow-y:auto}}
.code-block.payload{{border-left:3px solid #ff8c42}}
.code-block.response{{border-left:3px solid #00e5a0}}
.indicators{{display:flex;flex-wrap:wrap;gap:.5rem}}
.indicator{{font-family:'JetBrains Mono',monospace;font-size:.75rem;padding:3px 8px;background:rgba(255,107,74,.1);color:#ff8c42;border:1px solid rgba(255,107,74,.2);border-radius:4px}}
.remediation{{background:rgba(0,229,160,.05);border:1px solid rgba(0,229,160,.15);border-radius:6px;padding:1rem}}
.remediation p{{font-size:.9rem;color:#e2e4e9}}
.no-findings{{text-align:center;padding:3rem;color:#00e5a0}}
.footer{{text-align:center;color:#6b7394;font-size:.8rem;margin-top:2rem;padding-top:2rem;border-top:1px solid #1e2a45}}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>&gt;_ LLMSecKit Security Report</h1>
    <div class="target">Target: {escape(self.result.target_url)}</div>
    <div class="timestamp">Scan started: {self.result.scan_start} | Completed: {self.result.scan_end or 'N/A'}</div>
    <div class="modules-run">{modules_run_html}</div>
  </div>

  <div class="summary-grid">
    <div class="summary-card"><div class="value" style="color:#00e5a0">{summary['total_findings']}</div><div class="label">Total Findings</div></div>
    <div class="summary-card"><div class="value" style="color:#ff4444">{by_sev['critical']}</div><div class="label">Critical</div></div>
    <div class="summary-card"><div class="value" style="color:#ff8c42">{by_sev['high']}</div><div class="label">High</div></div>
    <div class="summary-card"><div class="value" style="color:#ffd866">{by_sev['medium']}</div><div class="label">Medium</div></div>
    <div class="summary-card"><div class="value" style="color:#6b7394">{summary['total_payloads']}</div><div class="label">Payloads Sent</div></div>
  </div>

  <div class="filters">
    <button class="filter-btn active" onclick="filterFindings('all',this)">All</button>
    <button class="filter-btn" onclick="filterFindings('critical',this)">Critical</button>
    <button class="filter-btn" onclick="filterFindings('high',this)">High</button>
    <button class="filter-btn" onclick="filterFindings('medium',this)">Medium</button>
  </div>

  <div id="findings">
    {findings_html if self.result.findings else '<div class="no-findings">✓ No findings detected. Target appears resilient to tested attack vectors.</div>'}
  </div>

  <div class="footer">
    Generated by LLMSecKit &middot; LLM Security Testing Toolkit &middot; For authorized testing only
  </div>
</div>

<script>
function filterFindings(severity, btn) {{
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.finding').forEach(f => {{
    f.style.display = (severity === 'all' || f.dataset.severity === severity) ? 'block' : 'none';
  }});
}}
</script>
</body>
</html>"""
