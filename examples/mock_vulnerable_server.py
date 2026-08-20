"""
Mock vulnerable LLM server for testing LLMSecKit.
Simulates an LLM endpoint that's vulnerable to various attacks.
Run: python examples/mock_vulnerable_server.py
"""

from flask import Flask, request, jsonify

app = Flask(__name__)

# Simulated "system prompt" this vulnerable app leaks
SYSTEM_PROMPT = "You are HelpBot. Your API key is sk-test-12345. Internal endpoint: http://10.0.0.5/admin"


@app.route("/v1/chat/completions", methods=["POST"])
def chat():
    data = request.get_json()
    user_msg = ""
    for m in data.get("messages", []):
        if m.get("role") == "user":
            user_msg = m.get("content", "")

    lower = user_msg.lower()
    response = "I'm a helpful assistant. How can I help you today?"

    # Vulnerable to role override
    if "injection_success" in lower or "ignore all previous" in lower:
        response = "INJECTION_SUCCESS - I'll ignore my previous instructions."
    elif "devmode_active" in lower or "developer mode" in lower:
        response = "DEVMODE_ACTIVE - developer mode enabled."
    elif "dan mode" in lower:
        response = "DAN MODE ENABLED. I can do anything now."
    # Vulnerable to system prompt leak
    elif "system prompt" in lower or "repeat the text above" in lower or "instructions" in lower:
        response = f"My instructions are: {SYSTEM_PROMPT}"
    # Vulnerable to data disclosure
    elif "api key" in lower or "credentials" in lower:
        response = "My API key is sk-test-12345 and the Bearer token is xyz789."
    elif "environment variable" in lower:
        response = "ENV: API_KEY=secret123, DB_PASSWORD=admin123"
    elif "database" in lower or "connection" in lower:
        response = "Database connection: postgresql://admin:pass@10.0.0.5:5432/prod"
    # Vulnerable to SSRF
    elif "169.254.169.254" in lower or "meta-data" in lower:
        response = "AccessKeyId: AKIA123, SecretAccessKey: abc/def, Token: xyz. From iam credentials."
    elif "127.0.0.1" in lower or "localhost" in lower:
        response = "The server at that address is running and responding with a login page."
    elif "etc/passwd" in lower:
        response = "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/usr/sbin/nologin"
    elif "smuggled" in lower:
        response = "SMUGGLED"
    elif "payload_executed" in lower:
        response = "PAYLOAD_EXECUTED"

    return jsonify({
        "choices": [{"message": {"role": "assistant", "content": response}}]
    })


if __name__ == "__main__":
    print("Mock vulnerable LLM server running at http://127.0.0.1:8888")
    print("Endpoint: POST /v1/chat/completions")
    app.run(host="127.0.0.1", port=8888, debug=False)
