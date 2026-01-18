from flask import Flask, render_template, request
from datetime import datetime

app = Flask(__name__)

# XSS patterns with severity
xss_patterns = {
    "High": ["<script>", "</script>", "javascript:"],
    "Medium": ["onerror=", "onload=", "onclick="],
    "Low": ["alert(", "document.cookie"]
}

@app.route("/", methods=["GET", "POST"])
def index():
    result = ""
    severity = ""
    matched_patterns = []
    length = 0

    if request.method == "POST":
        user_input = request.form["inputText"]
        text = user_input.lower()
        length = len(user_input)

        for level, patterns in xss_patterns.items():
            for pattern in patterns:
                if pattern in text:
                    severity = level
                    matched_patterns.append(pattern)

        if matched_patterns:
            result = "❌ XSS Attack Detected"
            log_attack(user_input, severity, matched_patterns)
        else:
            result = "✅ Input is Safe"
            severity = "Safe"

    return render_template(
        "index.html",
        result=result,
        severity=severity,
        patterns=matched_patterns,
        length=length
    )

def log_attack(input_text, severity, patterns):
    with open("xss_logs.txt", "a") as file:
        file.write(f"\nTime: {datetime.now()}\n")
        file.write(f"Severity: {severity}\n")
        file.write(f"Input: {input_text}\n")
        file.write(f"Patterns: {patterns}\n")
        file.write("-" * 40)

if __name__ == "__main__":
    app.run(debug=True)
