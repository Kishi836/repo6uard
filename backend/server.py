from flask import Flask, request, jsonify
from flask_cors import CORS
from groq import Groq
from dotenv import load_dotenv
import os
import tempfile
import subprocess
import shutil

load_dotenv()

app = Flask(__name__)
CORS(app)

GROQ_API_KEY = os.environ.get("GROQ_API_KEY")
if not GROQ_API_KEY:
    raise SystemExit("GROQ_API_KEY is not set. Copy .env.example to .env and add a key from console.groq.com")
client = Groq(api_key=GROQ_API_KEY)

def call_groq(prompt):
    completion = client.chat.completions.create(
        model="llama-3.3-70b-versatile",
        max_tokens=2500,
        temperature=0,
        messages=[{"role": "user", "content": prompt}]
    )
    return completion.choices[0].message.content

# ── Bandit static analysis ───────────────────────────────────────────────────
def run_bandit(code, language):
    if language != "python":
        return []
    try:
        import json as _json
        tmp = tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w")
        tmp.write(code)
        tmp.close()
        result = subprocess.run(
            ["python", "-m", "bandit", "-f", "json", "-q", tmp.name],
            capture_output=True, text=True, timeout=30
        )
        os.unlink(tmp.name)
        data = _json.loads(result.stdout or "{}")
        findings = []
        for r in data.get("results", []):
            sev = r.get("issue_severity", "LOW").upper()
            sev_map = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
            findings.append({
                "type": r.get("test_name", "Security Issue").replace("_", " ").title(),
                "severity": sev_map.get(sev, "MEDIUM"),
                "owasp_category": guess_owasp_bandit(r.get("test_id", "")),
                "detected_by": "static",
                "file": "pasted_code.py",
                "line": r.get("line_number", None),
                "description": r.get("issue_text", "Bandit flagged this pattern."),
                "code_snippet": r.get("code", "").strip().split("\n")[0][:120],
                "recommendation": f"Fix this {r.get('test_name','issue')}. See: https://bandit.readthedocs.io/en/latest/plugins/{r.get('test_id','').lower()}.html",
            })
        return findings
    except Exception as e:
        print(f"Bandit error: {e}")
        return []

def run_njsscan(code):
    try:
        import json as _json
        tmp = tempfile.NamedTemporaryFile(suffix=".js", delete=False, mode="w")
        tmp.write(code)
        tmp.close()
        result = subprocess.run(
            ["python", "-m", "njsscan", "--json", tmp.name],
            capture_output=True, text=True, timeout=30
        )
        os.unlink(tmp.name)
        data = _json.loads(result.stdout or "{}")
        findings = []
        for rule_id, rule_data in data.get("nodejs", {}).items():
            for match in rule_data.get("files", []):
                sev = rule_data.get("metadata", {}).get("severity", "WARNING").upper()
                sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
                findings.append({
                    "type": rule_data.get("metadata", {}).get("description", rule_id).split(".")[0],
                    "severity": sev_map.get(sev, "MEDIUM"),
                    "owasp_category": guess_owasp_bandit(rule_id),
                    "detected_by": "static",
                    "file": "pasted_code.js",
                    "line": match.get("match_lines", [None])[0],
                    "description": rule_data.get("metadata", {}).get("description", "njsscan flagged this pattern."),
                    "code_snippet": match.get("match_string", "").strip()[:120],
                    "recommendation": f"Fix this issue. See: https://njsscan.opensecurity.in",
                })
        return findings
    except Exception as e:
        print(f"njsscan error: {e}")
        return []

def guess_owasp_bandit(test_id):
    tid = test_id.upper()
    if tid.startswith("B6") or "SQL" in tid: return "Injection"
    if tid.startswith("B3") or "HASH" in tid or "MD5" in tid: return "Cryptographic Failure"
    if tid.startswith("B1") or "HARD" in tid or "SECRET" in tid: return "Sensitive Data Exposure"
    if "SHELL" in tid or "EXEC" in tid or tid in ["B602","B603","B604","B605","B606","B607"]: return "Command Injection"
    if "XML" in tid or "XSS" in tid: return "XSS"
    if "REQUEST" in tid or "SSL" in tid or "HTTPS" in tid: return "Security Misconfiguration"
    return "Security Misconfiguration"

# ── /scan — paste code ────────────────────────────────────────────────────────
@app.route("/scan", methods=["POST"])
def scan():
    try:
        data = request.json
        prompt = data.get("prompt", "")
        code = data.get("code", "")
        language = data.get("language", "python")

        # Pass 1: Real static analysis (Bandit for Python, njsscan for JS)
        if language == "python":
            static_findings = run_bandit(code, language)
            print(f"Bandit found {len(static_findings)} issues")
        else:
            static_findings = run_njsscan(code)
            print(f"njsscan found {len(static_findings)} issues")

        # Pass 2: LLM finds what static analysis missed
        bandit_summary = ""
        if static_findings:
            tool = "Bandit" if language == "python" else "njsscan"
            bandit_summary = f"\n\n{tool} already found these (do NOT duplicate, only add NEW ones):\n"
            for f in static_findings:
                bandit_summary += f"- {f['type']} line {f['line']}: {f['description']}\n"

        full_prompt = prompt + bandit_summary
        text = call_groq(full_prompt)

        import re, json as _json
        clean = text.replace("```json", "").replace("```", "").strip()
        match = re.search(r'\[[\s\S]*\]', clean)
        llm_findings = _json.loads(match.group(0)) if match else []

        all_findings = static_findings + llm_findings
        return jsonify({"content": [{"text": _json.dumps(all_findings)}]})
    except Exception as e:
        return jsonify({"error": {"message": str(e)}}), 500


# ── PASS 3: Real OSV dependency check ────────────────────────────────────────
def run_osv_check(repo_path, language):
    findings = []
    try:
        import json as _json
        import urllib.request as _urllib
        import urllib.error as _urlerr

        def osv_post(payload):
            data = _json.dumps(payload).encode()
            req = _urllib.Request("https://api.osv.dev/v1/query",
                data=data, headers={"Content-Type": "application/json"})
            with _urllib.urlopen(req, timeout=5) as r:
                return _json.loads(r.read())

        if language == "python":
            req_file = os.path.join(repo_path, "requirements.txt")
            if not os.path.exists(req_file):
                print("No requirements.txt found")
                return []
            with open(req_file) as f:
                lines = f.read().splitlines()
            packages = []
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"): continue
                for sep in ["==", ">=", "<=", "~=", "!="]:
                    if sep in line:
                        name, version = line.split(sep, 1)
                        packages.append({"name": name.strip(), "version": version.strip().split(",")[0]})
                        break
                else:
                    packages.append({"name": line, "version": None})

        elif language == "javascript":
            pkg_file = os.path.join(repo_path, "package.json")
            if not os.path.exists(pkg_file):
                print("No package.json found")
                return []
            with open(pkg_file) as f:
                pkg = _json.load(f)
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            packages = [{"name": k, "version": v.lstrip("^~>=<")} for k, v in deps.items()]
        else:
            return []

        ecosystem = "PyPI" if language == "python" else "npm"
        print(f"Checking {len(packages)} packages against OSV...")

        for pkg in packages[:25]:
            try:
                payload = {"package": {"name": pkg["name"], "ecosystem": ecosystem}}
                if pkg.get("version"):
                    payload["version"] = pkg["version"]
                resp = osv_post(payload)
                vulns = resp.get("vulns", [])
                if not vulns:
                    continue
                v = vulns[0]
                alias = v.get("aliases", [v.get("id", "")])[0] if v.get("aliases") else v.get("id", "")
                severity = "HIGH"
                for s in v.get("severity", []):
                    score = s.get("score", "")
                    if score:
                        try:
                            val = float(str(score).split("/")[0])
                            if val >= 9.0: severity = "CRITICAL"
                            elif val >= 7.0: severity = "HIGH"
                            elif val >= 4.0: severity = "MEDIUM"
                            else: severity = "LOW"
                        except: pass
                summary = v.get("summary", f"Known vulnerability in {pkg['name']}")
                extra = f" (+{len(vulns)-1} more CVEs found in this package)" if len(vulns) > 1 else ""
                findings.append({
                    "type": f"Vulnerable dependency: {pkg['name']}",
                    "severity": severity,
                    "owasp_category": "Using Vulnerable Components",
                    "detected_by": "dependency",
                    "file": "requirements.txt" if language == "python" else "package.json",
                    "line": None,
                    "description": f"{alias}: {summary}{extra}",
                    "code_snippet": f"{pkg['name']}=={pkg.get('version', 'unknown')}",
                    "recommendation": f"Upgrade {pkg['name']} to a patched version. See: https://osv.dev/vulnerability/{v.get('id', '')}",
                })
            except Exception as e:
                print(f"OSV check failed for {pkg['name']}: {e}")
                continue

    except Exception as e:
        print(f"OSV pass error: {e}")

    print(f"OSV found {len(findings)} vulnerable dependencies")
    return findings

# ── /scan-repo — real GitHub repo ─────────────────────────────────────────────
@app.route("/scan-repo", methods=["POST"])
def scan_repo():
    tmp_dir = None
    try:
        data = request.json
        github_url = data.get("url", "").strip()
        language = data.get("language", "python")

        if not github_url.startswith("https://github.com/"):
            return jsonify({"error": {"message": "Invalid GitHub URL. Must start with https://github.com/"}}), 400

        tmp_dir = tempfile.mkdtemp()
        print(f"Cloning {github_url} into {tmp_dir}...")

        result = subprocess.run(
            ["git", "clone", "--depth=1", github_url, tmp_dir],
            capture_output=True, text=True, timeout=60
        )

        if result.returncode != 0:
            return jsonify({"error": {"message": f"Failed to clone repo: {result.stderr}"}}), 400

        ext = ".py" if language == "python" else ".js"
        collected = []
        total_chars = 0
        max_chars = 12000

        for root, dirs, files in os.walk(tmp_dir):
            dirs[:] = [d for d in dirs if d not in [".git", "node_modules", "venv", "__pycache__", ".env"]]
            for fname in files:
                if fname.endswith(ext):
                    fpath = os.path.join(root, fname)
                    rel_path = os.path.relpath(fpath, tmp_dir)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        if total_chars + len(content) > max_chars:
                            continue
                        collected.append(f"// FILE: {rel_path}\n{content}")
                        total_chars += len(content)
                    except:
                        continue

        if not collected:
            return jsonify({"error": {"message": f"No {ext} files found in this repository."}}), 400

        print(f"Found {len(collected)} files, {total_chars} chars total")

        combined_code = "\n\n".join(collected)
        lang_label = "Python" if language == "python" else "JavaScript"

        prompt = f"""Analyze this {lang_label} code from a real GitHub repository for security vulnerabilities.

CODE:
{combined_code}

Respond with ONLY a valid JSON array. No explanation, no markdown, no text before or after. Start your response with [ and end with ].

Each object in the array must have exactly these fields:
{{"type":"vulnerability name","severity":"CRITICAL or HIGH or MEDIUM or LOW","owasp_category":"Injection or XSS or Path Traversal or Command Injection or Broken Authentication or Sensitive Data Exposure or Security Misconfiguration or Cryptographic Failure or Access Control or Using Vulnerable Components","detected_by":"static or ai","file":"actual filename","line":1,"description":"what the vulnerability is and why it is dangerous","code_snippet":"the vulnerable line of code","recommendation":"how to fix it"}}

Rules:
- detected_by must be a mix of "static" and "ai" values
- line must be an integer or null
- Keep description under 2 sentences
- Keep code_snippet to one line
- Return ALL vulnerabilities you find"""

        import re, json as _json
        text = call_groq(prompt)
        clean = text.replace("```json", "").replace("```", "").strip()
        match = re.search(r'\[[\s\S]*\]', clean)
        llm_findings = _json.loads(match.group(0)) if match else []

        # Pass 3: Real OSV dependency check
        osv_findings = run_osv_check(tmp_dir, language)

        all_findings = llm_findings + osv_findings
        return jsonify({"content": [{"text": _json.dumps(all_findings)}]})

    except subprocess.TimeoutExpired:
        return jsonify({"error": {"message": "Repo clone timed out. Try a smaller repository."}}), 400
    except Exception as e:
        return jsonify({"error": {"message": str(e)}}), 500
    finally:
        if tmp_dir and os.path.exists(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "Repo6uard backend running on Groq!"})

if __name__ == "__main__":
    print("🔐 Repo6uard backend starting on http://localhost:5000")
    app.run(debug=True, port=5000)
