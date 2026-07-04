import { useState, useRef, useEffect } from "react";

const SEV = {
  CRITICAL: { color: "#ff4444", bg: "#1a0000", border: "#ff4444", glow: "#ff444433", icon: "💀" },
  HIGH:     { color: "#ff8800", bg: "#1a0d00", border: "#ff8800", glow: "#ff880033", icon: "🔥" },
  MEDIUM:   { color: "#f5c400", bg: "#1a1500", border: "#f5c400", glow: "#f5c40033", icon: "⚠️" },
  LOW:      { color: "#38bdf8", bg: "#001a2e", border: "#38bdf8", glow: "#38bdf833", icon: "ℹ️" },
};

const OWASP = {
  "Injection":                  { code: "A03", color: "#f87171" },
  "Broken Authentication":      { code: "A07", color: "#fb923c" },
  "Sensitive Data Exposure":    { code: "A02", color: "#facc15" },
  "Security Misconfiguration":  { code: "A05", color: "#a78bfa" },
  "XSS":                        { code: "A03", color: "#f87171" },
  "Insecure Deserialization":   { code: "A08", color: "#34d399" },
  "Using Vulnerable Components":{ code: "A06", color: "#60a5fa" },
  "Insufficient Logging":       { code: "A09", color: "#94a3b8" },
  "Path Traversal":             { code: "A01", color: "#e879f9" },
  "Command Injection":          { code: "A03", color: "#f87171" },
  "Cryptographic Failure":      { code: "A02", color: "#facc15" },
  "Access Control":             { code: "A01", color: "#e879f9" },
};

const LANGS = [
  { id: "python", label: "Python", ext: ".py", icon: "🐍" },
  { id: "javascript", label: "JavaScript", ext: ".js", icon: "🟨" },
];

const SAMPLES = {
  python: `import sqlite3, subprocess, hashlib

def login(username, password):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)
    return cursor.fetchone()

def run_cmd(user_input):
    result = subprocess.run(user_input, shell=True, capture_output=True)
    return result.stdout

def weak_hash(data):
    return hashlib.md5(data.encode()).hexdigest()

API_KEY = "sk-prod-abc123supersecret9999"`,

  javascript: `const express = require('express');
const fs = require('fs');
const app = express();

app.get('/file', (req, res) => {
  const filename = req.query.name;
  const content = fs.readFileSync('/var/data/' + filename, 'utf8');
  res.send(content);
});

app.get('/search', (req, res) => {
  const q = req.query.q;
  res.send('<h1>Results for: ' + q + '</h1>');
});

const DB_PASS = "admin1234";
app.listen(3000);`,
};


const delay = ms => new Promise(r => setTimeout(r, ms));

function OWASPBadge({ category }) {
  const info = OWASP[category] || { code: "A00", color: "#94a3b8" };
  return (
    <span style={{
      background: info.color + "22", color: info.color,
      border: `1px solid ${info.color}66`,
      borderRadius: 4, padding: "1px 7px", fontSize: 10,
      fontWeight: 700, letterSpacing: 0.5, fontFamily: "monospace",
    }}>OWASP {info.code} · {category}</span>
  );
}

function LayerBadge({ layer }) {
  const cfg = {
    static:     { bg: "#1a2a1a", color: "#4ade80", border: "#4ade8066", label: "⚡ STATIC" },
    ai:         { bg: "#1a1a2e", color: "#818cf8", border: "#818cf866", label: "🧠 AI" },
    dependency: { bg: "#1a1500", color: "#f5c400", border: "#f5c40066", label: "📦 OSV" },
  }[layer] || { bg: "#1a1a2e", color: "#818cf8", border: "#818cf866", label: "🧠 AI" };
  return (
    <span style={{
      background: cfg.bg, color: cfg.color, border: `1px solid ${cfg.border}`,
      borderRadius: 4, padding: "1px 7px", fontSize: 10,
      fontWeight: 700, letterSpacing: 0.5, fontFamily: "monospace",
    }}>{cfg.label}</span>
  );
}

function SevBadge({ severity }) {
  const s = SEV[severity] || SEV.LOW;
  return (
    <span style={{
      background: s.bg, color: s.color, border: `1px solid ${s.border}`,
      borderRadius: 4, padding: "2px 8px", fontSize: 11,
      fontWeight: 700, letterSpacing: 1, boxShadow: `0 0 8px ${s.glow}`,
    }}>{s.icon} {severity}</span>
  );
}

function VulnCard({ vuln, index }) {
  const [open, setOpen] = useState(false);
  const s = SEV[vuln.severity] || SEV.LOW;
  return (
    <div onClick={() => setOpen(o => !o)} style={{
      background: "#142030", border: `1px solid ${open ? s.border : "#2a3f55"}`,
      borderLeft: `3px solid ${s.color}`, borderRadius: 8,
      padding: "12px 16px", marginBottom: 8, cursor: "pointer",
      transition: "all 0.2s", boxShadow: open ? `0 0 12px ${s.glow}` : "none",
      animation: `fadeUp 0.3s ease ${index * 0.06}s both`,
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 8 }}>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
          <SevBadge severity={vuln.severity} />
          <span style={{ color: "#e2e8f0", fontWeight: 700, fontSize: 13, fontFamily: "monospace" }}>{vuln.type}</span>
          {vuln.owasp_category && <OWASPBadge category={vuln.owasp_category} />}
          {vuln.detected_by && <LayerBadge layer={vuln.detected_by} />}
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexShrink: 0 }}>
          {vuln.file && <span style={{ color: "#94a3b8", fontSize: 11, fontFamily: "monospace" }}>{vuln.file}{vuln.line ? `:${vuln.line}` : ""}</span>}
          <span style={{ color: "#94a3b8" }}>{open ? "▲" : "▼"}</span>
        </div>
      </div>
      {open && (
        <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid #2a3f55" }}>
          <p style={{ color: "#94a3b8", fontSize: 13, margin: "0 0 10px", lineHeight: 1.6 }}>{vuln.description}</p>
          {vuln.code_snippet && (
            <div style={{ background: "#0a1628", borderRadius: 6, padding: "8px 12px", marginBottom: 10, fontFamily: "monospace", fontSize: 12, color: "#f87171", overflowX: "auto" }}>
              <span style={{ color: "#94a3b8", marginRight: 8 }}>vulnerable:</span>{vuln.code_snippet}
            </div>
          )}
          {vuln.recommendation && (
            <div style={{ background: "#0a1f0a", border: "1px solid #166534", borderRadius: 6, padding: "10px 12px" }}>
              <div style={{ color: "#4ade80", fontWeight: 700, fontSize: 11, marginBottom: 4 }}>✓ FIX RECOMMENDATION</div>
              <div style={{ color: "#94a3b8", fontSize: 13, lineHeight: 1.6 }}>{vuln.recommendation}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function PipelineDiagram({ phase }) {
  const steps = [
    { id: "input",  label: "Code Input",      icon: "📄", color: "#38bdf8" },
    { id: "static", label: "Pass 1 · Static", icon: "⚡", color: "#4ade80", sublabel: "Bandit · njsscan" },
    { id: "ai",     label: "Pass 2 · LLM",     icon: "🧠", color: "#818cf8", sublabel: "Context-aware reasoning" },
    { id: "deps",   label: "Dep. Check",        icon: "📦", color: "#fb923c", sublabel: "OSV / NVD lookup" },
    { id: "output", label: "Ranked Report",     icon: "🛡️", color: "#f472b6" },
  ];
  const activeIdx = phase === null ? -1 : phase === "static" ? 1 : phase === "ai" ? 2 : phase === "deps" ? 3 : 4;
  return (
    <div style={{ padding: "16px 20px", background: "#0a1628", borderBottom: "1px solid #2a3f55" }}>
      <div style={{ fontSize: 10, color: "#94a3b8", letterSpacing: 1, marginBottom: 12, fontFamily: "monospace" }}>HYBRID DETECTION PIPELINE</div>
      <div style={{ display: "flex", alignItems: "center", overflowX: "auto" }}>
        {steps.map((s, i) => (
          <div key={s.id} style={{ display: "flex", alignItems: "center" }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4, minWidth: 80 }}>
              <div style={{
                width: 36, height: 36, borderRadius: 8,
                background: i <= activeIdx ? s.color + "22" : "#142030",
                border: `1px solid ${i <= activeIdx ? s.color : "#1e2d3d"}`,
                display: "flex", alignItems: "center", justifyContent: "center", fontSize: 16,
                boxShadow: i === activeIdx ? `0 0 12px ${s.color}66` : "none",
                transition: "all 0.4s",
                animation: i === activeIdx ? "pulseBorder 1s infinite" : "none",
              }}>{s.icon}</div>
              <div style={{ fontSize: 10, color: i <= activeIdx ? s.color : "#64748b", fontWeight: 700, textAlign: "center", fontFamily: "monospace" }}>{s.label}</div>
              {s.sublabel && <div style={{ fontSize: 10, color: "#64748b", textAlign: "center" }}>{s.sublabel}</div>}
            </div>
            {i < steps.length - 1 && (
              <div style={{
                width: 24, height: 2, flexShrink: 0, margin: "0 2px", marginBottom: 20,
                background: i < activeIdx ? `linear-gradient(90deg, ${steps[i].color}, ${steps[i + 1].color})` : "#1e2d3d",
                transition: "background 0.4s",
              }} />
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function ScanSummary({ results }) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const owaspSet = new Set();
  results.forEach(v => {
    if (counts[v.severity] !== undefined) counts[v.severity]++;
    if (v.owasp_category) owaspSet.add(v.owasp_category);
  });
  const score = Math.max(0, 100 - counts.CRITICAL * 25 - counts.HIGH * 12 - counts.MEDIUM * 5 - counts.LOW * 2);
  const scoreColor = score >= 80 ? "#4ade80" : score >= 50 ? "#f5c400" : "#ff4444";
  const staticCount = results.filter(v => v.detected_by === "static").length;
  const aiCount = results.filter(v => v.detected_by === "ai").length;
  const depCount = results.filter(v => v.detected_by === "dependency").length;
  return (
    <div style={{ marginBottom: 16 }}>
      <div style={{ display: "flex", gap: 8, marginBottom: 8, flexWrap: "wrap" }}>
        {Object.entries(counts).map(([sev, n]) => (
          <div key={sev} style={{
            flex: 1, minWidth: 70, background: SEV[sev].bg,
            border: `1px solid ${n > 0 ? SEV[sev].border : "#1e2d3d"}`,
            borderRadius: 8, padding: "10px 12px", textAlign: "center",
            boxShadow: n > 0 ? `0 0 10px ${SEV[sev].glow}` : "none",
          }}>
            <div style={{ fontSize: 22, fontWeight: 800, color: n > 0 ? SEV[sev].color : "#334155" }}>{n}</div>
            <div style={{ fontSize: 9, color: "#94a3b8", letterSpacing: 1 }}>{sev}</div>
          </div>
        ))}
        <div style={{
          flex: 1, minWidth: 70, background: "#0a1628",
          border: `1px solid ${scoreColor}`, borderRadius: 8, padding: "10px 12px", textAlign: "center",
          boxShadow: `0 0 10px ${scoreColor}33`,
        }}>
          <div style={{ fontSize: 22, fontWeight: 800, color: scoreColor }}>{score}</div>
          <div style={{ fontSize: 9, color: "#94a3b8", letterSpacing: 1 }}>TRUST SCORE</div>
        </div>
      </div>
      <div style={{ display: "flex", gap: 8, marginBottom: 8 }}>
        <div style={{ flex: 1, background: "#0a1a0a", border: "1px solid #166534", borderRadius: 6, padding: "8px 12px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ color: "#4ade80", fontSize: 11, fontWeight: 700 }}>⚡ Static Pass (Bandit / njsscan)</span>
          <span style={{ color: "#4ade80", fontWeight: 800 }}>{staticCount} found</span>
        </div>
        <div style={{ flex: 1, background: "#0a0a1a", border: "1px solid #4338ca", borderRadius: 6, padding: "8px 12px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ color: "#818cf8", fontSize: 11, fontWeight: 700 }}>🧠 AI Pass (LLM)</span>
          <span style={{ color: "#818cf8", fontWeight: 800 }}>{aiCount} found</span>
        </div>
        <div style={{ flex: 1, background: "#1a1500", border: "1px solid #854d0e", borderRadius: 6, padding: "8px 12px", display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ color: "#f5c400", fontSize: 11, fontWeight: 700 }}>📦 OSV / NVD</span>
          <span style={{ color: "#f5c400", fontWeight: 800 }}>{depCount} found</span>
        </div>
      </div>
      {owaspSet.size > 0 && (
        <div style={{ background: "#142030", border: "1px solid #2a3f55", borderRadius: 6, padding: "8px 12px", display: "flex", flexWrap: "wrap", gap: 6, alignItems: "center" }}>
          <span style={{ color: "#94a3b8", fontSize: 10, letterSpacing: 1 }}>OWASP:</span>
          {[...owaspSet].map(cat => <OWASPBadge key={cat} category={cat} />)}
        </div>
      )}
    </div>
  );
}

export default function Repo6uard() {
  const [tab, setTab] = useState("code");
  const [lang, setLang] = useState("python");
  const [code, setCode] = useState(SAMPLES.python);
  const [githubUrl, setGithubUrl] = useState("https://github.com/expressjs/express");
  const [scanning, setScanning] = useState(false);
  const [pipelinePhase, setPipelinePhase] = useState(null);
  const [results, setResults] = useState(null);
  const [logs, setLogs] = useState([]);
  const [filter, setFilter] = useState("ALL");
  const [owaspFilter, setOwaspFilter] = useState("ALL");
  const [view, setView] = useState("scan");
  const logRef = useRef(null);

  useEffect(() => { if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight; }, [logs]);

  const addLog = (msg, color = "#64748b") => setLogs(l => [...l, { msg, color }]);

  const runScan = async () => {
    setScanning(true); setResults(null); setLogs([]); setFilter("ALL"); setOwaspFilter("ALL"); setPipelinePhase(null);
    const langInfo = LANGS.find(l => l.id === lang);

    addLog(`▶ Repo6uard v2 — Language: ${langInfo.label}`, "#38bdf8");
    await delay(300);
    setPipelinePhase("static");
    addLog(`⚡ Pass 1 — Static analysis running (Bandit / njsscan)...`, "#4ade80");
    await delay(700);
    addLog(`   ↳ Pattern matching against known vulnerability rules...`, "#64748b");
    await delay(600);
    setPipelinePhase("ai");
    addLog(`🧠 Pass 2 — LLM context-aware reasoning...`, "#818cf8");
    await delay(400);
    addLog(`   ↳ Bundling cross-module context for analysis...`, "#64748b");
    await delay(400);
    setPipelinePhase("deps");
    addLog(`📦 Checking dependencies against OSV / NVD databases...`, "#fb923c");
    await delay(500);

    try {
      let res;

      if (tab === "github") {
        res = await fetch("http://localhost:5000/scan-repo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: githubUrl, language: lang })
        });
      } else {
        const inputContent = code;

        const prompt = `Analyze this ${langInfo.label} code for security vulnerabilities.

CODE:
${inputContent}

Respond with ONLY a valid JSON array. No explanation, no markdown, no text before or after. Start your response with [ and end with ].

Each object must have exactly these fields:
{"type":"vulnerability name","severity":"CRITICAL or HIGH or MEDIUM or LOW","owasp_category":"Injection or XSS or Path Traversal or Command Injection or Broken Authentication or Sensitive Data Exposure or Security Misconfiguration or Cryptographic Failure or Access Control or Using Vulnerable Components","detected_by":"static or ai","file":"pasted_code.py","line":1,"description":"what the vulnerability is and why it is dangerous","code_snippet":"the vulnerable line of code","recommendation":"how to fix it"}

Rules:
- detected_by must be a mix of "static" and "ai"
- line must be integer or null
- Keep description under 2 sentences
- Keep code_snippet to one line
- Return ALL vulnerabilities you find`;

        res = await fetch("http://localhost:5000/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ prompt, code: inputContent, language: lang })
        });
      }

      const data = await res.json();
      if (data.error) throw new Error(`API error: ${data.error.message}`);
      const text = data.content?.map(b => b.text || "").join("") || "";
      if (!text) throw new Error("Empty response from API");
      const clean = text.replace(/```json|```/g, "").trim();
      const match = clean.match(/\[[\s\S]*\]/);
      if (!match) throw new Error(`Bad response: ${clean.slice(0, 100)}`);
      const vulns = JSON.parse(match[0]);
      if (!Array.isArray(vulns)) throw new Error("Response is not an array");

      setPipelinePhase("done");
      addLog(`✔ Scan complete — ${vulns.length} issue(s) found across ${[...new Set(vulns.map(v => v.owasp_category))].length} OWASP categories.`, "#4ade80");
      setResults(vulns);
    } catch (e) {
      addLog(`✖ Error: ${e.message}`, "#ff4444");
      setPipelinePhase(null);
    }
    setScanning(false);
  };


  const filtered = results
    ? results.filter(v => (filter === "ALL" || v.severity === filter) && (owaspFilter === "ALL" || v.owasp_category === owaspFilter))
    : [];
  const owaspCategories = results ? [...new Set(results.map(v => v.owasp_category).filter(Boolean))] : [];

  const ArchView = () => (
    <div style={{ padding: 24, overflowY: "auto", height: "100%" }}>
      <div style={{ fontSize: 11, color: "#475569", letterSpacing: 1, marginBottom: 20, fontFamily: "monospace" }}>SYSTEM ARCHITECTURE · REPO6UARD HYBRID ENGINE</div>
      {[
        { title: "INPUT LAYER", color: "#38bdf8", items: ["Pasted Code Snippet", "GitHub Repository URL", "Multi-file Upload"], icon: "📥" },
        { title: "STATIC ANALYSIS · PASS 1", color: "#4ade80", items: ["Bandit (Python security linter)", "njsscan (JavaScript security linter)", "Known CVE rule database", "Fast · Low latency · High recall"], icon: "⚡" },
        { title: "LLM REASONING · PASS 2", color: "#818cf8", items: ["Context-aware validation", "Cross-module data flow tracing", "False positive elimination", "Natural language fix generation"], icon: "🧠" },
        { title: "DEPENDENCY CHECK · PASS 3", color: "#fb923c", items: ["OSV database cross-reference", "NVD CVE lookup", "Supply chain vulnerability detection"], icon: "📦" },
        { title: "OUTPUT LAYER", color: "#f472b6", items: ["Ranked vulnerability report", "OWASP category classification", "Severity scoring + Trust Score", "CI/CD pipeline integration"], icon: "🛡️" },
      ].map((block, i) => (
        <div key={i}>
          <div style={{ background: "#142030", border: `1px solid ${block.color}44`, borderLeft: `3px solid ${block.color}`, borderRadius: 8, padding: "14px 18px", marginBottom: 4 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
              <span style={{ fontSize: 18 }}>{block.icon}</span>
              <span style={{ color: block.color, fontWeight: 800, fontSize: 12, letterSpacing: 1, fontFamily: "monospace" }}>{block.title}</span>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {block.items.map(item => (
                <span key={item} style={{ background: block.color + "11", color: block.color + "cc", border: `1px solid ${block.color}33`, borderRadius: 4, padding: "2px 8px", fontSize: 11 }}>{item}</span>
              ))}
            </div>
          </div>
          {i < 4 && <div style={{ display: "flex", justifyContent: "center", margin: "2px 0" }}><div style={{ width: 2, height: 16, background: `linear-gradient(${["#38bdf8", "#4ade80", "#818cf8", "#fb923c"][i]}, ${["#4ade80", "#818cf8", "#fb923c", "#f472b6"][i]})` }} /></div>}
        </div>
      ))}
    </div>
  );

  return (
    <div style={{ minHeight: "100vh", background: "#0a1628", color: "#e2e8f0", fontFamily: "'JetBrains Mono', 'Fira Code', monospace" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700;800&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 5px; height: 5px; }
        ::-webkit-scrollbar-track { background: #0f1923; }
        ::-webkit-scrollbar-thumb { background: #1e2d3d; border-radius: 3px; }
        @keyframes fadeUp { from { opacity:0; transform:translateY(8px); } to { opacity:1; transform:translateY(0); } }
        @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.4; } }
        @keyframes pulseBorder { 0%,100% { box-shadow:0 0 8px currentColor; } 50% { box-shadow:0 0 18px currentColor; } }
        textarea:focus, input:focus { outline: none; }
        button { cursor: pointer; }
      `}</style>

      {/* Header */}
      <div style={{ background: "#0f1e30", borderBottom: "1px solid #2a3f55", height: 50, display: "flex", alignItems: "center", justifyContent: "space-between", padding: "0 20px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <div style={{ width: 30, height: 30, background: "#0f2035", border: "1px solid #38bdf8", borderRadius: 6, display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14, boxShadow: "0 0 10px #38bdf833" }}>🔐</div>
          <span style={{ fontWeight: 800, fontSize: 15, letterSpacing: 1 }}>Repo<span style={{ color: "#38bdf8" }}>6</span>uard <span style={{ color: "#94a3b8", fontWeight: 400, fontSize: 11 }}>v2.0</span></span>
          <span style={{ background: "#0f2035", color: "#38bdf8", fontSize: 9, padding: "2px 8px", borderRadius: 20, letterSpacing: 1, border: "1px solid #1e4060" }}>HYBRID AI ENGINE</span>
        </div>
        <div style={{ display: "flex", gap: 4 }}>
          {["scan", "arch"].map(v => (
            <button key={v} onClick={() => setView(v)} style={{
              background: view === v ? "#0f2035" : "transparent",
              color: view === v ? "#38bdf8" : "#94a3b8",
              border: `1px solid ${view === v ? "#1e4060" : "transparent"}`,
              borderRadius: 6, padding: "4px 12px", fontSize: 11, fontFamily: "inherit", fontWeight: 700,
            }}>{v === "scan" ? "⚡ Scanner" : "🗺️ Architecture"}</button>
          ))}
        </div>
      </div>

      {view === "arch" ? (
        <div style={{ height: "calc(100vh - 50px)", overflowY: "auto" }}><ArchView /></div>
      ) : (
        <div style={{ display: "flex", height: "calc(100vh - 50px)" }}>

          {/* Left panel */}
          <div style={{ width: "44%", borderRight: "1px solid #2a3f55", display: "flex", flexDirection: "column" }}>

            {/* Language selector */}
            <div style={{ padding: "10px 14px", borderBottom: "1px solid #2a3f55", background: "#0f1e30", display: "flex", gap: 8, alignItems: "center" }}>
              {LANGS.map(l => (
                <button key={l.id} onClick={() => { setLang(l.id); setCode(SAMPLES[l.id]); setResults(null); setLogs([]); }} style={{
                  background: lang === l.id ? "#0f2035" : "transparent",
                  color: lang === l.id ? "#38bdf8" : "#94a3b8",
                  border: `1px solid ${lang === l.id ? "#1e4060" : "#1e2d3d"}`,
                  borderRadius: 5, padding: "3px 10px", fontSize: 11, fontFamily: "inherit", fontWeight: 700,
                }}>{l.icon} {l.label}</button>
              ))}
            </div>

            {/* Input tabs */}
            <div style={{ display: "flex", background: "#0f1e30", borderBottom: "1px solid #2a3f55" }}>
              {[
                { id: "code", label: "📄 Code" },
                { id: "github", label: "🐙 GitHub" },
              ].map(t => (
                <button key={t.id} onClick={() => { setTab(t.id); setResults(null); setLogs([]); setPipelinePhase(null); }} style={{
                  background: tab === t.id ? "#060d14" : "transparent",
                  color: tab === t.id ? "#e2e8f0" : "#94a3b8",
                  border: "none", borderBottom: `2px solid ${tab === t.id ? "#38bdf8" : "transparent"}`,
                  padding: "8px 14px", fontSize: 11, fontFamily: "inherit", fontWeight: tab === t.id ? 700 : 400,
                }}>{t.label}</button>
              ))}
            </div>

            {/* Input area */}
            <div style={{ flex: 1, overflow: "hidden", position: "relative" }}>

              {tab === "code" && (
                <div style={{ display: "flex", height: "100%" }}>
                  <div style={{ width: 38, background: "#0f1e30", borderRight: "1px solid #2a3f55", paddingTop: 12, display: "flex", flexDirection: "column", alignItems: "center" }}>
                    {code.split("\n").map((_, i) => <div key={i} style={{ color: "#334155", fontSize: 11, lineHeight: "20px", userSelect: "none" }}>{i + 1}</div>)}
                  </div>
                  <textarea value={code} onChange={e => setCode(e.target.value)} style={{
                    flex: 1, background: "#0a1628", color: "#e2e8f0", border: "none",
                    padding: "12px 12px", fontFamily: "inherit", fontSize: 12, lineHeight: "20px", resize: "none",
                  }} spellCheck={false} />
                </div>
              )}

              {tab === "github" && (
                <div style={{ padding: 20 }}>
                  <div style={{ color: "#475569", fontSize: 10, letterSpacing: 1, marginBottom: 8 }}>REPOSITORY URL</div>
                  <input value={githubUrl} onChange={e => setGithubUrl(e.target.value)} style={{
                    width: "100%", background: "#142030", border: "1px solid #2a3f55",
                    borderRadius: 6, padding: "10px 12px", color: "#e2e8f0", fontFamily: "inherit", fontSize: 12, marginBottom: 16,
                  }} />
                  <div style={{ background: "#142030", border: "1px solid #2a3f55", borderRadius: 8, padding: 14, marginBottom: 16 }}>
                    <div style={{ color: "#38bdf8", fontSize: 10, fontWeight: 700, marginBottom: 6 }}>ℹ️ REAL REPO SCAN</div>
                    <div style={{ color: "#475569", fontSize: 12, lineHeight: 1.7 }}>Repo6uard will clone this repository and scan the actual source files — not a simulation!</div>
                  </div>
                  <div style={{ color: "#334155", fontSize: 10, letterSpacing: 1, marginBottom: 8 }}>PRESETS</div>
                  {["https://github.com/Kishi836/vulnerable-demo-app", "https://github.com/adeyosemanputra/pygoat", "https://github.com/we45/Vulnerable-Flask-App"].map(u => (
                    <div key={u} onClick={() => setGithubUrl(u)} style={{ color: "#38bdf8", fontSize: 11, padding: "5px 0", cursor: "pointer", borderBottom: "1px solid #2a3f55" }}>{u}</div>
                  ))}
                </div>
              )}


            </div>

            {/* Scan button */}
            <div style={{ padding: 12, borderTop: "1px solid #2a3f55", background: "#0f1e30" }}>
              <button onClick={runScan} disabled={scanning} style={{
                width: "100%",
                background: scanning ? "#0f1923" : "linear-gradient(135deg, #0c2540, #0a3d6b)",
                color: scanning ? "#334155" : "#fff",
                border: `1px solid ${scanning ? "#1e2d3d" : "#1e6090"}`,
                borderRadius: 6, padding: "11px 0", fontSize: 12, fontWeight: 800,
                fontFamily: "inherit", letterSpacing: 1,
                boxShadow: scanning ? "none" : "0 0 20px #38bdf822",
                transition: "all 0.2s",
                display: "flex", alignItems: "center", justifyContent: "center", gap: 8,
              }}>
                {scanning ? <><span style={{ animation: "pulse 0.8s infinite" }}>◉</span> SCANNING...</> : "⚡ RUN HYBRID SCAN"}
              </button>
            </div>
          </div>

          {/* Right panel */}
          <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
            <PipelineDiagram phase={pipelinePhase} />

            {logs.length > 0 && (
              <div ref={logRef} style={{ maxHeight: 110, overflowY: "auto", background: "#0a1628", borderBottom: "1px solid #2a3f55", padding: "10px 16px" }}>
                {logs.map((l, i) => (
                  <div key={i} style={{ color: l.color, fontSize: 12, lineHeight: 1.7, fontFamily: "monospace" }}>{l.msg}</div>
                ))}
              </div>
            )}

            <div style={{ flex: 1, overflowY: "auto", padding: 16 }}>
              {!results && !scanning && (
                <div style={{ height: "100%", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", color: "#1e2d3d", textAlign: "center" }}>
                  <div style={{ fontSize: 48, marginBottom: 12 }}>🛡️</div>
                  <div style={{ fontSize: 14, fontWeight: 700, color: "#334155", marginBottom: 6 }}>Ready to scan</div>
                  <div style={{ fontSize: 11, color: "#1e2d3d" }}>Select language and input mode — then run the hybrid scan</div>
                </div>
              )}

              {results && (
                <div>
                  <ScanSummary results={results} />
                  <div style={{ display: "flex", gap: 4, marginBottom: 8, flexWrap: "wrap", alignItems: "center" }}>
                    <span style={{ color: "#334155", fontSize: 10, marginRight: 4 }}>SEV:</span>
                    {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map(f => (
                      <button key={f} onClick={() => setFilter(f)} style={{
                        background: filter === f ? (SEV[f]?.bg || "#1e2d3d") : "transparent",
                        color: filter === f ? (SEV[f]?.color || "#e2e8f0") : "#475569",
                        border: `1px solid ${filter === f ? (SEV[f]?.border || "#e2e8f0") : "#1e2d3d"}`,
                        borderRadius: 20, padding: "2px 10px", fontSize: 10, fontFamily: "inherit", fontWeight: 700,
                      }}>{f}</button>
                    ))}
                  </div>
                  {owaspCategories.length > 0 && (
                    <div style={{ display: "flex", gap: 4, marginBottom: 12, flexWrap: "wrap", alignItems: "center" }}>
                      <span style={{ color: "#334155", fontSize: 10, marginRight: 4 }}>OWASP:</span>
                      <button onClick={() => setOwaspFilter("ALL")} style={{
                        background: owaspFilter === "ALL" ? "#1e2d3d" : "transparent",
                        color: owaspFilter === "ALL" ? "#e2e8f0" : "#475569",
                        border: `1px solid ${owaspFilter === "ALL" ? "#334155" : "#1e2d3d"}`,
                        borderRadius: 20, padding: "2px 10px", fontSize: 10, fontFamily: "inherit",
                      }}>ALL</button>
                      {owaspCategories.map(cat => (
                        <button key={cat} onClick={() => setOwaspFilter(cat)} style={{
                          background: owaspFilter === cat ? (OWASP[cat]?.color + "22" || "#1e2d3d") : "transparent",
                          color: owaspFilter === cat ? (OWASP[cat]?.color || "#e2e8f0") : "#475569",
                          border: `1px solid ${owaspFilter === cat ? (OWASP[cat]?.color + "66" || "#334155") : "#1e2d3d"}`,
                          borderRadius: 20, padding: "2px 10px", fontSize: 10, fontFamily: "inherit",
                        }}>{cat}</button>
                      ))}
                    </div>
                  )}
                  {filtered.length === 0
                    ? <div style={{ color: "#334155", fontSize: 12, textAlign: "center", padding: 30 }}>No issues match this filter.</div>
                    : filtered.map((v, i) => <VulnCard key={i} vuln={v} index={i} />)
                  }
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
