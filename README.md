# Repo6uard

Hybrid vulnerability scanner: real static analysis plus an LLM reasoning pass, with dependency checks against OSV. Paste code or point it at a public GitHub repo; it returns findings ranked by severity and mapped to OWASP Top 10 categories.

Built for CIE Ignite Phase 2 at PES University (team of 6).

## How it works

**Paste-code scan** (`POST /scan`)

1. **Static pass**: [Bandit](https://bandit.readthedocs.io) for Python, [njsscan](https://github.com/ajinabraham/njsscan) for JavaScript. Real tool output, parsed and normalised.
2. **LLM pass**: Groq (`llama-3.3-70b-versatile`) reviews the same code with the static findings in context, instructed to report only what the tools missed. This catches logic-level issues (auth flaws, unsafe patterns static rules don't cover) without duplicating the static results.
3. Findings are merged, tagged `static` or `ai`, and mapped to OWASP categories.

**Repo scan** (`POST /scan-repo`)

1. Shallow-clones a public GitHub repo, collects `.py` or `.js` sources (capped at 12k chars).
2. LLM pass over the collected code.
3. **Dependency pass**: parses `requirements.txt` / `package.json` and queries the [OSV.dev](https://osv.dev) database for known CVEs, with severity derived from CVSS scores.

The React frontend renders the merged findings as a ranked report: severity, OWASP category, offending line, and a concrete fix per finding.

## Stack

- **Backend**: Flask + Bandit + njsscan + OSV API + Groq SDK (`backend/`)
- **Frontend**: React 19 + Vite (`frontend/`)

## Running it

Backend:

```bash
cd backend
pip install -r requirements.txt
cp .env.example .env   # add your key from console.groq.com
python server.py       # http://localhost:5000
```

Frontend:

```bash
cd frontend
npm install
npm run dev            # http://localhost:5173
```

## Status

Prototype from the Ignite programme. Known limits: repo scan caps collected source at 12k chars, OSV pass checks the first 25 dependencies, and LLM findings depend on model output quality. The sample snippets in the UI contain intentionally vulnerable code (hardcoded fake keys, SQL injection, `shell=True`) used as demo input.
