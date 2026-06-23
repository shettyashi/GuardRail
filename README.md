# GuardRail AI

**Lightweight Python SAST microservice platform for catching AI-generated security vulnerabilities before they reach production.**
It is a tool which helps small business to make their websites more secure until they can afford proper engineering teams.
**DISCLAIMER: THIS TOOL HELPS YOU TO FLAG BASIC VULNERABILITIES AND DOES'NT MEAN THAT YOUR WEBSITE IS TRULY SECURE AFTER CORRECTING SINCE THERE IS NO SUCH THING AS FULLY-SECURE**

---

## What it does

GuardRail AI performs **static analysis** on Python code using the native `ast` module .Your code is *never executed*. It detects these critical vulnerability classes:

| Flaw | Detection method | Severity |
|---|---|---|
| SQL Injection | `ast.Call` on `cursor.execute()` with f-string or `+` concat arg | HIGH |
| Missing Auth | `ast.FunctionDef` with route decorator but no auth dependency | HIGH |
| Hardcoded Secrets | `ast.Assign` where name matches secret patterns + high Shannon entropy | HIGH |
| Broken Object Level Auth | Route handler accepts an object-level ID parameter, has auth present, but no ownership checks(`current_user.id != id`, etc.) in the function body | HIGH |
| Cross-Site Scripting (XSS) | `ast.Return` with f-string containing HTML tags, `HTMLResponse`/`Markup`/`mark_safe` bypassing autoescaping — including unsafe HTML returned via a helper function | HIGH |
| Missing Rate Limiting | Sensitive endpoint (`login`, `register`, `payment`, etc.) with no `@limiter.limit(...)` decorator or equivalent present | MEDIUM |
---

## Architecture

```
[ Streamlit UI :8501 ]
        │
        ▼  httpx async POST /api/v1/scan
[ FastAPI API :8000 ]
        │
        ▼  in-memory io.StringIO (zero persistence)
[ AST SecurityScanner (ast.NodeVisitor subclass) ]
```
---

## Quick start

### Local (two terminals)

```bash
# Terminal 1 – backend
pip install -r requirements.txt
uvicorn backend.main:app --reload --port 8000

# Terminal 2 – frontend
streamlit run frontend/app.py --server.port 8501
```

Open **http://localhost:8501** in your browser.

### Docker
In separate terminals run:
```bash
docker run -d -p 8000:8000 --name app-backend my-project-image uvicorn backend.main:app --host 0.0.0.0 --port 8000

docker run -d -p 8501:8501 --name app-frontend my-project-image streamlit run frontend/app.py --server.port 8501 --server.address 0.0.0.0
```

---

## API reference

### `POST /api/v1/scan`

**Request**
```json
{
  "source_code": "# your Python code here",
  "framework_context": "FastAPI"
}
```

**Response**
```json
{
  "execution_duration_ms": 1.23,
  "total_flaws_identified": 3,
  "vulnerabilities_list": [
    {
      "flaw_type": "SQL_INJECTION",
      "line_number": 14,
      "severity_level": "HIGH",
      "vulnerability_description": "f-string passed directly to cursor.execute()…",
      "remediation_patch": "cursor.execute(\"SELECT…\", (user_id,))"
    }
  ]
}
```

Interactive docs: **http://localhost:8000/docs**



## Project structure

```
guardrail-ai/
├── README.md
├── requirements.txt
├── Dockerfile
├── frontend/
│   └── app.py               # Streamlit UI
└── backend/
    ├── main.py              # FastAPI app + CORS
    ├── schemas.py           # Pydantic data contracts
    └── engine/
        ├── __init__.py
        └── core_scanner.py  # ast.NodeVisitor subclass
```
