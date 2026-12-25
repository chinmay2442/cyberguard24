"""FastAPI backend. Run from the project root: uvicorn backend.main:app --reload"""
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend import advanced_checks, detector
from backend.ollama_analyzer import DEFAULT_MODEL, analyze_with_ollama
from backend.pdf_report import make_report

DB_PATH = Path(__file__).resolve().parent.parent / "cyberguard_logs.db"
MAX_BYTES = 5 * 1024 * 1024

app = FastAPI(title="CyberGuard API")
# Only local pages and browser extensions may call the API (not random websites)
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"(chrome-extension://.*|http://(localhost|127\.0\.0\.1)(:\d+)?)",
    allow_methods=["*"],
    allow_headers=["*"],
)


@contextmanager
def database():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    try:
        with connection:  # commits automatically
            yield connection
    finally:
        connection.close()


with database() as db:
    db.execute("""CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, kind TEXT,
        content TEXT, score INTEGER, label TEXT, result TEXT)""")


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    use_ai: bool = True
    use_whois: bool = False
    model: str = DEFAULT_MODEL


class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    use_ai: bool = True
    model: str = DEFAULT_MODEL


def finish(kind, content, rule, use_ai, model):
    """Add the AI opinion, save the log and return the result."""
    ai = analyze_with_ollama(f"Type: {kind}\n{content}", model) if use_ai else None
    result = detector.build_result(rule, ai)
    result["ai_requested"] = use_ai
    # Mask long numbers (cards, accounts, phones) before saving
    stored = re.sub(r"\d{8,}", "[number hidden]", content[:1500])
    with database() as db:
        cursor = db.execute(
            "INSERT INTO logs (created_at, kind, content, score, label, result) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), kind, stored,
             result["score"], result["label"], json.dumps(result)),
        )
        result["log_id"] = cursor.lastrowid
    result["content"] = content
    return result


def read_upload(file: UploadFile) -> bytes:
    data = file.file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(400, "File is empty or larger than 5 MB")
    return data


def url_rules(url, use_whois):
    rule = detector.analyze_url(url)
    if use_whois:
        extra = advanced_checks.domain_checks(url)
        rule = {"score": min(100, rule["score"] + extra["score"]),
                "reasons": rule["reasons"] + extra["reasons"]}
    return rule


@app.post("/analyze/url")
def analyze_url(request: URLRequest):
    rule = url_rules(request.url, request.use_whois)
    return finish("url", request.url, rule, request.use_ai, request.model)


@app.post("/analyze/text")
def analyze_text(request: TextRequest):
    rule = detector.analyze_text(request.text)
    return finish("text", request.text, rule, request.use_ai, request.model)


@app.post("/analyze/qr")
def analyze_qr(file: UploadFile = File(...), use_ai: bool = Form(True), model: str = Form(DEFAULT_MODEL)):
    try:
        content = advanced_checks.decode_qr(read_upload(file))
    except ValueError as error:
        raise HTTPException(400, str(error))
    is_link = content.lower().startswith(("http://", "https://", "www."))
    rule = detector.analyze_url(content) if is_link else detector.analyze_text(content)
    return finish("qr", content, rule, use_ai, model)


@app.post("/analyze/screenshot")
def analyze_screenshot(file: UploadFile = File(...), use_ai: bool = Form(True), model: str = Form(DEFAULT_MODEL)):
    try:
        content = advanced_checks.extract_text(read_upload(file))
    except ValueError as error:
        raise HTTPException(400, str(error))
    return finish("screenshot", content, detector.analyze_text(content), use_ai, model)


@app.post("/analyze/eml")
def analyze_eml(file: UploadFile = File(...), use_ai: bool = Form(True), model: str = Form(DEFAULT_MODEL)):
    try:
        parsed = advanced_checks.analyze_eml(read_upload(file))
    except ValueError as error:
        raise HTTPException(400, str(error))
    return finish("eml", parsed.pop("text"), parsed, use_ai, model)


@app.get("/logs")
def logs(limit: int = 100):
    with database() as db:
        rows = db.execute(
            "SELECT id, created_at, kind, score, label, content FROM logs ORDER BY id DESC LIMIT ?",
            (max(1, min(limit, 500)),),
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/report/pdf")
def report(log_id: int):
    with database() as db:
        row = db.execute("SELECT * FROM logs WHERE id = ?", (log_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "No log with that ID")
    log = dict(row)
    log["result"] = json.loads(log["result"])
    return Response(make_report(log), media_type="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=cyberguard_{log_id}.pdf"})
