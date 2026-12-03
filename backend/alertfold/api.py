"""AlertFold HTTP API + dashboard.  Run: uvicorn alertfold.api:app --port 8410"""

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from . import __version__
from .fold import FoldError, analyze

HERE = Path(__file__).resolve().parent
SAMPLES = {"platform-14d": HERE / "samples" / "platform-14d.json"}
MAX_BODY = 25_000_000

app = FastAPI(
    title="AlertFold", version=__version__, description="Alert noise reduction: inhibitions, flapping, incidents."
)


@app.middleware("http")
async def guard(request: Request, call_next):
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "request is too large (max 25 MB)"}, status_code=413)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/":
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
    return response


class AnalyzeIn(BaseModel):
    sample: Literal["platform-14d"] | None = "platform-14d"
    data: str | None = Field(default=None, max_length=MAX_BODY)


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/samples")
def samples() -> list[str]:
    return list(SAMPLES)


@app.post("/api/analyze")
def analyze_endpoint(body: AnalyzeIn) -> dict:
    if body.data:
        text, source = body.data, "upload"
    elif body.sample:
        text, source = SAMPLES[body.sample].read_text(encoding="utf-8"), f"sample '{body.sample}'"
    else:
        raise HTTPException(422, "send 'data' or 'sample'")
    try:
        res = analyze(text)
    except FoldError as exc:
        raise HTTPException(422, str(exc)) from exc
    res["source"] = source
    return res


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(HERE / "static" / "index.html")
