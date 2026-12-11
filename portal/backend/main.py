from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from lab.orchestrator.config_loader import Config, PlatformError
from . import db, responses
from .routers import ai, cases, lab, splunk
from .services import cases_service, lab_service, splunk_service

ORIGINS = ["http://127.0.0.1:3000", "http://localhost:3000", "http://127.0.0.1:5173"]
LOCAL_ORIGINS = {*ORIGINS, "http://127.0.0.1:8001", "http://localhost:8001"}
DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"


@asynccontextmanager
async def lifespan(app):
    db.initialize()
    yield


app = FastAPI(title="DFIR Workbench", version="0.1", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS,
                   allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type"])
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"])


@app.middleware("http")
async def local_writes(request: Request, call_next):
    # Browsers can submit a simple POST even when CORS hides the response.
    if request.method in {"POST", "PUT", "DELETE"} and request.headers.get("origin") not in LOCAL_ORIGINS | {None}:
        return JSONResponse({"detail": "로컬 포털에서 요청하세요."}, status_code=403)
    return await call_next(request)


@app.exception_handler(PlatformError)
async def platform_error(request, exc):
    status = 502 if isinstance(exc, splunk_service.SplunkUnavailable) else 400
    return JSONResponse({"detail": str(exc)}, status_code=status)


@app.exception_handler(OSError)
async def infrastructure_error(request, exc):
    return JSONResponse({"detail": "실습 저장소와 도구의 연결 상태를 확인하세요."}, status_code=502)


@app.get("/api/health")
def health() -> responses.Health:
    return dict(status="ok", splunk_reachable=splunk_service.get_health()["reachable"],
                cases_count=len(cases_service.case_ids()), **lab_service.hot_usage(Config()))


for module in (cases, splunk, lab, ai):
    app.include_router(module.router, prefix="/api")


@app.get("/{resource:path}", include_in_schema=False)
def frontend(resource: str):
    root = DIST.resolve()
    index = root / "index.html"
    if resource.split("/", 1)[0].lower() == "api" or not index.is_file():
        raise HTTPException(404, "경로를 찾을 수 없습니다.")
    path = (root / resource).resolve()
    if not path.is_relative_to(root):
        raise HTTPException(404)
    if path.is_file() and path != index:
        return FileResponse(path)
    return FileResponse(index, headers={"Cache-Control": "no-cache, no-store, must-revalidate"})
