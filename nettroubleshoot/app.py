"""FastAPI service: run the structured workflow on an authorised target and return the trace, causes and report."""
from __future__ import annotations

import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, checks, workflow
from .report import explain, markdown_report
from .rootcause import diagnose
from .scope import ScopeError, check_target

STATIC = Path(__file__).parent / "static"
MAX_REPORTS = 100


class DiagnoseIn(BaseModel):
    target: str = Field(min_length=1, max_length=253, description="hostname or IP inside the authorised scope")
    port: int | None = Field(default=None, ge=1, le=65535)
    address: str | None = Field(default=None, max_length=64, description="optional known IP for the target, used when the name fails")
    use_local_model: bool = False


def create_app(local_fn=None, icmp_fn=None, tcp_fn=None, dns_fn=None) -> FastAPI:
    app = FastAPI(title="Intelligent Network Troubleshooter", version=__version__)
    reports: OrderedDict[str, str] = OrderedDict()
    kw = {"local_fn": local_fn, "icmp_fn": icmp_fn, "tcp_fn": tcp_fn, "dns_fn": dns_fn}

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "scope": "private, loopback and link-local targets"}

    @app.get("/api/local")
    def local():
        r = (local_fn or checks.local_network)()
        return r.to_dict()

    @app.post("/api/diagnose")
    def diagnose_target(req: DiagnoseIn):
        # Syntax and literal-IP scope are checked here. Names are resolved by the workflow, which refuses to probe any
        # address outside scope; a name that does not resolve is a diagnosis result, not an input error.
        try:
            check_target(req.target)
            if req.address:
                check_target(req.address)
        except ScopeError as exc:
            raise HTTPException(422, str(exc))
        run = workflow.run(req.target, req.port, known_ip=req.address, **kw)
        steps = run["steps"]
        causes = [c.__dict__ for c in diagnose(run["_steps"])]
        expl = explain(req.target, steps, causes, use_llm=req.use_local_model)
        md = markdown_report(req.target, req.port, run["target_ip"], run["gateway"], steps, causes, expl)
        rid = uuid.uuid4().hex[:10]
        reports[rid] = md
        if len(reports) > MAX_REPORTS:
            reports.popitem(last=False)
        return {"id": rid, "target": req.target, "port": req.port, "target_ip": run["target_ip"], "gateway": run["gateway"],
                "steps": steps, "causes": causes, "explanation": expl, "report_url": f"/api/reports/{rid}.md"}

    @app.get("/api/reports/{rid}.md", response_class=PlainTextResponse)
    def report(rid: str):
        if rid not in reports:
            raise HTTPException(404, "report not found")
        return PlainTextResponse(reports[rid], media_type="text/markdown; charset=utf-8")

    if (STATIC / "index.html").exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

        @app.get("/")
        def index():
            return FileResponse(STATIC / "index.html")
    return app
