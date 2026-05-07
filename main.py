"""Sysmon Config Builder — FastAPI Application."""

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import json

from backend.events import SYSMON_EVENTS, CONDITIONS, PRESETS
from backend.models import GenerateRequest
from backend.xml_builder import build_xml
from backend.log_reader import read_sysmon_logs, get_sysmon_status, read_current_sysmon_config
from backend.config_parser import parse_sysmon_xml
from pydantic import BaseModel
import os

PRESETS_FILE = os.path.join("data", "presets.json")

def load_presets():
    if os.path.exists(PRESETS_FILE):
        try:
            with open(PRESETS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    from backend.events import PRESETS as DEFAULT_PRESETS
    try:
        with open(PRESETS_FILE, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_PRESETS, f, indent=4, ensure_ascii=False)
    except Exception:
        pass
    return DEFAULT_PRESETS

def save_presets(presets_list):
    try:
        with open(PRESETS_FILE, "w", encoding="utf-8") as f:
            json.dump(presets_list, f, indent=4, ensure_ascii=False)
    except Exception:
        pass

class PresetModel(BaseModel):
    name: str
    description: str
    mitre: str
    rules: dict

app = FastAPI(title="Sysmon Config Builder")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# ─── Routes ───────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    current_presets = load_presets()
    return templates.TemplateResponse("index.html", {
        "request": request,
        "events": SYSMON_EVENTS,
        "conditions": CONDITIONS,
        "presets": current_presets,
        "events_json": json.dumps(SYSMON_EVENTS),
        "conditions_json": json.dumps(CONDITIONS),
        "presets_json": json.dumps(current_presets),
    })


@app.post("/generate")
async def generate_config(req: GenerateRequest):
    xml_content = build_xml(req)
    return {"xml": xml_content}


@app.post("/download")
async def download_config(req: GenerateRequest):
    xml_content = build_xml(req)
    return Response(
        content=xml_content,
        media_type="application/xml",
        headers={"Content-Disposition": "attachment; filename=sysmonconfig.xml"}
    )


@app.get("/events")
async def get_events():
    return SYSMON_EVENTS


@app.get("/api/presets")
async def api_get_presets():
    return load_presets()

@app.post("/api/presets")
async def api_add_preset(preset: PresetModel):
    presets = load_presets()
    presets.append(preset.dict())
    save_presets(presets)
    return {"success": True, "presets": presets}

@app.put("/api/presets/{idx}")
async def api_update_preset(idx: int, preset: PresetModel):
    presets = load_presets()
    if 0 <= idx < len(presets):
        presets[idx] = preset.dict()
        save_presets(presets)
        return {"success": True, "presets": presets}
    return {"success": False, "message": "Preset not found"}

@app.delete("/api/presets/{idx}")
async def api_delete_preset(idx: int):
    presets = load_presets()
    if 0 <= idx < len(presets):
        presets.pop(idx)
        save_presets(presets)
        return {"success": True, "presets": presets}
    return {"success": False, "message": "Preset not found"}


@app.get("/api/logs")
async def api_logs(max_events: int = 200, event_id: int | None = None):
    return read_sysmon_logs(max_events=min(max_events, 1000), event_id=event_id)


@app.get("/api/sysmon-status")
async def api_sysmon_status():
    return get_sysmon_status()


class XMLImportRequest(BaseModel):
    xml_content: str

@app.post("/api/import-xml")
async def api_import_xml(req: XMLImportRequest):
    return parse_sysmon_xml(req.xml_content)


@app.get("/api/current-config")
async def api_current_config():
    result = read_current_sysmon_config()
    if not result.get("success"):
        return result
    
    parsed = parse_sysmon_xml(result["config"])
    return parsed


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="localhost", port=8000, reload=True)
