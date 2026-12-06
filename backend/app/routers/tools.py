from __future__ import annotations

from fastapi import APIRouter

from ..config import EXTERNAL_TOOLS, detect_editor, detect_terminal, find_rockyou
from ..process_utils import tool_available

router = APIRouter(prefix="/api/tools", tags=["tools"])


@router.get("/status")
def status():
    tools = {name: tool_available(name) for name in EXTERNAL_TOOLS}
    missing_pkgs = sorted({EXTERNAL_TOOLS[n] for n, ok in tools.items() if not ok})
    return {
        "tools": tools,
        "missing_packages": missing_pkgs,
        "terminal": detect_terminal(),
        "editor": detect_editor(),
        "rockyou": find_rockyou(),
    }
