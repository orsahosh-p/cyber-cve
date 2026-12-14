import logging
import re

from fastapi import APIRouter
from fastapi.responses import FileResponse

from server import config
from engine.exceptions import NotFoundError

router = APIRouter(prefix="/downloads", tags=["downloads"])
logger = logging.getLogger(__name__)

DMG_RE = re.compile(r"^cyber-cve-(\d+\.\d+\.\d+)\.dmg$")
REQUIREMENTS = "MacBook with Apple silicon (M1 or later, MacBook Neo), macOS 13+, 8 GB of memory, 2 GB of disk"


def _version_key(name: str) -> tuple[int, ...]:
    return tuple(int(part) for part in DMG_RE.match(name).group(1).split("."))


def latest_dmg():
    folder = config.DOWNLOADS_DIR
    if not folder.is_dir():
        return None
    files = [f for f in folder.iterdir() if f.is_file() and DMG_RE.match(f.name)]
    return max(files, key=lambda f: _version_key(f.name)) if files else None


@router.get("/mac", summary="The latest Mac app: version, size and SHA-256 checksum")
def mac_info():
    dmg = latest_dmg()
    if not dmg:
        return {"available": False, "requirements": REQUIREMENTS}
    checksum = dmg.with_name(dmg.name + ".sha256")
    sha256 = checksum.read_text().split()[0] if checksum.is_file() else None
    return {
        "available": True,
        "version": DMG_RE.match(dmg.name).group(1),
        "file": dmg.name,
        "url": f"/downloads/mac/{dmg.name}",
        "size": dmg.stat().st_size,
        "sha256": sha256,
        "requirements": REQUIREMENTS,
    }


@router.get("/mac/{name}", summary="Download the Mac app (.dmg), no account needed", response_class=FileResponse)
def mac_file(name: str):
    dmg = latest_dmg()
    # only the files listed in the folder can be served, so no path from the URL reaches the disk
    files = {f.name: f for f in config.DOWNLOADS_DIR.iterdir()} if dmg else {}
    if not DMG_RE.match(name) or name not in files:
        raise NotFoundError("This file is not available")
    logger.info("Mac app download: %s", name)
    return FileResponse(files[name], media_type="application/x-apple-diskimage", filename=name)
