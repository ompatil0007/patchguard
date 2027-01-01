"""Optional online rule-pack update check. OFFLINE BY DEFAULT.

The core engine never touches the network. Only an explicit
`patchguard --check-updates <https-manifest-url>` (or calling check_updates)
goes online, so rules for new threats / changed government norms can be
refreshed when connectivity exists. A manifest is JSON:
  {"version": "0.3.0", "rules_version": "2027.02", "sha256": "<hex>",
   "url": "https://.../rules-pack.json", "notes": "..."}
check_updates only *reports*. download_pack verifies SHA-256 before writing
and never executes downloaded content; applying a pack is a human step.
"""
from __future__ import annotations
import hashlib, json, urllib.request
from pathlib import Path
from . import __version__

def _fetch(url: str, opener=None, timeout: int = 10) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("update URL must be https://")
    req = urllib.request.Request(url, headers={"User-Agent": f"patchguard/{__version__}"})
    open_fn = opener or urllib.request.urlopen
    with open_fn(req, timeout=timeout) as r:  # explicit user-invoked only
        return r.read(1_000_000)

def check_updates(manifest_url: str, opener=None) -> dict:
    """Fetch manifest (explicit online action) and compare versions."""
    manifest = json.loads(_fetch(manifest_url, opener).decode("utf-8"))
    for key in ("version", "rules_version", "sha256", "url"):
        if key not in manifest:
            raise ValueError(f"manifest missing {key}")
    if not str(manifest["url"]).startswith("https://"):
        raise ValueError("pack url must be https://")
    return {"current_version": __version__, "latest_version": manifest["version"],
            "rules_version": manifest["rules_version"],
            "update_available": str(manifest["version"]) != __version__,
            "sha256": manifest["sha256"], "url": manifest["url"],
            "notes": manifest.get("notes", "")}

def download_pack(manifest_url: str, dest: str | Path, opener=None) -> Path:
    """Download pack, verify SHA-256, write bytes. Never executes anything."""
    info = check_updates(manifest_url, opener)
    data = _fetch(info["url"], opener)
    if hashlib.sha256(data).hexdigest() != info["sha256"].lower():
        raise ValueError("sha256 mismatch — pack rejected, nothing written")
    dest = Path(dest); dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return dest
