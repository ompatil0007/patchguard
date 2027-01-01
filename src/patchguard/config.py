from __future__ import annotations
import fnmatch, json
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class Config:
    disabled_rules: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=lambda: ["*.lock","package-lock.json","*.min.js","*.snap","*.diff","*.patch"])
    max_file_additions: int = 800
    require_tests: bool = True
    disabled_categories: set[str] = field(default_factory=set)
    profile: str = 'india-online-offline'  # compliance profile label
    update_url: str = ''  # optional https manifest; checked ONLY on explicit --check-updates
    auto_update: bool = False  # never auto-download/execute; offline core by default
    def ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(Path(path).name, pat) for pat in self.ignore_paths)
    @classmethod
    def load(cls, path: str | Path | None) -> "Config":
        if not path: return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict): raise ValueError("config must be a JSON object")
        unknown = set(data) - {"disabled_rules","ignore_paths","max_file_additions","require_tests","disabled_categories","profile","update_url","auto_update"}
        if unknown: raise ValueError(f"unknown config keys: {sorted(unknown)}")
        return cls(disabled_rules=set(data.get("disabled_rules", [])),
                   ignore_paths=list(data.get("ignore_paths", cls().ignore_paths)),
                   max_file_additions=int(data.get("max_file_additions", 800)),
                   require_tests=bool(data.get("require_tests", True)), disabled_categories=set(data.get("disabled_categories", [])), profile=str(data.get("profile","india-online-offline")), update_url=str(data.get("update_url","")), auto_update=bool(data.get("auto_update", False)))
