"""Persistent registry of MyLocker protected items (folders, single files, executables)."""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from mlref import fsops

ItemKind = Literal["folder", "file", "exe"]
LinkMode = Literal["dir_mount", "symlink", "mlock", "stub"]


def default_data_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "MyLocker"
    return Path.home() / ".local" / "share" / "mylocker"


@dataclass
class ProtectedItem:
    item_id: str  # 32-char lowercase hex (16 random bytes)
    kind: ItemKind
    original_path: str
    key_id: str  # 32-char lowercase hex of USB key_id
    vault_id: str  # 32-char lowercase hex
    display_name: str
    link_mode: LinkMode
    vault_rel_path: str | None = None  # relative path inside central items_vault (for file/exe)
    created_ts: int = 0

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "ProtectedItem":
        return cls(
            item_id=str(d["item_id"]),
            kind=d["kind"],
            original_path=str(d["original_path"]),
            key_id=str(d["key_id"]),
            vault_id=str(d["vault_id"]),
            display_name=str(d.get("display_name") or Path(d["original_path"]).name),
            link_mode=d["link_mode"],
            vault_rel_path=d.get("vault_rel_path"),
            created_ts=int(d.get("created_ts", 0)),
        )


class Registry:
    """Manages MyLocker's local non-secret index and standard data paths."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base_dir = Path(base_dir).resolve() if base_dir is not None else default_data_dir()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._items: dict[str, ProtectedItem] = {}
        self.load()

    @property
    def registry_path(self) -> Path:
        return self.base_dir / "registry.json"

    @property
    def mount_journal_path(self) -> Path:
        return self.base_dir / "active_mounts.json"

    @property
    def items_vault_dir(self) -> Path:
        return self.base_dir / "items_vault"

    @property
    def items_mount_dir(self) -> Path:
        return self.base_dir / "mnt" / "items"

    def dpapi_cache_path(self, key_id_hex: str) -> Path:
        return self.base_dir / f"device_auth_{key_id_hex}.bin"

    def load(self) -> None:
        self._items.clear()
        if not self.registry_path.exists():
            return
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
            for d in raw.get("items", []):
                item = ProtectedItem.from_dict(d)
                self._items[item.item_id] = item
        except Exception:
            self._items.clear()

    def save(self) -> None:
        payload = {
            "version": 1,
            "items_vault_path": str(self.items_vault_dir),
            "items": [it.to_dict() for it in self.list_items()],
        }
        tmp = self.registry_path.with_suffix(".json.tmp")
        fsops.fsync_write(tmp, json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))
        fsops.atomic_replace(tmp, self.registry_path)

    def add(self, item: ProtectedItem) -> ProtectedItem:
        if not item.created_ts:
            item.created_ts = int(time.time())
        self._items[item.item_id] = item
        self.save()
        return item

    def remove(self, item_id: str) -> ProtectedItem | None:
        removed = self._items.pop(item_id, None)
        if removed is not None:
            self.save()
        return removed

    def get(self, item_id: str) -> ProtectedItem | None:
        return self._items.get(item_id)

    def find_by_path(self, path: Path | str) -> ProtectedItem | None:
        norm = os.path.normcase(str(Path(path).resolve()))
        for it in self._items.values():
            if os.path.normcase(str(Path(it.original_path).resolve())) == norm:
                return it
        return None

    def list_items(self, *, key_id: str | None = None, kind: ItemKind | None = None) -> list[ProtectedItem]:
        items = list(self._items.values())
        if key_id is not None:
            items = [i for i in items if i.key_id == key_id]
        if kind is not None:
            items = [i for i in items if i.kind == kind]
        items.sort(key=lambda i: (i.kind, i.display_name.lower(), i.original_path.lower()))
        return items
