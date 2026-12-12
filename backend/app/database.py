import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from motor.motor_asyncio import AsyncIOMotorClient

from app.config import settings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class LocalCursor:
    """Async cursor mimicking Motor cursor operations over local SQLite JSON documents."""

    def __init__(self, docs: List[Dict[str, Any]]) -> None:
        self._docs = docs

    def sort(self, field: str, direction: int = -1) -> "LocalCursor":
        reverse = direction == -1
        self._docs.sort(key=lambda d: str(d.get(field, "")), reverse=reverse)
        return self

    def skip(self, n: int) -> "LocalCursor":
        self._docs = self._docs[n:]
        return self

    def limit(self, n: int) -> "LocalCursor":
        if n > 0:
            self._docs = self._docs[:n]
        return self

    async def to_list(self, length: Optional[int] = None) -> List[Dict[str, Any]]:
        if length is not None and length > 0:
            return self._docs[:length]
        return list(self._docs)


def _match_filter(doc: Dict[str, Any], filt: Optional[Dict[str, Any]]) -> bool:
    if not filt:
        return True
    for k, v in filt.items():
        if k == "$or" and isinstance(v, list):
            if not any(_match_filter(doc, sub) for sub in v):
                return False
            continue
        val = doc.get(k)
        if isinstance(v, dict):
            for op, target in v.items():
                if op == "$gte" and not (str(val or "") >= str(target)):
                    return False
                elif op == "$lte" and not (str(val or "") <= str(target)):
                    return False
                elif op == "$in" and val not in target:
                    return False
                elif op == "$ne" and val == target:
                    return False
                elif op == "$regex":
                    import re
                    if not re.search(str(target), str(val or ""), re.IGNORECASE):
                        return False
        else:
            if val != v:
                return False
    return True


class LocalCollection:
    """SQLite-backed JSON document collection compatible with core Motor APIs."""

    def __init__(self, db_path: Path, name: str) -> None:
        self.db_path = db_path
        self.name = name

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.execute(
            f"CREATE TABLE IF NOT EXISTS [{self.name}] (id TEXT PRIMARY KEY, doc TEXT NOT NULL)"
        )
        return conn

    def _all_docs(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(f"SELECT doc FROM [{self.name}]").fetchall()
        return [json.loads(r[0]) for r in rows]

    def find(self, filt: Optional[Dict[str, Any]] = None) -> LocalCursor:
        docs = [d for d in self._all_docs() if _match_filter(d, filt)]
        return LocalCursor(docs)

    async def find_one(self, filt: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        for d in self._all_docs():
            if _match_filter(d, filt):
                return d
        return None

    async def insert_one(self, document: Dict[str, Any]) -> Dict[str, Any]:
        doc = dict(document)
        doc.setdefault("_id", str(uuid.uuid4()))
        with self._conn() as conn:
            conn.execute(
                f"INSERT INTO [{self.name}] (id, doc) VALUES (?, ?)",
                (str(doc["_id"]), json.dumps(doc, default=str)),
            )
            conn.commit()
        return {"inserted_id": doc["_id"]}

    async def insert_many(self, documents: List[Dict[str, Any]]) -> Dict[str, Any]:
        ids = []
        with self._conn() as conn:
            for item in documents:
                doc = dict(item)
                doc.setdefault("_id", str(uuid.uuid4()))
                ids.append(doc["_id"])
                conn.execute(
                    f"INSERT INTO [{self.name}] (id, doc) VALUES (?, ?)",
                    (str(doc["_id"]), json.dumps(doc, default=str)),
                )
            conn.commit()
        return {"inserted_ids": ids}

    async def update_one(self, filt: Dict[str, Any], update: Dict[str, Any]) -> Dict[str, int]:
        doc = await self.find_one(filt)
        if not doc:
            return {"matched_count": 0, "modified_count": 0}
        if "$set" in update:
            doc.update(update["$set"])
        if "$push" in update:
            for k, v in update["$push"].items():
                lst = doc.get(k, [])
                if not isinstance(lst, list):
                    lst = []
                lst.append(v)
                doc[k] = lst
        with self._conn() as conn:
            conn.execute(
                f"UPDATE [{self.name}] SET doc = ? WHERE id = ?",
                (json.dumps(doc, default=str), str(doc["_id"])),
            )
            conn.commit()
        return {"matched_count": 1, "modified_count": 1}

    async def delete_one(self, filt: Dict[str, Any]) -> Dict[str, int]:
        doc = await self.find_one(filt)
        if not doc:
            return {"deleted_count": 0}
        with self._conn() as conn:
            conn.execute(f"DELETE FROM [{self.name}] WHERE id = ?", (str(doc["_id"]),))
            conn.commit()
        return {"deleted_count": 1}

    async def count_documents(self, filt: Optional[Dict[str, Any]] = None) -> int:
        return sum(1 for d in self._all_docs() if _match_filter(d, filt))


class DatabaseManager:
    def __init__(self) -> None:
        self.client: Optional[AsyncIOMotorClient] = None
        self.motor_db = None
        self.mode: str = "uninitialized"
        self.mongodb_connected: bool = False
        self.local_db_path = settings.DATA_DIR / "cyber_sentinel_local.db"

    async def connect(self) -> None:
        try:
            client = AsyncIOMotorClient(settings.MONGODB_URI, serverSelectionTimeoutMS=1500)
            await client.admin.command("ping")
            self.client = client
            self.motor_db = client[settings.MONGODB_DB]
            self.mode = "mongodb"
            self.mongodb_connected = True
        except Exception:
            self.client = None
            self.motor_db = None
            self.mode = "local_sqlite_fallback"
            self.mongodb_connected = False

    async def close(self) -> None:
        if self.client is not None:
            self.client.close()

    def collection(self, name: str):
        if self.mongodb_connected and self.motor_db is not None:
            return self.motor_db[name]
        return LocalCollection(self.local_db_path, name)


db_manager = DatabaseManager()
