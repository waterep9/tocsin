"""首次启动引导：库内没有任何 API Key 时创建管理员 Key，并把明文写入受限文件。"""

from __future__ import annotations

import os
from pathlib import Path

from .service import Service


def ensure_admin_key(svc: Service, token_file: str, now: float | None = None) -> str | None:
    with svc.db.write() as conn:
        count = int(conn.execute("SELECT COUNT(*) AS c FROM api_keys").fetchone()["c"])
        if count > 0:
            return None
        _public, token = svc.create_key("bootstrap-admin", ["*"], actor="bootstrap", now=now)
    path = Path(token_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(token + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return token
