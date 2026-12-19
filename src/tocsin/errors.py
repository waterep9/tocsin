"""领域异常：统一由 API 层映射成结构化 JSON 错误。"""

from __future__ import annotations

from typing import Any


class TocsinError(Exception):
    status_code = 500
    code = "internal_error"

    def __init__(self, code: str | None = None, message: str = "", *, status_code: int | None = None,
                 extra: dict[str, Any] | None = None) -> None:
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.message = message or self.code
        self.extra = extra or {}
        super().__init__(self.message)

    def as_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"error": self.code, "message": self.message}
        body.update(self.extra)
        return body


class Invalid(TocsinError):
    status_code = 422
    code = "invalid_request"


class Unauthorized(TocsinError):
    status_code = 401
    code = "unauthorized"


class Forbidden(TocsinError):
    status_code = 403
    code = "forbidden"


class NotFound(TocsinError):
    status_code = 404
    code = "not_found"


class Conflict(TocsinError):
    status_code = 409
    code = "conflict"


class PayloadTooLarge(TocsinError):
    status_code = 413
    code = "payload_too_large"


class RateLimited(TocsinError):
    status_code = 429
    code = "rate_limited"

    def __init__(self, message: str = "请求过于频繁", *, retry_after: float = 1.0) -> None:
        super().__init__("rate_limited", message, extra={"retry_after": round(float(retry_after), 3)})
        self.retry_after = round(float(retry_after), 3)
