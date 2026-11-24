
from __future__ import annotations

import os
import httpx


class CheckpointClient:
    def __init__(
        self,
        base_url: str | None = None,
        secret: str | None = None,
    ):
        self.base_url = (
            base_url
            or os.getenv("CHECKPOINT_SERVICE_URL")
            or "http://127.0.0.1:8100"
        ).rstrip("/")

        self.secret = (
            secret
            or os.getenv("CHECKPOINT_API_SECRET")
        )

        if not self.secret or len(self.secret.encode()) < 32:
            raise ValueError(
                "A checkpoint API secret of at least 32 bytes is required"
            )

        self.timeout = 5.0

    def _request(self, method: str, path: str, **kwargs):
        headers = kwargs.pop("headers", {})
        headers["X-Checkpoint-Secret"] = self.secret

        with httpx.Client(timeout=self.timeout) as client:
            response = client.request(
                method,
                f"{self.base_url}{path}",
                headers=headers,
                **kwargs,
            )

        response.raise_for_status()
        return response.json()

    def get_checkpoint(self):
        return self._request("GET", "/checkpoint")

    def prepare(
        self,
        expected_sequence: int,
        expected_hmac: str,
        new_sequence: int,
        new_hmac: str,
    ):
        return self._request(
            "POST",
            "/checkpoint/prepare",
            json={
                "expected_sequence": expected_sequence,
                "expected_hmac": expected_hmac,
                "new_sequence": new_sequence,
                "new_hmac": new_hmac,
            },
        )

    def commit(self, sequence: int, event_hmac: str):
        return self._request(
            "POST",
            "/checkpoint/commit",
            json={
                "sequence": sequence,
                "event_hmac": event_hmac,
            },
        )

    def abort(self, sequence: int, event_hmac: str):
        return self._request(
            "POST",
            "/checkpoint/abort",
            json={
                "sequence": sequence,
                "event_hmac": event_hmac,
            },
        )
