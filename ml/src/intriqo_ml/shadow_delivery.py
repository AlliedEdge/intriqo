"""Advisory SecurityEvent v1 mapping and bounded, authenticated delivery."""

import time
from datetime import datetime, timezone
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

import httpx

from .ml_transport import ControlPlaneTransport, DeliveryStatus, TransportConfig


def receipt(row):
    return dict(
        event_id=str(
            uuid5(NAMESPACE_URL, "intriqo:ML_CLASSIFICATION:" + row["observation_id"])
        ),
        event_type="ML_CLASSIFICATION",
        timestamp=datetime.now(timezone.utc).isoformat(),
        severity="LOW",
        source_address="withheld",
        destination_address="withheld",
        description="Shadow classification",
        details=row,
    )


class AdvisoryDelivery:
    def __init__(self):
        config = TransportConfig.from_env()
        origin = urlsplit(config.base_url)
        if origin.scheme != "https" and origin.hostname not in (
            "localhost",
            "127.0.0.1",
            "::1",
        ):
            raise ValueError("HTTPS required outside loopback")
        if not config.endpoint.endswith("/events"):
            raise ValueError("Expected events endpoint")
        self.client = httpx.Client(
            timeout=config.timeout_seconds,
            trust_env=False,
            follow_redirects=False,
            headers={"Authorization": "Bearer " + config.token},
        )
        self.transport = ControlPlaneTransport(config, self.client)
        self.health_url = config.url + "/ml-status"
        self.next_poll = 0.0
        self.last_failure = False

    def send(self, row):
        event = receipt(row)
        result = self.transport.send(event)
        self.last_failure = result.status == DeliveryStatus.FAILED
        return result.status

    def pulse(self, worker, counters, finished=False):
        state = "READY" if worker.ready else "UNAVAILABLE"
        drops = worker.stats["output_overflow"] + worker.stats["input_overflow"]
        if state == "READY" and (
            self.last_failure
            or drops
            or counters["delivery_failed"]
            or counters["diagnostic_failures"]
        ):
            state = "DEGRADED"
        if finished and state == "READY":
            state = "STOPPED"
        if not finished and time.monotonic() < self.next_poll:
            return
        self.next_poll = time.monotonic() + 15
        try:
            response = self.client.post(
                self.health_url,
                json=dict(
                    run_id=worker.run_id,
                    state=state,
                    delivery_failures=counters["delivery_failed"],
                    drops=drops,
                ),
            )
            response.raise_for_status()
        except httpx.HTTPError:
            counters["status_failed"] += 1

    def close(self):
        self.client.close()
