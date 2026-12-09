"""Opt-in, paid checks of real model judgement; default test runs skip these."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.schemas import Severity
from tests.test_scenario import SCENARIO_NOTE
from tests.test_schemas import ENTRA_ALERT


@pytest.mark.live
def test_live_scenario_and_counterfactual():
    ranks = {severity.value: rank for rank, severity in enumerate(Severity)}
    headers = {"X-Analyst-ID": "live-scenario"}
    with TestClient(app) as client:
        for message, should_drop in (
            (SCENARIO_NOTE, True),
            ("MFA failed, the device is unknown, and the employee denies travelling", False),
        ):
            initial = client.post("/analyse", json=ENTRA_ALERT, headers=headers)
            assert initial.status_code == 200, initial.text
            incident_id = initial.json()["incident_id"]
            try:
                follow_up = client.post(
                    "/chat",
                    json={"incident_id": incident_id, "message": message},
                    headers=headers,
                )
                assert follow_up.status_code == 200, follow_up.text
                before = ranks[initial.json()["analysis"]["severity"]]
                after = ranks[follow_up.json()["analysis"]["severity"]]
                if should_drop:
                    assert after <= before, follow_up.json()
                else:
                    assert after >= before, follow_up.json()
            finally:
                client.delete(f"/history/{incident_id}", headers=headers)
