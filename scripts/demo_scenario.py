"""Run a real-model triage demo manually from the repository root.

    SOC_ANTHROPIC_API_KEY=... .venv/bin/python scripts/demo_scenario.py

Warning: this sends real requests to Anthropic and costs money.
"""

from fastapi.testclient import TestClient

from app.main import app

ALERT = {
    "source": "Microsoft Entra ID",
    "user": "employee@example.org",
    "event": "Suspicious authentication",
    "failed_attempts": 17,
    "successful_login": True,
    "previously_seen_country": False,
    "mfa_status": "unknown",
    "recognised_device": False,
}


def main() -> None:
    headers = {"X-Analyst-ID": "manual-demo"}
    with TestClient(app) as client:
        for label, message in (
            (
                "Scenario",
                "The employee is travelling, purchased a new laptop and successfully completed MFA.",
            ),
            (
                "Counterfactual",
                "MFA failed, the device is unknown, and the employee denies travelling",
            ),
        ):
            initial = client.post("/analyse", json=ALERT, headers=headers)
            initial.raise_for_status()
            incident_id = initial.json()["incident_id"]
            follow_up = client.post(
                "/chat",
                json={"incident_id": incident_id, "message": message},
                headers=headers,
            )
            follow_up.raise_for_status()
            result = follow_up.json()
            print(
                f"{label}: {initial.json()['analysis']['severity']} -> {result['analysis']['severity']}"
            )
            print(f"severity_changed: {result['severity_changed']}")
            print(f"Reasoning: {result['reasoning']}\n")


if __name__ == "__main__":
    main()
