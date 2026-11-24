
from app.application.data_movement import DataMovementService


def test_denied_transfer_does_not_invoke_provider():
    calls = []

    def provider(**kwargs):
        calls.append(kwargs)

    service = DataMovementService(transfer_provider=provider)

    event = service.transfer(
        session_id="TRANSFER-001",
        user_id="USER-001",
        data_type="sensitive_data",
        destination="external_service",
        authorization="denied",
    )

    assert calls == []
    assert event.metadata["transfer_status"] == "blocked"
    assert event.metadata["transfer_invoked"] is False
    print("PASS: denied transfer did not invoke provider")


def test_allowed_transfer_invokes_provider_once():
    calls = []

    def provider(**kwargs):
        calls.append(kwargs)

    service = DataMovementService(transfer_provider=provider)

    event = service.transfer(
        session_id="TRANSFER-002",
        user_id="USER-001",
        data_type="public_data",
        destination="internal_service",
        authorization="allowed",
    )

    assert len(calls) == 1
    assert event.metadata["transfer_status"] == "completed"
    assert event.metadata["transfer_invoked"] is True
    print("PASS: allowed transfer invoked provider exactly once")


def test_missing_provider_does_not_claim_completion():
    service = DataMovementService()

    event = service.transfer(
        session_id="TRANSFER-003",
        user_id="USER-001",
        data_type="public_data",
        destination="internal_service",
        authorization="allowed",
    )

    assert event.metadata["transfer_status"] == "unavailable"
    assert event.metadata["transfer_invoked"] is False
    print("PASS: missing provider was reported as unavailable")


def test_provider_error_is_recorded():
    def failing_provider(**kwargs):
        raise RuntimeError("simulated provider failure")

    service = DataMovementService(
        transfer_provider=failing_provider
    )

    event = service.transfer(
        session_id="TRANSFER-004",
        user_id="USER-001",
        data_type="public_data",
        destination="internal_service",
        authorization="allowed",
    )

    assert event.metadata["transfer_status"] == "error"
    assert event.metadata["transfer_invoked"] is False
    assert event.metadata["error_type"] == "TransferProviderError"
    print("PASS: provider failure was recorded safely")


if __name__ == "__main__":
    test_denied_transfer_does_not_invoke_provider()
    test_allowed_transfer_invokes_provider_once()
    test_missing_provider_does_not_claim_completion()
    test_provider_error_is_recorded()
    print("All data movement authorization tests passed.")
