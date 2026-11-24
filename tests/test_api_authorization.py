
from app.application.api import APIService


def main():
    calls = []

    def fake_data_provider(*, session_id, user_id, data_type):
        calls.append((session_id, user_id, data_type))
        return {"status": "ok"}

    api = APIService(data_provider=fake_data_provider)

    denied = api.access_data(
        session_id="API-001",
        user_id="USER-001",
        data_type="sensitive_customer_data",
        authorization="denied",
    )

    assert denied.metadata["access_status"] == "denied"
    assert denied.metadata["data_access_invoked"] is False
    assert calls == []
    print("PASS: denied access did not invoke the provider")

    unexpected = api.access_data(
        session_id="API-002",
        user_id="USER-001",
        data_type="public_data",
        authorization="unexpected",
    )

    assert unexpected.metadata["access_status"] == "denied"
    assert calls == []
    print("PASS: unexpected authorization was denied")

    allowed = api.access_data(
        session_id="API-003",
        user_id="USER-001",
        data_type="public_data",
        authorization="allowed",
    )

    assert allowed.metadata["access_status"] == "success"
    assert allowed.metadata["data_access_invoked"] is True
    assert calls == [
        ("API-003", "USER-001", "public_data")
    ]
    print("PASS: authorized access invoked the provider once")

    unavailable = APIService().access_data(
        session_id="API-004",
        user_id="USER-001",
        data_type="public_data",
        authorization="allowed",
    )

    assert unavailable.metadata["access_status"] == "unavailable"
    assert unavailable.metadata["data_access_invoked"] is False
    print("PASS: access without a configured provider was unavailable")

    print("All API authorization tests passed.")


if __name__ == "__main__":
    main()
