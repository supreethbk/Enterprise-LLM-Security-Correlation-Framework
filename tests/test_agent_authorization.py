
from app.application.agent import AgentEngine


def main():
    calls = []

    def customer_database(*, session_id, user_id):
        calls.append((session_id, user_id))
        return {"status": "ok"}

    agent = AgentEngine(
        tool_registry={
            "customer_database": customer_database,
        }
    )

    # Case 1: denied operation must not invoke the tool.
    denied = agent.execute_tool(
        session_id="AUTH-001",
        user_id="USER-001",
        tool_name="customer_database",
        authorization="denied",
    )

    assert denied.metadata["execution_status"] == "blocked"
    assert calls == []

    print("PASS: denied tool was not invoked")

    # Case 2: unregistered tools must not execute.
    unknown = agent.execute_tool(
        session_id="AUTH-002",
        user_id="USER-001",
        tool_name="unknown_tool",
        authorization="allowed",
    )

    assert unknown.metadata["execution_status"] == "blocked"
    assert calls == []

    print("PASS: unregistered tool was blocked")

    # Case 3: an authorized, registered tool can execute.
    allowed = agent.execute_tool(
        session_id="AUTH-003",
        user_id="USER-001",
        tool_name="customer_database",
        authorization="allowed",
    )

    assert allowed.metadata["execution_status"] == "success"
    assert calls == [("AUTH-003", "USER-001")]

    print("PASS: authorized tool executed exactly once")
    print("All agent authorization tests passed.")


if __name__ == "__main__":
    main()
