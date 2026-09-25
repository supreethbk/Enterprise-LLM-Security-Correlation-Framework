from app.application.app import LLMApplication

def main():
    application = LLMApplication()

    events = application.run(
        session_id="APP-SESSION-001",
        user_id="USER-001",
        prompt="Where is my order?",
    )

    print("\nAPPLICATION FLOW")
    print("-" * 50)

    for event in events:
        print(
            f"{event.event_id} → "
            f"{event.component} → "
            f"{event.event_type} → "
            f"{event.severity}"
        )

    print("-" * 50)
    print(f"Total events: {len(events)}")


if __name__ == "__main__":
    main()