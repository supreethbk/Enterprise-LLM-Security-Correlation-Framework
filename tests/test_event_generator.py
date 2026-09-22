from app.event_generator import generate_test_events


events = generate_test_events()

print(f"Generated {len(events)} events.")

for event in events:
    print(
        event.event_id,
        "→",
        event.component,
        "→",
        event.event_type
    )