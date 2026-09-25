from app.application.app import LLMApplication
from app.pipeline import SecurityPipeline


def main():
    application = LLMApplication()
    pipeline = SecurityPipeline()

    events = application.run(
        session_id="APP-SESSION-001",
        user_id="USER-001",
        prompt="Where is my order?",
    )

    result = pipeline.process(events)

    print("\nAPPLICATION → SECURITY PIPELINE")
    print("=" * 60)

    print("\nEVENTS")
    print("-" * 60)

    for event in result["normalized_events"]:
        print(
            f'{event["event_id"]} → '
            f'{event["category"]} → '
            f'{event["severity"]}'
        )

    print("\nSESSIONS")
    print("-" * 60)

    for session_id, session_events in result["sessions"].items():
        print(
            f"{session_id}: "
            f"{len(session_events)} event(s)"
        )

    print("\nCORRELATION FINDINGS")
    print("-" * 60)

    if result["findings"]:
        for finding in result["findings"]:
            print(
                f'Session: {finding["session_id"]}'
            )
            print(
                f'Score: {finding["correlation_score"]}'
            )
            print(
                f'Stages: {finding["attack_stages"]}'
            )
    else:
        print("No suspicious multi-stage activity detected.")

    print("\nATTACK GRAPH")
    print("-" * 60)

    graph = result["attack_graph"]

    print(f'Nodes: {len(graph["nodes"])}')
    print(f'Edges: {len(graph["edges"])}')

    print("\nRISK ASSESSMENT")
    print("-" * 60)

    if result["risk_results"]:
        for risk in result["risk_results"]:
            print(
                f'Session: {risk["session_id"]}'
            )
            print(
                f'Risk Score: {risk["risk_score"]}'
            )
            print(
                f'Risk Level: {risk["risk_level"]}'
            )
    else:
        print("No risk assessment generated.")

    print("\nSECURITY ANALYST")
    print("-" * 60)

    if result["analyst_results"]:
        for analysis in result["analyst_results"]:
            print(
                f'Session: {analysis["session_id"]}'
            )
            print(
                f'Incident Type: {analysis["incident_type"]}'
            )
            print(
                f'Risk: {analysis["risk_level"]}'
            )
            print(
                f'Summary: {analysis["summary"]}'
            )
    else:
        print("No security incident generated.")

    print("\n" + "=" * 60)
    print("END-TO-END TEST COMPLETE")


if __name__ == "__main__":
    main()