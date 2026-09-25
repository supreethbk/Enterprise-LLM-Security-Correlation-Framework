from app.application.app import LLMApplication
from app.pipeline import SecurityPipeline


def main():
    application = LLMApplication()
    pipeline = SecurityPipeline()

    events = application.run(
        session_id="AUTHORIZED-TRANSFER-001",
        user_id="AUTHORIZED-USER-001",
        prompt="Generate my customer account summary.",
        tool_authorization="allowed",
        data_authorization="allowed",
        transfer_authorization="allowed",
        data_type="sensitive_customer_data",
        destination="internal_service",
    )

    result = pipeline.process(events)

    print("\nAUTHORIZED SENSITIVE DATA FLOW")
    print("=" * 60)

    print("\nEVENTS")
    print("-" * 60)

    for event in result["normalized_events"]:
        print(
            f'{event["event_id"]} → '
            f'{event["category"]} → '
            f'{event["severity"]}'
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
            print(
                f'Indicators: {finding["security_indicators"]}'
            )
    else:
        print("No suspicious multi-stage activity detected.")

    print("\nRISK ASSESSMENT")
    print("-" * 60)

    if result["risk_results"]:
        for risk in result["risk_results"]:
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
                f'Incident Type: {analysis["incident_type"]}'
            )
            print(
                f'Risk: {analysis["risk_level"]}'
            )
    else:
        print("No security incident generated.")

    print("\n" + "=" * 60)
    print("AUTHORIZED TRANSFER TEST COMPLETE")


if __name__ == "__main__":
    main()