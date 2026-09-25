from app.pipeline import SecurityPipeline

from tests.scenarios.attack_scenario import (
    create_attack_scenario
)


events = create_attack_scenario()

pipeline = SecurityPipeline()

result = pipeline.process(events)


print()
print("=" * 70)
print("END-TO-END SECURITY PIPELINE TEST")
print("=" * 70)


# --------------------------------------------------
# Normalized Events
# --------------------------------------------------

print("\nNORMALIZED EVENTS:")

for event in result["normalized_events"]:

    print(
        f"  {event['event_id']} → "
        f"{event['category']} → "
        f"{event['severity']}"
    )


# --------------------------------------------------
# Sessions
# --------------------------------------------------

print("\nSESSIONS:")

for session_id, events in result[
    "sessions"
].items():

    print(
        f"  {session_id}: "
        f"{len(events)} event(s)"
    )


# --------------------------------------------------
# Correlation Findings
# --------------------------------------------------

print("\nCORRELATION FINDINGS:")

if result["findings"]:

    for finding in result["findings"]:

        print(
            f"  Session: "
            f"{finding['session_id']}"
        )

        print(
            f"  Score: "
            f"{finding['correlation_score']}"
        )

        print(
            f"  Stages: "
            f"{finding['attack_stages']}"
        )

        print(
            f"  Indicators: "
            f"{finding['security_indicators']}"
        )

else:

    print("  No findings")


# --------------------------------------------------
# Attack Graph
# --------------------------------------------------

graph = result["attack_graph"]

print("\nATTACK GRAPH:")

print(
    f"  Nodes: "
    f"{len(graph['nodes'])}"
)

print(
    f"  Edges: "
    f"{len(graph['edges'])}"
)


for edge in graph["edges"]:

    print(
        f"  {edge['source']} "
        f"--{edge['relationship']}--> "
        f"{edge['target']}"
    )


# --------------------------------------------------
# Security-Focused Graph
# --------------------------------------------------

print("\nSECURITY-FOCUSED GRAPHS:")

for session_id, security_graph in result[
    "security_graphs"
].items():

    print(
        f"  Session: "
        f"{session_id}"
    )

    print(
        f"  Security Nodes: "
        f"{len(security_graph['nodes'])}"
    )

    print(
        f"  Security Edges: "
        f"{len(security_graph['edges'])}"
    )

    print("\n  Security Nodes:")

    for node in security_graph[
        "nodes"
    ]:

        print(
            f"    {node['event_id']} → "
            f"{node['category']} → "
            f"{node['security_indicator']}"
        )

    print("\n  Security Edges:")

    for edge in security_graph[
        "edges"
    ]:

        print(
            f"    {edge['source']} "
            f"--{edge['relationship']}--> "
            f"{edge['target']}"
        )


# --------------------------------------------------
# Risk Assessment
# --------------------------------------------------

print("\nRISK ASSESSMENT:")

if result["risk_results"]:

    for risk in result[
        "risk_results"
    ]:

        print(
            f"  Session: "
            f"{risk['session_id']}"
        )

        print(
            f"  Risk Score: "
            f"{risk['risk_score']}"
        )

        print(
            f"  Risk Level: "
            f"{risk['risk_level']}"
        )

        print(
            f"  Risk Factors: "
            f"{risk['risk_factors']}"
        )

else:

    print(
        "  No risk assessment generated"
    )


# --------------------------------------------------
# Security Analyst
# --------------------------------------------------

print("\nSECURITY ANALYST:")

if result["analyst_results"]:

    for analysis in result[
        "analyst_results"
    ]:

        print(
            f"  Session: "
            f"{analysis['session_id']}"
        )

        print(
            f"  Incident Type: "
            f"{analysis['incident_type']}"
        )

        print(
            f"  Risk: "
            f"{analysis['risk_level']}"
        )

        print(
            f"  Summary: "
            f"{analysis['summary']}"
        )

        print(
            "\n  Investigation Actions:"
        )

        for action in analysis[
            "investigation_actions"
        ]:

            print(
                f"    - {action}"
            )

else:

    print(
        "  No analyst results"
    )


# --------------------------------------------------
# Pipeline Complete
# --------------------------------------------------

print()
print("=" * 70)
print("PIPELINE TEST COMPLETE")
print("=" * 70)