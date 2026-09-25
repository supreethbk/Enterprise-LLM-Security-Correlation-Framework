from app.normalizer import normalize_event
from app.attack_graph.graph_builder import AttackGraphBuilder

from tests.scenarios.attack_scenario import create_attack_scenario


events = create_attack_scenario()

normalized_events = [
    normalize_event(event)
    for event in events
]

builder = AttackGraphBuilder()

sessions = {}

for event in normalized_events:

    session_id = event["session_id"]

    if session_id not in sessions:
        sessions[session_id] = []

    sessions[session_id].append(event)


graph = builder.build_graph(sessions)


print()
print("=" * 70)
print("ATTACK GRAPH TEST")
print("=" * 70)

print("\nNODES:")

for node in graph["nodes"]:

    print(
        f"  {node['event_id']} → "
        f"{node['category']} → "
        f"{node['severity']}"
    )


print("\nEDGES:")

for edge in graph["edges"]:

    print(
        f"  {edge['source']} "
        f"--{edge['relationship']}--> "
        f"{edge['target']}"
    )


print("\nGRAPH SUMMARY")

print(
    f"Nodes: {len(graph['nodes'])}"
)

print(
    f"Edges: {len(graph['edges'])}"
)