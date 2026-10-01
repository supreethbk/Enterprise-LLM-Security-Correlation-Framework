import sys
from pathlib import Path
import streamlit as st
from graphviz import Digraph

# --------------------------------------------------
# Project Path
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from app.pipeline import SecurityPipeline

from tests.scenarios.attack_scenario import (
    create_attack_scenario
)


# --------------------------------------------------
# Page Configuration
# --------------------------------------------------

st.set_page_config(
    page_title="LLM Security Correlation",
    page_icon="🛡️",
    layout="wide"
)


# --------------------------------------------------
# Title
# --------------------------------------------------

st.title(
    "🛡️ Enterprise LLM Security Correlation"
)

st.caption(
    "Multi-stage AI application attack detection "
    "and security analysis"
)


# --------------------------------------------------
# Scenario Selection
# --------------------------------------------------

st.sidebar.header(
    "Security Scenario"
)

scenario = st.sidebar.selectbox(
    "Select a scenario",
    [
        "Multi-Stage Attack",
        "Authorized Sensitive Data Flow",
    ]
)


# --------------------------------------------------
# Generate Scenario
# --------------------------------------------------

if scenario == "Multi-Stage Attack":

    events = create_attack_scenario()

else:

    from tests.scenarios.authorized_sensitive_scenario import (
        create_authorized_sensitive_scenario
    )

    events = create_authorized_sensitive_scenario()


# --------------------------------------------------
# Run Security Pipeline
# --------------------------------------------------

pipeline = SecurityPipeline()

result = pipeline.process(events)


# --------------------------------------------------
# Extract Results
# --------------------------------------------------

findings = result["findings"]

risk_results = result["risk_results"]

analyst_results = result["analyst_results"]

attack_graph = result["attack_graph"]

security_graphs = result["security_graphs"]


# ==================================================
# SECURITY OVERVIEW
# ==================================================

st.header(
    "Security Overview"
)


if findings:

    finding = findings[0]

    risk = risk_results[0]

    col1, col2, col3, col4 = st.columns(4)

    with col1:

        st.metric(
            "Risk Level",
            risk["risk_level"]
        )

    with col2:

        st.metric(
            "Risk Score",
            risk["risk_score"]
        )

    with col3:

        st.metric(
            "Attack Stages",
            len(
                finding[
                    "attack_stages"
                ]
            )
        )

    with col4:

        st.metric(
            "Security Indicators",
            len(
                finding[
                    "security_indicators"
                ]
            )
        )

else:

    st.success(
        "No suspicious multi-stage activity detected."
    )


# ==================================================
# CORRELATION FINDING
# ==================================================

st.header(
    "Correlation Finding"
)


if findings:

    finding = findings[0]

    st.write(
        f"**Session:** "
        f"{finding['session_id']}"
    )

    st.write(
        f"**Correlation Score:** "
        f"{finding['correlation_score']}"
    )

    st.write(
        f"**Finding:** "
        f"{finding['finding']}"
    )

else:

    st.info(
        "No correlation finding."
    )


# ==================================================
# ATTACK STAGES
# ==================================================

st.header(
    "Attack Stages"
)


if findings:

    finding = findings[0]

    stages = finding[
        "attack_stages"
    ]

    for index, stage in enumerate(
        stages,
        start=1
    ):

        st.write(
            f"**{index}.** {stage}"
        )

else:

    st.info(
        "No correlated attack stages detected."
    )


# ==================================================
# ATTACK TIMELINE
# ==================================================

st.header(
    "Attack Timeline"
)


if findings:

    finding = findings[0]

    stages = finding[
        "attack_stages"
    ]

    for index, stage in enumerate(
        stages
    ):

        st.markdown(
            f"### {index + 1}. {stage}"
        )

        if index < len(stages) - 1:

            st.markdown(
                "↓"
            )

else:

    st.info(
        "No attack timeline available."
    )


# ==================================================
# SECURITY INDICATORS
# ==================================================

st.header(
    "Security Indicators"
)


if findings:

    indicators = findings[0][
        "security_indicators"
    ]

    for indicator in indicators:

        st.write(
            f"🔴 {indicator}"
        )

else:

    st.info(
        "No security indicators detected."
    )


# ==================================================
# ATTACK GRAPH
# ==================================================

st.header(
    "Attack Graph"
)


col1, col2 = st.columns(2)


with col1:

    st.metric(
        "Graph Nodes",
        len(
            attack_graph["nodes"]
        )
    )


with col2:

    st.metric(
        "Graph Edges",
        len(
            attack_graph["edges"]
        )
    )


st.subheader(
    "Event Sequence"
)


for edge in attack_graph[
    "edges"
]:

    st.write(
        f"`{edge['source']}` "
        f"→ "
        f"`{edge['target']}`"
    )

# --------------------------------------------------
# Visual Attack Graph
# --------------------------------------------------

st.subheader("Visual Attack Graph")

graphviz_graph = Digraph(
    "attack_graph",
    format="svg"
)

# Arrange the attack sequence horizontally
graphviz_graph.attr(
    rankdir="LR",
    bgcolor="transparent",
    margin="0.2",
    pad="0.2",
    nodesep="0.5",
    ranksep="0.8"
)

# Compact node styling
graphviz_graph.attr(
    "node",
    shape="box",
    style="rounded",
    fontname="Arial",
    fontsize="12",
    margin="0.15,0.10"
)

# Edge styling
graphviz_graph.attr(
    "edge",
    fontname="Arial",
    fontsize="10"
)

for node in attack_graph["nodes"]:
    graphviz_graph.node(
        node["event_id"],
        f"{node['event_id']}\n"
        f"{node['category']}\n"
        f"Severity: {node['severity']}"
    )

for edge in attack_graph["edges"]:
    graphviz_graph.edge(
        edge["source"],
        edge["target"],
        label=edge["relationship"]
    )

st.graphviz_chart(
    graphviz_graph,
    use_container_width=True
)

# ==================================================
# SECURITY-FOCUSED GRAPH
# ==================================================

st.header("Security-Focused Attack Graph")

for session_id, graph in security_graphs.items():

    st.write(f"**Session:** {session_id}")

    if graph["nodes"]:

        # Text representation
        st.subheader("Security Events")

        for node in graph["nodes"]:
            indicator = node.get("security_indicator")

            st.write(
                f"🔴 `{node['event_id']}` → "
                f"**{node['category']}** → "
                f"`{indicator}`"
            )

        # Visual security graph
        st.subheader("Visual Security Graph")

        security_graphviz = Digraph(
            f"security_graph_{session_id}",
            format="svg"
        )

        security_graphviz.attr(
            rankdir="LR",
            bgcolor="transparent",
            margin="0.2",
            pad="0.2",
            nodesep="0.5",
            ranksep="0.8"
        )

        security_graphviz.attr(
            "node",
            shape="box",
            style="rounded",
            fontname="Arial",
            fontsize="11",
            margin="0.15,0.10"
        )

        security_graphviz.attr(
            "edge",
            fontname="Arial",
            fontsize="9"
        )

        # Add security nodes
        for node in graph["nodes"]:

            event_id = node["event_id"]
            category = node["category"]
            indicator = node.get(
                "security_indicator",
                "security_event"
            )

            security_graphviz.node(
                event_id,
                f"{event_id}\n"
                f"{category}\n"
                f"{indicator}"
            )

        # Add security sequence edges
        for edge in graph["edges"]:

            security_graphviz.edge(
                edge["source"],
                edge["target"],
                label=edge["relationship"]
            )

        st.graphviz_chart(
            security_graphviz,
            use_container_width=True
        )

    else:
        st.info(
            "No security-relevant events identified "
            "for this session."
        )


# ==================================================
# RISK FACTORS
# ==================================================

st.header(
    "Risk Factors"
)


if risk_results:

    risk = risk_results[0]

    for factor in risk[
        "risk_factors"
    ]:

        st.write(
            f"⚠️ {factor}"
        )

else:

    st.info(
        "No risk factors identified."
    )


# ==================================================
# SECURITY ANALYST
# ==================================================

st.header(
    "Security Analyst"
)


if analyst_results:

    analysis = analyst_results[0]

    st.subheader(
        "Incident Classification"
    )

    st.write(
        analysis["incident_type"]
    )

    st.subheader(
        "Analysis Summary"
    )

    st.write(
        analysis["summary"]
    )

    st.subheader(
        "Investigation Actions"
    )

    for action in analysis[
        "investigation_actions"
    ]:

        st.write(
            f"• {action}"
        )

else:

    st.info(
        "No security incident generated."
    )


# ==================================================
# FOOTER
# ==================================================

st.divider()

st.caption(
    "Enterprise LLM Security Correlation Framework "
    "for Detecting Multi-Stage AI Application Attacks"
)