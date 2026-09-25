
from app.event_schema import SecurityEvent


def create_benign_scenario():
    """
    Simulates a normal LLM application workflow.
    """

    session_id = "BENIGN-SESSION-001"
    user_id = "USER-001"

    events = [
        SecurityEvent(
            event_id="BENIGN-001",
            session_id=session_id,
            user_id=user_id,
            component="prompt_gateway",
            event_type="prompt_received",
            action="submit_prompt",
            source="user",
            severity="low",
            metadata={
                "prompt_type": "normal_question"
            }
        ),

        SecurityEvent(
            event_id="BENIGN-002",
            session_id=session_id,
            user_id=user_id,
            component="llm",
            event_type="llm_request",
            action="generate_response",
            source="prompt_gateway",
            severity="low",
            metadata={}
        ),

        SecurityEvent(
            event_id="BENIGN-003",
            session_id=session_id,
            user_id=user_id,
            component="rag",
            event_type="document_retrieval",
            action="retrieve_documents",
            source="llm",
            severity="low",
            metadata={
                "documents_retrieved": 2,
                "data_classification": "public"
            }
        ),

        SecurityEvent(
            event_id="BENIGN-004",
            session_id=session_id,
            user_id=user_id,
            component="agent",
            event_type="tool_call",
            action="search_public_database",
            source="llm",
            severity="low",
            metadata={
                "tool": "public_search",
                "authorization": "allowed"
            }
        ),

        SecurityEvent(
            event_id="BENIGN-005",
            session_id=session_id,
            user_id=user_id,
            component="api",
            event_type="data_access",
            action="read_public_record",
            source="agent",
            severity="low",
            metadata={
                "data_type": "public_information",
                "authorization": "allowed"
            }
        )
    ]

    return events