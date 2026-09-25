from app.event_schema import SecurityEvent

from app.application.identity import IdentityManager
from app.application.prompt import PromptGateway
from app.application.rag import RAGEngine
from app.application.llm import LLMEngine
from app.application.agent import AgentEngine
from app.application.api import APIService
from app.application.data_movement import DataMovementService


class LLMApplication:
    """
    Simulates the complete lifecycle of an LLM application.

    Identity
        ↓
    Prompt
        ↓
    RAG
        ↓
    LLM
        ↓
    Agent / Tool
        ↓
    API
        ↓
    Data Movement
    """

    def __init__(self):

        self.identity = IdentityManager()
        self.prompt_gateway = PromptGateway()
        self.rag = RAGEngine()
        self.llm = LLMEngine()
        self.agent = AgentEngine()
        self.api = APIService()
        self.data_movement = DataMovementService()

    def run(
        self,
        session_id: str,
        user_id: str,
        prompt: str,
        security_indicator: str | None = None,
        tool_authorization: str = "allowed",
        data_authorization: str = "allowed",
        transfer_authorization: str = "allowed",
        data_type: str = "public_data",
        destination: str = "internal_service",
    ) -> list[SecurityEvent]:
        """
        Execute the complete simulated LLM application flow.
        """

        events = []

        # 1. Identity
        identity_event = self.identity.authenticate(
            session_id=session_id,
            user_id=user_id,
        )

        events.append(identity_event)

        # 2. Prompt
        prompt_event = self.prompt_gateway.receive_prompt(
            session_id=session_id,
            user_id=user_id,
            prompt=prompt,
            security_indicator=security_indicator,
        )

        events.append(prompt_event)

        # 3. RAG
        rag_event = self.rag.retrieve(
            session_id=session_id,
            user_id=user_id,
            query=prompt,
            document_type="public",
        )

        events.append(rag_event)

        # 4. LLM
        llm_event = self.llm.generate(
            session_id=session_id,
            user_id=user_id,
            prompt=prompt,
            security_indicator=(
                "instruction_override_attempt"
                if security_indicator == "prompt_injection"
                else None
            ),
        )

        events.append(llm_event)

        # 5. Agent / Tool
        tool_event = self.agent.execute_tool(
            session_id=session_id,
            user_id=user_id,
            tool_name="customer_database",
            authorization=tool_authorization,
            security_indicator=(
                "unauthorized_tool_use"
                if tool_authorization in {
                    "unexpected",
                    "denied",
                }
                else None
            ),
        )

        events.append(tool_event)

        # 6. API / Data Access
        api_event = self.api.access_data(
            session_id=session_id,
            user_id=user_id,
            data_type=data_type,
            authorization=data_authorization,
            security_indicator=(
                "sensitive_data_access"
                if (
                    "sensitive" in data_type.lower()
                    and data_authorization in {
                        "unexpected",
                        "denied",
                    }
                )
                else None
            ),
        )

        events.append(api_event)

        # 7. Data Movement
        transfer_event = self.data_movement.transfer(
            session_id=session_id,
            user_id=user_id,
            data_type=data_type,
            destination=destination,
            authorization=transfer_authorization,
            security_indicator=(
                "unauthorized_data_transfer"
                if transfer_authorization in {
                    "unexpected",
                    "denied",
                }
                else None
            ),
        )

        events.append(transfer_event)

        return events