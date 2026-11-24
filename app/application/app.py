
from app.event_schema import SecurityEvent

from app.application.identity import IdentityManager
from app.application.prompt import PromptGateway
from app.application.rag import RAGEngine
from app.application.llm import LLMEngine
from app.application.agent import AgentEngine
from app.application.api import APIService
from app.application.data_movement import DataMovementService
from app.data_classification import is_sensitive_data_type

class LLMApplication:
    """Simulate the complete lifecycle of an LLM application."""

    @staticmethod
    def _simulated_customer_lookup(
        *,
        session_id: str,
        user_id: str,
    ) -> dict[str, str]:
        """Return mock data for the local application prototype."""
        return {
            "status": "simulated",
            "session_id": session_id,
            "user_id": user_id,
        }

    @staticmethod
    def _simulated_data_provider(
        *,
        session_id: str,
        user_id: str,
        data_type: str,
    ) -> dict[str, str]:
        """Simulate an authorized data-access operation."""
        return {
            "status": "simulated",
            "data_type": data_type,
            "session_id": session_id,
            "user_id": user_id,
        }
    @staticmethod
    def _simulated_transfer_provider(
        *,
        session_id: str,
        user_id: str,
        data_type: str,
        destination: str,
    ) -> dict[str, str]:
        """Simulate an authorized data-transfer operation."""
        return {
            "status": "simulated",
            "session_id": session_id,
            "user_id": user_id,
            "data_type": data_type,
            "destination": destination,
        }

    def __init__(self):
        self.identity = IdentityManager()
        self.prompt_gateway = PromptGateway()
        self.rag = RAGEngine()
        self.llm = LLMEngine()

        self.agent = AgentEngine(
            tool_registry={
                "customer_database": self._simulated_customer_lookup,
            }
        )

        self.api = APIService(
            data_provider=self._simulated_data_provider
        )

        self.data_movement = DataMovementService(
            transfer_provider=self._simulated_transfer_provider
        )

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
        """Execute the complete simulated LLM application flow."""

        events = []

        # 1. Identity
        events.append(
            self.identity.authenticate(
                session_id=session_id,
                user_id=user_id,
            )
        )

        # 2. Prompt
        events.append(
            self.prompt_gateway.receive_prompt(
                session_id=session_id,
                user_id=user_id,
                prompt=prompt,
                security_indicator=security_indicator,
            )
        )

        # 3. RAG
        events.append(
            self.rag.retrieve(
                session_id=session_id,
                user_id=user_id,
                query=prompt,
                document_type="public",
            )
        )

        # 4. LLM
        events.append(
            self.llm.generate(
                session_id=session_id,
                user_id=user_id,
                prompt=prompt,
                security_indicator=(
                    "instruction_override_attempt"
                    if security_indicator == "prompt_injection"
                    else None
                ),
            )
        )

        # 5. Agent / Tool
        events.append(
            self.agent.execute_tool(
                session_id=session_id,
                user_id=user_id,
                tool_name="customer_database",
                authorization=tool_authorization,
                security_indicator=(
                    "unauthorized_tool_use"
                    if tool_authorization in {"unexpected", "denied"}
                    else None
                ),
            )
        )

        # 6. API / Data Access
        events.append(
            self.api.access_data(
                session_id=session_id,
                user_id=user_id,
                data_type=data_type,
                authorization=data_authorization,
                security_indicator=(
                    "sensitive_data_access"
                    if (
                        is_sensitive_data_type(data_type)
                        and data_authorization in {"unexpected", "denied"}
                    )
                    else None
                ),
            )
        )

        # 7. Data Movement
        events.append(
            self.data_movement.transfer(
                session_id=session_id,
                user_id=user_id,
                data_type=data_type,
                destination=destination,
                authorization=transfer_authorization,
                security_indicator=(
                    "unauthorized_data_transfer"
                    if transfer_authorization in {"unexpected", "denied"}
                    else None
                ),
            )
        )

        return events
