from app.event_schema import SecurityEvent


class RAGEngine:
    """
    Simulates retrieval-augmented generation (RAG)
    inside an LLM application.
    """

    def retrieve(
        self,
        session_id: str,
        user_id: str,
        query: str,
        document_type: str = "public",
    ) -> SecurityEvent:
        """
        Generate a document-retrieval security event.
        """

        sensitive = (
            "sensitive" in document_type.lower()
        )

        return SecurityEvent(
            event_id=f"{session_id}-RAG-001",
            session_id=session_id,
            user_id=user_id,
            component="rag",
            event_type="document_retrieval",
            action="retrieve_documents",
            severity="medium"
            if sensitive
            else "low",
            metadata={
                "query": query,
                "document_type": document_type,
                "retrieval_status": "success",
                "authorization": "allowed",
            },
        )
    