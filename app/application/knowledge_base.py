
"""Role-controlled document retrieval for the enterprise LLM application."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any


ALLOWED_PERMISSIONS = {
    "app:use",
    "data:read:self",
    "data:read:hr",
    "data:read:finance",
    "security:incidents:read",
}

STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by",
    "for", "from", "has", "have", "how", "i", "in",
    "is", "it", "me", "my", "of", "on", "or", "our",
    "the", "to", "we", "what", "when", "where", "which",
    "who", "why", "with", "you", "your",
}


class KnowledgeBaseError(RuntimeError):
    """Raised when the knowledge base contains invalid documents."""


class KnowledgeBase:

    MAX_DOCUMENTS = 500
    MAX_CONTENT_LENGTH = 50_000
    MAX_QUERY_LENGTH = 2_000

    def __init__(
        self,
        directory: str | Path = "data/knowledge_base",
    ) -> None:

        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.documents = self._load_documents()

    @staticmethod
    def _tokens(value: str) -> list[str]:
        return [
            token
            for token in re.findall(
                r"[a-z0-9]+",
                value.casefold(),
            )
            if token not in STOP_WORDS and len(token) > 1
        ]

    def _load_documents(self) -> list[dict[str, str]]:

        documents = []
        seen_ids = set()

        files = sorted(self.directory.glob("*.json"))

        if len(files) > self.MAX_DOCUMENTS:
            raise KnowledgeBaseError(
                "Knowledge base exceeds the document limit."
            )

        for file_path in files:

            if file_path.is_symlink():
                raise KnowledgeBaseError(
                    f"Symbolic-link document rejected: {file_path.name}"
                )

            try:
                data = json.loads(
                    file_path.read_text(encoding="utf-8-sig")
                )
            except (OSError, json.JSONDecodeError) as exc:
                raise KnowledgeBaseError(
                    f"Cannot load document: {file_path.name}"
                ) from exc

            if not isinstance(data, dict):
                raise KnowledgeBaseError(
                    f"Invalid document structure: {file_path.name}"
                )

            document_id = data.get("document_id")
            title = data.get("title")
            permission = data.get("required_permission")
            content = data.get("content")

            if (
                not isinstance(document_id, str)
                or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", document_id)
                or document_id in seen_ids
            ):
                raise KnowledgeBaseError(
                    f"Invalid or duplicate document ID: {file_path.name}"
                )

            if (
                not isinstance(title, str)
                or not title.strip()
                or len(title) > 200
            ):
                raise KnowledgeBaseError(
                    f"Invalid document title: {file_path.name}"
                )

            if permission not in ALLOWED_PERMISSIONS:
                raise KnowledgeBaseError(
                    f"Invalid document permission: {file_path.name}"
                )

            if (
                not isinstance(content, str)
                or not content.strip()
                or len(content) > self.MAX_CONTENT_LENGTH
            ):
                raise KnowledgeBaseError(
                    f"Invalid document content: {file_path.name}"
                )

            seen_ids.add(document_id)

            documents.append({
                "document_id": document_id,
                "title": title.strip(),
                "required_permission": permission,
                "content": content.strip(),
                "source": file_path.name,
            })

        return documents

    def _validated_query_counts(
        self,
        query: str,
        top_k: int,
    ) -> Counter:

        if (
            not isinstance(query, str)
            or not query.strip()
            or len(query) > self.MAX_QUERY_LENGTH
        ):
            raise ValueError("Invalid knowledge retrieval query.")

        if (
            not isinstance(top_k, int)
            or isinstance(top_k, bool)
            or not 1 <= top_k <= 10
        ):
            raise ValueError("top_k must be between 1 and 10.")

        return Counter(self._tokens(query))

    def _score(
        self,
        document: dict[str, str],
        query_counts: Counter,
    ) -> float | None:
        """Keyword relevance score, or None when nothing matches."""

        title_tokens = self._tokens(document["title"])
        content_tokens = self._tokens(document["content"])

        title_counts = Counter(title_tokens)
        content_counts = Counter(content_tokens)

        title_matches = set(query_counts) & set(title_counts)
        content_matches = set(query_counts) & set(content_counts)

        if not title_matches and not content_matches:
            return None

        title_score = sum(
            min(query_counts[token], title_counts[token]) * 3.0
            for token in title_matches
        )

        content_score = sum(
            min(query_counts[token], content_counts[token])
            for token in content_matches
        )

        document_length = max(
            1,
            len(title_tokens) + len(content_tokens),
        )

        return (
            title_score + content_score
        ) / math.sqrt(document_length)

    def withheld_matches(
        self,
        query: str,
        principal: Any,
        iam_service: Any,
        top_k: int = 3,
    ) -> list[dict[str, str]]:
        """Report restricted documents that RBAC withheld from retrieval.

        A document is reported when the principal lacks its required
        permission, it would have ranked in the top_k results if
        permissions were ignored, it scores higher than every document the
        principal may read, AND it matches at least one query term that no
        permitted document matches. The last two conditions keep incidental
        overlap on generic words (e.g. "What is the password policy?"
        matching an HR "Leave Policy" title) from being recorded as a
        restricted-access attempt. Only the document ID and the permission
        are returned - never title or content - so the result is suitable
        for security telemetry. It must not be shown to the requesting user.
        """

        query_counts = self._validated_query_counts(query, top_k)

        if not query_counts:
            return []

        ranked = []
        best_permitted_score = 0.0
        permitted_terms: set[str] = set()

        for document in self.documents:
            score = self._score(document, query_counts)

            if score is None:
                continue

            matched_terms = set(query_counts) & set(
                self._tokens(document["title"])
                + self._tokens(document["content"])
            )

            permitted = iam_service.has_permission(
                principal,
                document["required_permission"],
            )

            if permitted:
                best_permitted_score = max(best_permitted_score, score)
                permitted_terms |= matched_terms

            ranked.append((score, permitted, matched_terms, document))

        ranked.sort(
            key=lambda item: (-item[0], item[3]["document_id"])
        )

        return [
            {
                "document_id": document["document_id"],
                "required_permission": document["required_permission"],
            }
            for score, permitted, matched_terms, document in ranked[:top_k]
            if (
                not permitted
                and score > best_permitted_score
                and matched_terms - permitted_terms
            )
        ]

    def retrieve(
        self,
        query: str,
        principal: Any,
        iam_service: Any,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:

        query_counts = self._validated_query_counts(query, top_k)

        if not query_counts:
            return []

        permitted_results = []

        for document in self.documents:

            permission = document["required_permission"]

            # Permission is checked before document content is
            # considered for retrieval.
            if not iam_service.has_permission(
                principal,
                permission,
            ):
                continue

            score = self._score(document, query_counts)

            if score is None:
                continue

            permitted_results.append({
                "document_id": document["document_id"],
                "title": document["title"],
                "source": document["source"],
                "content": document["content"],
                "score": round(score, 6),
            })

        permitted_results.sort(
            key=lambda item: (
                -item["score"],
                item["document_id"],
            )
        )

        return permitted_results[:top_k]

    def document_count(self) -> int:
        return len(self.documents)
