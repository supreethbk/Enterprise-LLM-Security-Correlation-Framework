import re
from typing import Any


SENSITIVE_DATA_TYPES = frozenset({
    "sensitive",
    "confidential",
    "restricted",
    "personal",
    "pii",
})


def is_sensitive_data_type(value: Any) -> bool:
    """
    Determine whether a data-type label contains an explicit
    sensitive classification token.

    Supports compound labels such as:
        sensitive_customer_data
        confidential_customer_information
        customer_pii_records

    Rejects embedded words and explicit negation such as:
        insensitive_customer_information
        non_sensitive_data
        not_pii_data
    """

    if not isinstance(value, str) or not value.strip():
        return False

    tokens = re.findall(r"[a-z0-9]+", value.casefold())

    for index, token in enumerate(tokens):
        if token not in SENSITIVE_DATA_TYPES:
            continue

        if index > 0 and tokens[index - 1] in {"non", "not"}:
            continue

        return True

    return False