
import logging
import os
from contextlib import asynccontextmanager

from app.security.checkpoint_client import CheckpointClient


logger = logging.getLogger(__name__)


def initialize_checkpoint_client():
    """
    Initialize external checkpoint configuration.

    required:
        External checkpoint configuration is mandatory.

    optional:
        Local-only operation is allowed when no secret exists.
    """

    checkpoint_mode = os.getenv(
        "CHECKPOINT_MODE",
        "required"
    ).strip().lower()

    if checkpoint_mode not in {"required", "optional"}:
        raise RuntimeError(
            "Invalid CHECKPOINT_MODE. "
            "Allowed values: required, optional."
        )

    checkpoint_secret = os.getenv("CHECKPOINT_API_SECRET")

    if checkpoint_secret:

        client = CheckpointClient()

        logger.info(
            "External checkpoint client initialized (mode=%s).",
            checkpoint_mode
        )

        return client

    if checkpoint_mode == "required":

        raise RuntimeError(
            "CHECKPOINT_API_SECRET is required when "
            "CHECKPOINT_MODE is 'required'. "
            "Configure the checkpoint secret or explicitly "
            "select optional mode for local development."
        )

    logger.warning(
        "External checkpoint service is disabled. "
        "IAM event integrity is operating in explicitly "
        "configured local-only mode."
    )

    return None


def verify_checkpoint_startup(event_store) -> bool:
    """
    Verify local IAM integrity and reconcile the external
    checkpoint before application startup completes.
    """

    try:

        integrity_valid = event_store.verify_integrity()

    except Exception as exc:

        logger.exception(
            "Checkpoint startup verification raised an exception."
        )

        raise RuntimeError(
            "Startup verification of IAM event integrity "
            "and external checkpoint failed. Refusing to start."
        ) from exc

    if not integrity_valid:

        logger.error(
            "Checkpoint startup integrity verification failed."
        )

        raise RuntimeError(
            "IAM event integrity or external checkpoint "
            "verification failed. Refusing to start."
        )

    if getattr(event_store, "checkpoint_client", None) is None:

        logger.warning(
            "Local IAM integrity verified. "
            "Application is operating in explicitly configured "
            "local-only mode."
        )

    else:

        logger.info(
            "External checkpoint connectivity and IAM event "
            "integrity verified successfully."
        )

    return True


def create_checkpoint_lifespan(event_store):
    """
    Create a FastAPI-compatible lifespan context that requires
    successful IAM integrity and checkpoint verification.
    """

    @asynccontextmanager
    async def application_lifespan(application):

        verify_checkpoint_startup(event_store)

        yield

    return application_lifespan
