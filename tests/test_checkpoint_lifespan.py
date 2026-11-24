
import unittest

from unittest.mock import Mock

from fastapi import FastAPI

from app.security.checkpoint_config import create_checkpoint_lifespan


class TestCheckpointFastAPILifespan(unittest.IsolatedAsyncioTestCase):

    async def test_application_starts_when_integrity_is_valid(self):

        event_store = Mock()
        event_store.checkpoint_client = object()
        event_store.verify_integrity.return_value = True

        test_app = FastAPI(
            lifespan=create_checkpoint_lifespan(event_store)
        )

        async with test_app.router.lifespan_context(test_app):

            event_store.verify_integrity.assert_called_once_with()

            self.assertTrue(test_app.router.lifespan_context is not None)

    async def test_application_startup_fails_when_integrity_is_invalid(self):

        event_store = Mock()
        event_store.checkpoint_client = object()
        event_store.verify_integrity.return_value = False

        test_app = FastAPI(
            lifespan=create_checkpoint_lifespan(event_store)
        )

        with self.assertLogs(
            "app.security.checkpoint_config",
            level="ERROR"
        ):

            with self.assertRaisesRegex(
                RuntimeError,
                "Refusing to start"
            ):

                async with test_app.router.lifespan_context(test_app):
                    self.fail(
                        "Application entered lifespan despite failed integrity"
                    )

        event_store.verify_integrity.assert_called_once_with()

    async def test_application_startup_fails_when_checkpoint_is_unreachable(self):

        event_store = Mock()
        event_store.checkpoint_client = object()

        event_store.verify_integrity.side_effect = OSError(
            "Simulated checkpoint service outage"
        )

        test_app = FastAPI(
            lifespan=create_checkpoint_lifespan(event_store)
        )

        with self.assertLogs(
            "app.security.checkpoint_config",
            level="ERROR"
        ):

            with self.assertRaisesRegex(
                RuntimeError,
                "Refusing to start"
            ):

                async with test_app.router.lifespan_context(test_app):
                    self.fail(
                        "Application started despite checkpoint outage"
                    )

        event_store.verify_integrity.assert_called_once_with()

    async def test_local_only_mode_still_requires_local_integrity(self):

        event_store = Mock()
        event_store.checkpoint_client = None
        event_store.verify_integrity.return_value = True

        test_app = FastAPI(
            lifespan=create_checkpoint_lifespan(event_store)
        )

        async with test_app.router.lifespan_context(test_app):

            event_store.verify_integrity.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
