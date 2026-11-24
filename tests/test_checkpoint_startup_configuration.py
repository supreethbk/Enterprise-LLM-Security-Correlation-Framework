import os
import unittest

from unittest.mock import Mock, patch

from app.security import checkpoint_config
from app.security.checkpoint_config import verify_checkpoint_startup


class TestCheckpointStartupConfiguration(unittest.TestCase):

    def test_default_mode_requires_checkpoint_secret(self):

        with patch.dict(os.environ, {}, clear=True):

            with self.assertRaisesRegex(
                RuntimeError,
                "CHECKPOINT_API_SECRET is required"
            ):
                checkpoint_config.initialize_checkpoint_client()

    def test_optional_mode_allows_explicit_local_only_operation(self):

        environment = {
            "CHECKPOINT_MODE": " OPTIONAL "
        }

        with patch.dict(os.environ, environment, clear=True):

            with self.assertLogs(
                "app.security.checkpoint_config",
                level="WARNING"
            ):
                result = checkpoint_config.initialize_checkpoint_client()

            self.assertIsNone(result)

    def test_required_mode_initializes_checkpoint_client(self):

        environment = {
            "CHECKPOINT_MODE": "required",
            "CHECKPOINT_API_SECRET": "A" * 44,
        }

        expected_client = object()

        with patch.dict(os.environ, environment, clear=True):

            with patch.object(
                checkpoint_config,
                "CheckpointClient",
                return_value=expected_client
            ) as mock_client:

                result = checkpoint_config.initialize_checkpoint_client()

        self.assertIs(result, expected_client)
        mock_client.assert_called_once_with()

    def test_optional_mode_uses_external_client_when_secret_exists(self):

        environment = {
            "CHECKPOINT_MODE": "optional",
            "CHECKPOINT_API_SECRET": "B" * 44,
        }

        expected_client = object()

        with patch.dict(os.environ, environment, clear=True):

            with patch.object(
                checkpoint_config,
                "CheckpointClient",
                return_value=expected_client
            ) as mock_client:

                result = checkpoint_config.initialize_checkpoint_client()

        self.assertIs(result, expected_client)
        mock_client.assert_called_once_with()

    def test_invalid_mode_is_rejected_even_with_secret(self):

        environment = {
            "CHECKPOINT_MODE": "disabled",
            "CHECKPOINT_API_SECRET": "C" * 44,
        }

        with patch.dict(os.environ, environment, clear=True):

            with patch.object(
                checkpoint_config,
                "CheckpointClient"
            ) as mock_client:

                with self.assertRaisesRegex(
                    RuntimeError,
                    "Invalid CHECKPOINT_MODE"
                ):
                    checkpoint_config.initialize_checkpoint_client()

                mock_client.assert_not_called()

    def test_short_secret_is_rejected_without_fallback(self):

        environment = {
            "CHECKPOINT_MODE": "optional",
            "CHECKPOINT_API_SECRET": "short",
        }

        with patch.dict(os.environ, environment, clear=True):

            with self.assertRaisesRegex(
                ValueError,
                "at least 32 bytes"
            ):
                checkpoint_config.initialize_checkpoint_client()

    def test_startup_passes_with_valid_checkpoint_integrity(self):

        event_store = Mock()
        event_store.checkpoint_client = object()
        event_store.verify_integrity.return_value = True

        result = verify_checkpoint_startup(event_store)

        self.assertTrue(result)
        event_store.verify_integrity.assert_called_once_with()

    def test_startup_rejects_failed_integrity_verification(self):

        event_store = Mock()
        event_store.checkpoint_client = object()
        event_store.verify_integrity.return_value = False

        with self.assertLogs(
            "app.security.checkpoint_config",
            level="ERROR"
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Refusing to start"
            ):
                verify_checkpoint_startup(event_store)

        event_store.verify_integrity.assert_called_once_with()

    def test_startup_rejects_checkpoint_connection_failure(self):

        event_store = Mock()
        event_store.checkpoint_client = object()

        event_store.verify_integrity.side_effect = OSError(
            "Simulated checkpoint service outage"
        )

        with self.assertLogs(
            "app.security.checkpoint_config",
            level="ERROR"
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "Refusing to start"
            ):
                verify_checkpoint_startup(event_store)

        event_store.verify_integrity.assert_called_once_with()

    def test_local_only_startup_still_verifies_local_integrity(self):

        event_store = Mock()
        event_store.checkpoint_client = None
        event_store.verify_integrity.return_value = True

        with self.assertLogs(
            "app.security.checkpoint_config",
            level="WARNING"
        ) as captured:

            result = verify_checkpoint_startup(event_store)

        self.assertTrue(result)
        event_store.verify_integrity.assert_called_once_with()

        self.assertTrue(
            any(
                "local-only mode" in message
                for message in captured.output
            )
        )


if __name__ == "__main__":
    unittest.main()