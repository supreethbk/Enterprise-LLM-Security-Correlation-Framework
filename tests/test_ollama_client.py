import unittest

from app.application.ollama_client import (
    OllamaClient,
    OllamaResponseError,
)


class OllamaClientTests(unittest.TestCase):

    def setUp(self):
        self.client = OllamaClient(
            base_url="http://127.0.0.1:11434",
            model="qwen2.5:3b",
        )

    def test_health_check(self):
        self.client._request = lambda *args, **kwargs: {
            "models": [{"name": "qwen2.5:3b"}]
        }

        result = self.client.health_check()

        self.assertTrue(result["available"])
        self.assertTrue(result["configured_model_present"])

    def test_health_check_model_missing(self):
        self.client._request = lambda *args, **kwargs: {
            "models": [{"name": "other-model"}]
        }

        result = self.client.health_check()
        self.assertFalse(result["configured_model_present"])

    def test_chat_success(self):
        self.client._request = lambda *args, **kwargs: {
            "model": "qwen2.5:3b",
            "message": {"content": "Hello employee"},
        }

        result = self.client.chat([
            {"role": "user", "content": "Hello"}
        ])

        self.assertEqual(result["content"], "Hello employee")

    def test_empty_messages_rejected(self):
        with self.assertRaises(ValueError):
            self.client.chat([])

    def test_invalid_role_rejected(self):
        with self.assertRaises(ValueError):
            self.client.chat([
                {"role": "admin", "content": "Hello"}
            ])

    def test_empty_content_rejected(self):
        with self.assertRaises(ValueError):
            self.client.chat([
                {"role": "user", "content": " "}
            ])

    def test_user_message_required(self):
        with self.assertRaises(ValueError):
            self.client.chat([
                {"role": "assistant", "content": "Hello"}
            ])

    def test_too_many_messages_rejected(self):
        messages = [
            {"role": "user", "content": "Hello"}
            for _ in range(21)
        ]

        with self.assertRaises(ValueError):
            self.client.chat(messages)

    def test_empty_model_response_rejected(self):
        self.client._request = lambda *args, **kwargs: {
            "message": {"content": ""}
        }

        with self.assertRaises(OllamaResponseError):
            self.client.chat([
                {"role": "user", "content": "Hello"}
            ])


if __name__ == "__main__":
    unittest.main()