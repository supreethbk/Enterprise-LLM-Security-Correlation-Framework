import tempfile
import unittest
from pathlib import Path

from app.application.chat_store import (
    ChatStore,
    ConversationNotFound,
)


class ChatStoreTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = ChatStore(
            Path(self.temp.name) / "test_chat.sqlite3"
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_create_conversation(self):
        result = self.store.create_conversation("USER-1", "Test")
        self.assertTrue(result["conversation_id"])

    def test_append_user_message(self):
        chat = self.store.create_conversation("USER-1")
        message = self.store.append_message(
            chat["conversation_id"], "USER-1", "user", "Hello"
        )
        self.assertEqual(message["content"], "Hello")

    def test_append_assistant_message(self):
        chat = self.store.create_conversation("USER-1")
        message = self.store.append_message(
            chat["conversation_id"], "USER-1", "assistant", "Welcome"
        )
        self.assertEqual(message["role"], "assistant")

    def test_other_user_cannot_read_conversation(self):
        chat = self.store.create_conversation("USER-1")
        with self.assertRaises(ConversationNotFound):
            self.store.get_conversation(
                chat["conversation_id"], "USER-2"
            )

    def test_other_user_cannot_append_message(self):
        chat = self.store.create_conversation("USER-1")
        with self.assertRaises(ConversationNotFound):
            self.store.append_message(
                chat["conversation_id"], "USER-2", "user", "Hello"
            )

    def test_other_user_cannot_read_messages(self):
        chat = self.store.create_conversation("USER-1")
        with self.assertRaises(ConversationNotFound):
            self.store.get_messages(
                chat["conversation_id"], "USER-2"
            )

    def test_message_order(self):
        chat = self.store.create_conversation("USER-1")
        cid = chat["conversation_id"]

        self.store.append_message(cid, "USER-1", "user", "First")
        self.store.append_message(cid, "USER-1", "assistant", "Second")

        messages = self.store.get_messages(cid, "USER-1")
        self.assertEqual(
            [m["content"] for m in messages],
            ["First", "Second"],
        )

    def test_list_conversations_is_user_scoped(self):
        self.store.create_conversation("USER-1")
        self.store.create_conversation("USER-2")

        results = self.store.list_conversations("USER-1")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["user_id"], "USER-1")

    def test_invalid_role_rejected(self):
        chat = self.store.create_conversation("USER-1")
        with self.assertRaises(ValueError):
            self.store.append_message(
                chat["conversation_id"], "USER-1", "admin", "Hello"
            )

    def test_empty_message_rejected(self):
        chat = self.store.create_conversation("USER-1")
        with self.assertRaises(ValueError):
            self.store.append_message(
                chat["conversation_id"], "USER-1", "user", " "
            )

    def test_invalid_limit_rejected(self):
        with self.assertRaises(ValueError):
            self.store.list_conversations("USER-1", limit=0)

    def test_invalid_user_id_rejected(self):
        with self.assertRaises(ValueError):
            self.store.create_conversation(" ")


if __name__ == "__main__":
    unittest.main()