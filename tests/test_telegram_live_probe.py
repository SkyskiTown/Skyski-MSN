"""Synthetic discovery fixtures; never authenticate or contact Telegram."""
import unittest

from tools.check_telegram_bridge import AcceptanceError, locate_probe, PROBE, MARKER

NOW = 1234567890


def update(i, text, *, chat=-101, actor=1, **extras):
    return {"update_id": i, "message": {
        "chat": {"id": chat, "type": "group"},
        "from": {"id": actor, "is_bot": False},
        "date": NOW - 10, "text": text, "message_id": i, **extras,
    }}


class TestPrivateGroupDiscovery(unittest.TestCase):
    def test_selects_only_matching_human_marker(self):
        wanted = update(3, MARKER)
        self.assertEqual(locate_probe([update(1, PROBE), update(2, MARKER, actor=2),
                         wanted, update(4, MARKER, chat=-102)], now=NOW), (-101, wanted))

    def test_rejects_multiple_candidate_groups(self):
        with self.assertRaisesRegex(AcceptanceError, "not_uniquely_identified"):
            locate_probe([update(1, PROBE), update(2, PROBE, chat=-102),
                          update(3, MARKER)], now=NOW)

    def test_rejects_topic_bot_old_and_missing_marker(self):
        for invalid in (update(2, MARKER, is_topic_message=True),
                        update(2, MARKER, message_thread_id=4),
                        update(2, MARKER, date=NOW-3601),
                        update(2, MARKER, **{"from":{"id":1,"is_bot":True}}),
                        update(2, "/skyski_test")):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(AcceptanceError, "marker_missing_or_ambiguous"):
                    locate_probe([update(1, PROBE), invalid], now=NOW)
