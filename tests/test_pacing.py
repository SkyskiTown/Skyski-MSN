import unittest
from skyski_msn.pacing import PacedSender
from skyski_msn.telegram import TelegramFailure


class PacingTests(unittest.TestCase):
    def test_message_budget_and_server_cooldown(self):
        class Adapter:
            calls = 0
            def send_one(self):
                self.calls += 1
                if self.calls == 2:
                    raise TelegramFailure("telegram_rate_limit", retry_after=30)
                return True
        now = [0.0]
        adapter = Adapter()
        sender = PacedSender(adapter, interval=1.5, clock=lambda: now[0])
        self.assertTrue(sender.step())
        self.assertFalse(sender.step())
        self.assertEqual(adapter.calls, 1)
        now[0] = 1.5
        with self.assertRaises(TelegramFailure):
            sender.step()
        now[0] = 31.4
        self.assertFalse(sender.step())
        self.assertEqual(adapter.calls, 2)
        now[0] = 31.5
        self.assertTrue(sender.step())
        self.assertEqual(adapter.calls, 3)
