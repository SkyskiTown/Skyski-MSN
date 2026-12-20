"""Synthetic two-group setup checks, no authentication or external network."""
import unittest
from tools.check_telegram_rooms import locate_rooms, MARK_A, MARK_B, PROBE_B
from tools.check_telegram_bridge import AcceptanceError

NOW=1234567890

def message(i,text,chat,actor=5,**fields):
    return {"update_id":i,"message":{"chat":{"id":chat,"type":"group"},
          "from":{"id":actor,"is_bot":False},"date":NOW-5,"message_id":i,
          "text":text,**fields}}

class TestLocateBothGroups(unittest.TestCase):
    def test_correct_group_and_same_human_only(self):
        a=message(1,MARK_A,-101)
        b=message(3,MARK_B,-102)
        self.assertEqual(locate_rooms([a,message(2,PROBE_B,-102),b,
                         message(4,MARK_B,-103)],-101,now=NOW),(-102,[a,b]))

    def test_rejects_same_group_or_other_actor(self):
        a=message(1,MARK_A,-101)
        for probe in (message(2,PROBE_B,-101),message(2,PROBE_B,-102,actor=6),
                      message(2,PROBE_B,-102,is_topic_message=True)):
            with self.subTest(probe=probe):
                with self.assertRaisesRegex(AcceptanceError,"second_group_probe"):
                    locate_rooms([a,probe,message(3,MARK_B,-102)],-101,now=NOW)
    
    def test_rejects_ambiguous_second_group_and_missing_marker(self):
        a=message(1,MARK_A,-101)
        probe=message(2,PROBE_B,-102)
        with self.assertRaisesRegex(AcceptanceError,"second_group_probe"):
            locate_rooms([a,probe,message(3,PROBE_B,-103)],-101,now=NOW)
        with self.assertRaisesRegex(AcceptanceError,"second_group_marker"):
            locate_rooms([a,probe,message(3,MARK_B,-102,actor=6)],-101,now=NOW)
