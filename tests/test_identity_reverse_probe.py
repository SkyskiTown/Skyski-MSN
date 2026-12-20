import unittest
from skyski_msn.telegram import TelegramBot
from test_telegram import FakeAPI, update
from tools.check_identity_reverse import select_probe, select_accept
from tools.check_crosstalk_private import AcceptanceError

MSN="test@example.invalid"
CODE="a"*32
NOW=100000


def private(n,actor,text,date=NOW,**extra):
    return update(n,chat=actor,actor=actor,chat_type="private",text=text,date=date,**extra)


class ReverseProbeTests(unittest.TestCase):
    def setUp(self):
        self.bot=TelegramBot("123:fixture",123,request=FakeAPI())

    def test_only_recent_probe_from_same_explicit_test_participant(self):
        previous=private(1,777,"/bind msn "+MSN)
        probe=private(4,777,"/identity")
        other=private(3,888,"/identity")
        group=update(2,actor=777,text="/identity",date=NOW)
        self.assertEqual(select_probe(self.bot,[previous,group,other,probe],{MSN},NOW),(probe,self.bot.parse_identity_control(probe),MSN))
        self.assertIsNone(select_probe(self.bot,[previous,group,other],{MSN},NOW))
        self.assertIsNone(select_probe(self.bot,[previous,private(4,777,"/identity",NOW-901)],{MSN},NOW))
        with self.assertRaises(AcceptanceError):
            select_probe(self.bot,[previous,probe,private(5,888,"/bind msn "+MSN),private(6,888,"/identity")],{MSN},NOW)

    def test_accept_requires_exact_human_private_target_and_new_update(self):
        correct=private(10,777,"/bind accept "+CODE)
        rows=[private(7,888,"/bind accept "+CODE),private(8,777,"/bind accept wrong"),
              update(9,actor=777,text="/bind accept "+CODE,date=NOW),correct]
        self.assertEqual(select_accept(self.bot,rows,777,6,CODE),correct)
        self.assertIsNone(select_accept(self.bot,rows,777,10,CODE))
        self.assertIsNone(select_accept(self.bot,rows[:-1],777,6,CODE))
