"""SQLite inbound queue: persistence, scope, expiry and crash ambiguity."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from outbox import DurableOutbox, INBOX_TTL, INBOX_HISTORY_TTL, OutboxCapacity


BOT=123
ACTOR="telegram:123.456"
OTHER="telegram:789.456"
DEST=("crosstalk","bot@example.invalid","peer@example.invalid")
ROUTES=frozenset({(ACTOR,*DEST)})


class InboxTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path=Path(folder.name)/"outbox.sqlite"
        self.store=self.open_store()

    def open_store(self):
        store=DurableOutbox(self.path)
        self.addCleanup(store.close)
        return store

    def test_route_stats_counts_and_history_are_scoped_to_current_grant(self):
        self.store.grant(ACTOR,*DEST)
        self.store.grant(OTHER,*DEST)
        other=("selfhost","backup@example.invalid",DEST[2])
        self.store.grant(ACTOR,*other)
        for i in range(7):
            self.store.enqueue(ACTOR,*DEST,f"req-{i}","outbound")
            self.capture(f"incoming {i}")
        self.store.enqueue(ACTOR,*other,"other-route","not this route")
        self.capture("other bot",actor=OTHER)
        self.capture("other route",dest=other)
        first=self.history()[-1]
        self.claim(first.id)
        stats=self.store.telegram_route_stats(ACTOR,*DEST)
        self.assertTrue(stats.granted)
        self.assertEqual((stats.outgoing_pending,stats.outgoing_in_flight,
                          stats.incoming_pending,stats.incoming_in_flight),(7,0,6,1))
        self.assertEqual(len(stats.outgoing),5)
        self.assertEqual(len(stats.incoming),5)
        self.assertTrue(all(j.actor==ACTOR and (j.provider,j.account,j.peer)==DEST
                            for j in (*stats.outgoing,*stats.incoming)))
        self.store.revoke(ACTOR,*DEST)
        stats=self.store.telegram_route_stats(ACTOR,*DEST)
        self.assertFalse(stats.granted)
        self.assertEqual((stats.outgoing,stats.incoming),((),()))

    def capture(self,text="fixture",actor=ACTOR,dest=DEST):
        return self.store.capture_inbox(actor,*dest,text)

    def claim(self,ident,provider=DEST[0],account=DEST[1],bot=BOT,routes=ROUTES):
        return self.store.claim_inbox(ident,provider,account,bot,routes)

    def history(self):
        return self.store.inbox_history(ACTOR,*DEST,100)

    def body(self,ident):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT body FROM telegram_inbox WHERE id=?",(ident,)).fetchone()[0]

    def test_schema4_upgrade_preserves_existing_grants_and_jobs(self):
        self.store.grant(ACTOR,*DEST)
        job=self.store.enqueue(ACTOR,*DEST,"fixture","hello")
        self.store.close()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE telegram_inbox")
            db.execute("DROP INDEX jobs_pending_created")
            db.execute("ALTER TABLE jobs DROP COLUMN expired_at")
            db.execute("PRAGMA user_version=4")
        self.store=self.open_store()
        self.assertEqual(self.store.status(ACTOR,job.id).status,"pending")
        ident=self.capture()
        self.assertEqual(self.claim(ident),(ACTOR,"fixture"))
        self.store.finish_inbox(ident,"sent")
        self.assertIsNone(self.body(ident))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],6)

    def test_scope_claim_once_and_metadata_only(self):
        self.assertIsNone(self.capture())
        self.store.grant(ACTOR,*DEST)
        self.store.grant(OTHER,*DEST)
        first=self.capture("one")
        second=self.capture("two")
        other=self.capture("other",actor=OTHER)
        self.assertEqual([r.id for r in self.store.pending_inbox(*DEST[:2],BOT,100)],[first,second])
        self.assertFalse(hasattr(self.history()[0],"body"))
        self.assertIsNone(self.claim(first,provider="selfhost"))
        self.assertIsNone(self.claim(first,account="different@example.invalid"))
        self.assertIsNone(self.claim(first,bot=789))
        self.assertIsNone(self.claim(other))
        self.assertEqual(self.claim(first),(ACTOR,"one"))
        self.assertIsNone(self.body(first))
        self.assertIsNone(self.claim(first))
        self.store.finish_inbox(first,"sent")
        self.store.finish_inbox(first,"unknown")
        self.assertEqual(self.history()[-1].status,"sent")
        self.store.revoke(ACTOR,*DEST)
        self.store.grant(ACTOR,*DEST)
        self.assertIsNone(self.claim(second))
        self.assertIsNone(self.body(second))
        self.assertEqual(self.history()[0].status,"cancelled")

    def test_expiration_clock_rollback_and_pruned_claim(self):
        self.store.grant(ACTOR,*DEST)
        with patch("outbox.time.time",return_value=100000):
            expired=self.capture()
        with patch("outbox.time.time",return_value=100000+INBOX_TTL):
            self.assertIsNone(self.claim(expired))
            self.assertEqual(self.history()[0].status,"expired")
            self.assertIsNone(self.body(expired))
            rollback=self.capture()
        with patch("outbox.time.time",return_value=99999):
            self.assertIsNone(self.claim(rollback))
            self.assertEqual(self.history()[0].status,"expired")
            self.assertIsNone(self.body(rollback))
        with patch("outbox.time.time",return_value=100000+INBOX_TTL+INBOX_HISTORY_TTL+1):
            self.assertEqual(self.history(),())
            self.assertIsNone(self.claim(expired))

    def test_capacity_reconciliation_and_history_cap(self):
        self.store.grant(ACTOR,*DEST)
        self.store.grant(OTHER,*DEST)
        with patch("outbox.MAX_INBOX_PER_ACTOR",1),patch("outbox.MAX_INBOX_PENDING",2):
            first=self.capture()
            with self.assertRaises(OutboxCapacity):
                self.capture()
            other=self.capture(actor=OTHER)
            self.store.grant("telegram:123.777",*DEST)
            with self.assertRaises(OutboxCapacity):
                self.capture(actor="telegram:123.777")
        self.store.reconcile_inbox({(OTHER,*DEST)})
        self.assertIsNone(self.body(first))
        self.assertEqual(self.history()[0].status,"cancelled")
        self.assertEqual(self.body(other),"fixture")
        second=self.capture()
        self.assertEqual(self.claim(second),(ACTOR,"fixture"))
        with patch("outbox.MAX_INBOX_HISTORY",1):
            self.store.finish_inbox(second,"sent")
            self.assertEqual([r.id for r in self.history()],[second])
            self.assertIsNone(self.claim(first))
        self.assertEqual(self.body(other),"fixture")

    def test_abrupt_process_exit_unknown_never_replayed_pending_preserved(self):
        self.store.close()
        script="""
import os,sys
from outbox import DurableOutbox
db=DurableOutbox(sys.argv[1])
actor='telegram:123.456'
dest=('crosstalk','bot@example.invalid','peer@example.invalid')
db.grant(actor,*dest)
first=db.capture_inbox(actor,*dest,'already claimed')
db.capture_inbox(actor,*dest,'still pending')
assert db.claim_inbox(first,*dest[:2],123,{(actor,*dest)})==(actor,'already claimed')
os._exit(0)
"""
        subprocess.run([sys.executable,"-c",script,str(self.path)],check=True,timeout=15)
        self.store=self.open_store()
        pending,unknown=self.history()
        self.assertEqual((pending.status,unknown.status),("pending","unknown"))
        self.assertIsNone(self.body(unknown.id))
        self.assertIsNone(self.claim(unknown.id))
        self.assertEqual(self.claim(pending.id),(ACTOR,"still pending"))
        self.assertIsNone(self.body(pending.id))
        self.store.finish_inbox(pending.id,"sent")
        self.assertEqual(self.history()[0].status,"sent")
