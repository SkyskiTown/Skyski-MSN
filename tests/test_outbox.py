import os
from contextlib import closing
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from connection_manager import ConnectionRef, DeliveryRef, Event
from msnp_wire import ProtocolError
from outbox import DurableOutbox, TELEGRAM_OUTBOUND_TTL

ACTOR = "email:101"
OTHER = "telegram:101"
ACCOUNT = "bot@example.invalid"
PEER = "peer@example.invalid"
DEST = ("crosstalk", ACCOUNT, PEER)
REF = ConnectionRef("crosstalk", ACCOUNT, "connection-fixture")


class OutboxTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "outbox.sqlite"
        self.store = DurableOutbox(self.path)
        self.addCleanup(self.store.close)

    def grant(self, actor=ACTOR, dest=DEST):
        self.store.grant(actor, *dest)

    def enqueue(self, request="req-1", text="hello", actor=ACTOR, dest=DEST):
        return self.store.enqueue(actor, *dest, request, text)

    def test_explicit_grants_and_namespaces(self):
        with self.assertRaises(PermissionError):
            self.enqueue()
        self.grant()
        job = self.enqueue()
        self.assertEqual(job.status, "pending")
        with self.assertRaises(PermissionError):
            self.enqueue(actor=OTHER)
        with self.assertRaises(PermissionError):
            self.enqueue(request="other-service", dest=("selfhost", ACCOUNT, PEER))
        with self.assertRaises(PermissionError):
            self.enqueue(request="other-account", dest=("crosstalk", "different@example.invalid", PEER))
        with self.assertRaises(PermissionError):
            self.enqueue(request="other-contact", dest=("crosstalk", ACCOUNT, "other@example.invalid"))
        with self.assertRaises(PermissionError):
            self.store.status(OTHER, job.id)
        with self.assertRaises(PermissionError):
            self.store.cancel(OTHER, job.id)
        self.assertEqual(self.store.list_jobs(OTHER), ())

    def test_pending_telegram_jobs_oldest_per_authorized_route(self):
        actors=("telegram:123.10","telegram:123.11","telegram:1234.10","email:10")
        for actor in actors:
            self.grant(actor)
            self.enqueue("first",actor=actor)
            self.enqueue("second",actor=actor)
        other=("crosstalk",ACCOUNT,"other@example.invalid")
        backup=("selfhost",ACCOUNT,PEER)
        other_account=("crosstalk","different@example.invalid",PEER)
        for i,dest in enumerate((other,backup,other_account)):
            self.grant(actors[0],dest)
            self.enqueue(f"route-{i}",actor=actors[0],dest=dest)
        items=self.store.pending_telegram_jobs(REF,123)
        self.assertEqual([(j.actor,j.peer,j.request_id) for j in items],
                         [(actors[0],PEER,"first"),(actors[1],PEER,"first"),
                          (actors[0],other[2],"route-0")])
        self.store.revoke(actors[1],*DEST)
        self.store.cancel(actors[0],items[0].id)
        items=self.store.pending_telegram_jobs(REF,123)
        self.assertEqual([(j.actor,j.request_id) for j in items],
                         [(actors[0],"second"),(actors[0],"route-0")])
        # Individual transactions can cross a wall-clock second, especially
        # on slower Windows CI runners. Test the exact last expiry boundary.
        cutoff=max(j.created_at for j in items)+TELEGRAM_OUTBOUND_TTL
        with patch("outbox.time.time",return_value=cutoff-1):
            self.assertEqual({j.id for j in self.store.pending_telegram_jobs(REF,123)},
                             {j.id for j in items if j.created_at+TELEGRAM_OUTBOUND_TTL==cutoff})
        with patch("outbox.time.time",return_value=cutoff):
            self.assertEqual(self.store.pending_telegram_jobs(REF,123),())

    def test_idempotent_request_and_conflicting_reuse(self):
        self.grant()
        job = self.enqueue()
        self.assertEqual(self.enqueue(), job)
        with self.assertRaises(ProtocolError):
            self.enqueue(text="changed")
        self.grant(dest=("selfhost", ACCOUNT, PEER))
        with self.assertRaises(ProtocolError):
            self.enqueue(dest=("selfhost", ACCOUNT, PEER))
        self.assertEqual(len(self.store.list_jobs(ACTOR)), 1)

    def test_fifo_order_even_with_same_second_and_clock_rollback(self):
        self.store.configure_email_routes([DEST])
        self.grant()
        with patch("outbox.uuid4") as uid, patch("outbox.time.time",side_effect=[100,100,90]):
            uid.side_effect=[type("ID",(),{"hex":c*32})() for c in "f1a"]
            jobs=[self.enqueue(request=f"message-{i}") for i in range(3)]
        ids=[j.id for j in jobs]
        self.assertEqual([j.id for j in self.store.pending_jobs(ACTOR)],ids)
        self.assertEqual([j.id for j in self.store.pending_email(REF)],ids[:1])
        self.store.cancel(ACTOR,ids[0])
        self.assertEqual([j.id for j in self.store.pending_email(REF)],ids[1:2])
        self.assertEqual([j.id for j in self.store.email_history(ACTOR,*DEST,10)],ids[::-1])
        self.assertEqual([j.id for j in self.store.list_jobs(ACTOR)],ids[::-1])

    def test_revocation_cancels_pending_and_regrant_does_not_resurrect(self):
        self.grant()
        job = self.enqueue()
        self.assertEqual(self.store.revoke(ACTOR, *DEST), 1)
        self.assertEqual(self.store.status(ACTOR, job.id).status, "cancelled")
        self.grant()
        self.assertEqual(self.enqueue().status, "cancelled")
        self.assertIsNone(self.store.reserve(ACTOR, job.id, REF))
        self.assertEqual(self.enqueue(request="new").status, "pending")

    def test_wrong_route_or_actor_never_claims(self):
        self.grant()
        job = self.enqueue()
        for ref in (ConnectionRef("selfhost", ACCOUNT, "x"),
                    ConnectionRef("crosstalk", "different@example.invalid", "x")):
            with self.assertRaises(PermissionError):
                self.store.reserve(ACTOR, job.id, ref)
        with self.assertRaises(PermissionError):
            self.store.reserve(OTHER, job.id, REF)
        self.assertEqual(self.store.status(ACTOR, job.id).status, "pending")

    def test_one_shot_dispatch_and_precise_ack(self):
        self.grant()
        job = self.enqueue()
        self.assertEqual(self.store.reserve(ACTOR, job.id, REF), (PEER, "hello"))
        self.assertIsNone(self.store.reserve(ACTOR, job.id, REF))
        d = DeliveryRef(REF, PEER, "delivery-1")
        self.assertEqual(self.store.submitted(ACTOR, job.id, d).status, "awaiting_ack")
        other_ref = ConnectionRef("crosstalk", ACCOUNT, "other-generation")
        self.store.record_event(Event(other_ref, "sent", (PEER,), DeliveryRef(other_ref, PEER, d.generation)))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "awaiting_ack")
        self.store.record_event(Event(REF, "sent", (PEER,), d))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "sent")
        self.store.record_event(Event(REF, "unknown", (PEER,), d))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "sent")
        self.assertEqual(self.enqueue().status, "sent")
        self.assertIsNone(self.store.reserve(ACTOR, job.id, REF))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(db.execute("SELECT body FROM jobs WHERE id=?", (job.id,)).fetchone()[0])

    def test_telegram_ttl_boundary_clears_body_preserves_id_and_email(self):
        self.grant(OTHER); self.grant(ACTOR)
        start=1700000000
        with patch("outbox.time.time",return_value=start):
            tg=self.enqueue(actor=OTHER)
            mail=self.enqueue(actor=ACTOR)
        with patch("outbox.time.time",return_value=start+TELEGRAM_OUTBOUND_TTL-1):
            self.assertEqual(self.store.pending_body(OTHER,tg.id),"hello")
        with patch("outbox.time.time",return_value=start+TELEGRAM_OUTBOUND_TTL):
            # Reserve is the last boundary; an expired job cannot touch wire.
            self.assertIsNone(self.store.reserve(OTHER,tg.id,REF))
            expired=self.store.status(OTHER,tg.id)
            self.assertEqual((expired.status,expired.rejection),("cancelled","expired"))
            self.assertEqual(self.store.pending_jobs(OTHER),())
            self.assertEqual(self.enqueue(actor=OTHER),expired)
            self.assertEqual(self.store.pending_body(ACTOR,mail.id),"hello")
            self.assertEqual(self.enqueue(actor=OTHER,request="new").status,"pending")
        with closing(sqlite3.connect(self.path)) as db:
            body,expired_at=db.execute("SELECT body,expired_at FROM jobs WHERE id=?",(tg.id,)).fetchone()
            self.assertIsNone(body)
            self.assertEqual(expired_at,start+TELEGRAM_OUTBOUND_TTL)

    def test_telegram_expiry_before_enqueue_releases_capacity_and_retains_idempotency(self):
        self.grant(OTHER)
        start=1700000000
        with patch("outbox.MAX_PENDING_PER_ACTOR",1):
            with patch("outbox.time.time",return_value=start):
                old=self.enqueue(actor=OTHER)
            with patch("outbox.time.time",return_value=start+TELEGRAM_OUTBOUND_TTL):
                fresh=self.enqueue(actor=OTHER,request="new")
                self.assertEqual(self.store.pending_jobs(OTHER),(fresh,))
                self.assertEqual(self.enqueue(actor=OTHER).id,old.id)
                self.assertEqual(self.enqueue(actor=OTHER).rejection,"expired")
                with self.assertRaises(ProtocolError):
                    self.enqueue(actor=OTHER,text="different")

    def test_telegram_clock_rollback_and_maintenance_leave_claimed_ack_intact(self):
        self.grant(OTHER)
        start=1700000000
        with patch("outbox.time.time",return_value=start):
            waiting=self.enqueue(actor=OTHER)
            sending=self.enqueue(actor=OTHER,request="claimed")
            self.store.reserve(OTHER,sending.id,REF)
            d=DeliveryRef(REF,PEER,"delivery-clock")
            self.store.submitted(OTHER,sending.id,d)
        with patch("outbox.time.time",return_value=start-1):
            self.store.maintain_queues()
            self.assertEqual(self.store.status(OTHER,waiting.id).rejection,"expired")
            self.assertEqual(self.store.status(OTHER,sending.id).status,"awaiting_ack")
        with patch("outbox.time.time",return_value=start+TELEGRAM_OUTBOUND_TTL):
            self.store.record_event(Event(REF,"sent",(PEER,),d))
            self.assertEqual(self.store.status(OTHER,sending.id).status,"sent")
            self.assertIsNone(self.store.status(OTHER,sending.id).rejection)

    def test_schema5_upgrade_expires_stale_telegram_only_and_keeps_metadata(self):
        self.grant(OTHER); self.grant(ACTOR)
        start=1700000000
        with patch("outbox.time.time",return_value=start):
            tg=self.enqueue(actor=OTHER)
            mail=self.enqueue(actor=ACTOR)
            self.store.close()
        # Reconstruct the immediately previous schema (only the new column
        # and index differ) with existing real grants/jobs and original IDs.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP INDEX jobs_pending_created")
            db.execute("ALTER TABLE jobs DROP COLUMN expired_at")
            db.execute("PRAGMA user_version=5")
        with patch("outbox.time.time",return_value=start+TELEGRAM_OUTBOUND_TTL):
            self.store=DurableOutbox(self.path)
            self.addCleanup(self.store.close)
            self.assertEqual(self.store.status(OTHER,tg.id).rejection,"expired")
            self.assertEqual(self.enqueue(actor=OTHER).id,tg.id)
            self.assertEqual(self.store.status(ACTOR,mail.id).status,"pending")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0],6)

    def test_revoke_after_claim_does_not_claim_recall(self):
        self.grant()
        job = self.enqueue()
        self.store.reserve(ACTOR, job.id, REF)
        d = DeliveryRef(REF, PEER, "delivery-2")
        self.store.submitted(ACTOR, job.id, d)
        self.assertEqual(self.store.revoke(ACTOR, *DEST), 0)
        self.assertEqual(self.store.cancel(ACTOR, job.id).status, "awaiting_ack")
        self.store.record_event(Event(REF, "unknown", (PEER,), d))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "unknown")

    def test_disconnect_marks_only_matching_generation_unknown(self):
        self.grant()
        job = self.enqueue()
        self.store.reserve(ACTOR, job.id, REF)
        self.store.submitted(ACTOR, job.id, DeliveryRef(REF, PEER, "d"))
        self.store.record_event(Event(ConnectionRef("selfhost", ACCOUNT, REF.generation), "disconnected"))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "awaiting_ack")
        self.store.record_event(Event(REF, "disconnected"))
        self.assertEqual(self.store.status(ACTOR, job.id).status, "unknown")

    def test_exclusive_owner_and_restart(self):
        self.grant()
        job = self.enqueue()
        with self.assertRaises(RuntimeError):
            DurableOutbox(self.path)
        self.store.close()
        self.store = DurableOutbox(self.path)
        self.addCleanup(self.store.close)
        self.assertEqual(self.store.status(ACTOR, job.id).status, "pending")

    def test_cancel_clears_pending_body(self):
        self.grant()
        job = self.enqueue(text="private test fixture")
        self.assertEqual(self.store.cancel(ACTOR, job.id).status, "cancelled")
        self.assertIsNone(self.store.reserve(ACTOR, job.id, REF))
        self.assertEqual(self.enqueue(text="private test fixture").status, "cancelled")

    @unittest.skipIf(os.name == "nt", "POSIX mode bits only; Windows uses directory ACLs")
    def test_private_mode_rejects_public_existing_database(self):
        self.store.close()
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            DurableOutbox(self.path)

    def test_crash_recovery_no_automatic_retry(self):
        self.store.close()
        # An actual subprocess exits without invoking the store's close method.
        script = """
import os, sys
from outbox import DurableOutbox
from connection_manager import ConnectionRef, DeliveryRef
s = DurableOutbox(sys.argv[1])
actor, provider, account, peer = 'email:101', 'crosstalk', 'bot@example.invalid', 'peer@example.invalid'
s.grant(actor, provider, account, peer)
ref = ConnectionRef(provider, account, 'crash')
for key in ('claimed','awaiting','pending'):
    job=s.enqueue(actor,provider,account,peer,key,'fixture')
    if key != 'pending':
        s.reserve(actor,job.id,ref)
    if key == 'awaiting':
        s.submitted(actor,job.id,DeliveryRef(ref,peer,'crash-delivery'))
os._exit(0)
"""
        subprocess.run([sys.executable, "-c", script, str(self.path)], check=True, timeout=15)
        self.store = DurableOutbox(self.path)
        self.addCleanup(self.store.close)
        jobs = {j.request_id:j.status for j in self.store.list_jobs(ACTOR)}
        self.assertEqual(jobs, {"claimed":"unknown", "awaiting":"unknown", "pending":"pending"})
        self.assertEqual(self.enqueue(request="claimed", text="fixture").status, "unknown")
