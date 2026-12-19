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
from outbox import DurableOutbox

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
