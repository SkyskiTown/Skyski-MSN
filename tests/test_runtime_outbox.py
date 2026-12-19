import tempfile
import threading
import unittest
from pathlib import Path

from client_runtime import ClientRuntime, RuntimeOperationError, EventGap
from connection_manager import ConnectionManager
from test_client_runtime import Stub, configs, wait_for, ACCOUNT, PEER

ACTOR = "email:user-1"
OTHER = "telegram:user-1"
DEST = ("crosstalk", ACCOUNT, PEER)


class DurableRuntimeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "runtime.sqlite"
        self.primary, self.backup = configs()
        self.clients = []

    def make(self, **kwargs):
        def client_factory(*a, **k):
            client = Stub(*a, **k)
            self.clients.append(client)
            return client
        r = ClientRuntime(self.primary, self.backup, outbox_path=self.path,
                          _manager_factory=lambda p,b: ConnectionManager(p,b,_client_factory=client_factory),
                          **kwargs).start()
        self.addCleanup(r.shutdown)
        wait_for(lambda: r.snapshot().state == "offline")
        return r

    def connect(self, r, provider="crosstalk"):
        ref = r.connect(provider, password="fixture", allow_legacy_tcp=True).result(5)
        wait_for(lambda: r.snapshot().state == "online")
        return ref

    def create(self, r, request="req", text="hello"):
        r.grant_actor(ACTOR, *DEST).result(5)
        return r.enqueue_job(ACTOR, *DEST, request, text).result(5)

    def test_offline_enqueue_no_network_and_independent_grant(self):
        r = self.make()
        with self.assertRaises(RuntimeOperationError) as ctx:
            r.enqueue_job(ACTOR, *DEST, "req", "hello").result(5)
        self.assertEqual(ctx.exception.code, "not_allowed")
        job = self.create(r)
        self.assertEqual(job.status, "pending")
        self.assertEqual(self.clients, [])
        with self.assertRaises(RuntimeOperationError):
            r.enqueue_job(OTHER, *DEST, "req", "hello").result(5)
        with self.assertRaises(PermissionError):
            r.grant_actor(ACTOR, "crosstalk", "other@example.invalid", PEER)
        self.assertEqual(r.list_jobs(OTHER).result(5), ())

    def test_durable_ack_survives_event_gap_and_restart(self):
        r = self.make(event_capacity=1)
        ref = self.connect(r)
        job = self.create(r)
        r.dispatch_job(ref, ACTOR, job.id).result(5)
        wait_for(lambda: r.job_status(ACTOR, job.id).result(5).status == "sent")
        with self.assertRaises(EventGap):
            r.events()
        self.assertEqual(r.dispatch_job(ref, ACTOR, job.id).result(5).status, "sent")
        self.assertEqual([c for c in self.clients[0].calls if c[0] == "send"], [("send", PEER)])
        r.shutdown()
        other = self.make()
        self.assertEqual(other.job_status(ACTOR, job.id).result(5).status, "sent")
        self.assertEqual(other.enqueue_job(ACTOR,*DEST,"req","hello").result(5).id, job.id)

    def test_queued_revocation_precedes_dispatch(self):
        r = self.make()
        ref = self.connect(r)
        job = self.create(r)
        revoked = r.revoke_actor(ACTOR, *DEST)
        dispatched = r.dispatch_job(ref, ACTOR, job.id)
        self.assertEqual(revoked.result(5), 1)
        self.assertEqual(dispatched.result(5).status, "cancelled")
        r.grant_actor(ACTOR, *DEST).result(5)
        self.assertEqual(r.dispatch_job(ref, ACTOR, job.id).result(5).status, "cancelled")
        self.assertFalse(any(c[0] == "send" for c in self.clients[0].calls))

    def test_owner_allowlist_still_required(self):
        r = self.make()
        ref = self.connect(r)
        job = self.create(r)
        r.set_allowed_peers(ref, []).result(5)
        with self.assertRaises(RuntimeOperationError):
            r.dispatch_job(ref, ACTOR, job.id).result(5)
        self.assertEqual(r.job_status(ACTOR, job.id).result(5).status, "pending")
        self.assertFalse(any(c[0] == "send" for c in self.clients[0].calls))

    def test_backup_never_receives_primary_job(self):
        r = self.make()
        job = self.create(r)
        ref = self.connect(r, "selfhost")
        with self.assertRaises(RuntimeOperationError) as ctx:
            r.dispatch_job(ref, ACTOR, job.id).result(5)
        self.assertEqual(ctx.exception.code, "not_allowed")
        self.assertEqual(r.job_status(ACTOR, job.id).result(5).status, "pending")
        self.assertFalse(any(c[0] == "send" for c in self.clients[0].calls))

    def test_shutdown_marks_unconfirmed_unknown_and_no_replay(self):
        r = self.make()
        ref = self.connect(r)
        job = self.create(r, text="unconfirmed")
        self.assertEqual(r.dispatch_job(ref, ACTOR, job.id).result(5).status, "awaiting_ack")
        r.shutdown()
        other = self.make()
        self.assertEqual(other.job_status(ACTOR, job.id).result(5).status, "unknown")
        ref2 = self.connect(other)
        self.assertEqual(other.dispatch_job(ref2, ACTOR, job.id).result(5).status, "unknown")
        self.assertFalse(any(c[0] == "send" for c in self.clients[1].calls))

    def test_second_runtime_cannot_recover_active_database(self):
        r = self.make()
        job = self.create(r)
        ref = self.connect(r)
        # First runtime retains its only owner lock; no second runtime may
        # open the same DB and falsely recover or dispatch its jobs.
        other = ClientRuntime(self.primary, self.backup, outbox_path=self.path).start()
        self.addCleanup(other.shutdown)
        wait_for(lambda: other.snapshot().state == "stopped")
        self.assertEqual(other.snapshot().error, "internal_error")
        self.assertEqual(r.job_status(ACTOR, job.id).result(5).status, "pending")
        self.assertEqual(r.snapshot().connection, ref)

    def test_immediate_unknown_is_persisted(self):
        r = self.make()
        ref = self.connect(r)
        job = self.create(r)
        self.clients[0].send_text = lambda peer, text: ("3", [("unknown", peer, "3")])
        self.assertEqual(r.dispatch_job(ref, ACTOR, job.id).result(5).status, "unknown")
        self.assertEqual(r.job_status(ACTOR, job.id).result(5).status, "unknown")

    def test_outbox_disabled_by_default(self):
        r = ClientRuntime(self.primary, self.backup).start()
        self.addCleanup(r.shutdown)
        with self.assertRaises(RuntimeOperationError) as ctx:
            r.grant_actor(ACTOR, *DEST)
        self.assertEqual(ctx.exception.code, "outbox_not_enabled")
