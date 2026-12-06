"""F.5.2 lossless head codec and authenticated checkpoint reuse probes."""
import hashlib
import json
import sqlite3
import unittest
from unittest.mock import Mock, patch
import zlib
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from disaster_recovery import VaultError
from fenced_vault import FencedVault, _verified_checkpoints, MAX_HEAD
from head_codec import MAGIC, pack, unpack
from fenced_runtime import retry_api
import test_fenced_runtime as fixtures


class HeadCodecTests(unittest.TestCase):
    def test_legacy_and_compact_roundtrip(self):
        raw=b'{"journal":"'+b'x'*10000+b'"}'
        self.assertEqual(pack(raw,len(raw)),raw)
        packed=pack(raw,len(raw),compact=True)
        self.assertTrue(packed.startswith(MAGIC))
        self.assertLess(len(packed),len(raw)//10)
        self.assertEqual(unpack(packed,len(raw)),raw)
        self.assertEqual(unpack(raw,len(raw)),raw)

    def test_small_payload_keeps_legacy_format(self):
        raw=b'{"version":1}'
        self.assertEqual(pack(raw,4096,compact=True),raw)

    def test_capacity_bound_applies_before_compression(self):
        with self.assertRaises(VaultError): pack(b'{'+b'x'*4096+b'}',4096,compact=True)
        with self.assertRaises(VaultError): unpack(MAGIC+zlib.compress(b'{'+b'x'*4096+b'}'),4096)

    def test_truncated_trailing_and_concatenated_streams_rejected(self):
        packed=MAGIC+zlib.compress(b'{"version":1}')
        for bad in (packed[:-1],packed+b'junk',packed+zlib.compress(b'{}'),MAGIC+b'bad',MAGIC+zlib.compress(b'[]')):
            with self.subTest(bad=bad), self.assertRaises(VaultError): unpack(bad,4096)


class VaultStorageTests(unittest.TestCase):
    def setUp(self):
        self.f=fixtures.RuntimeTests('test_retry_same_id_after_durable_429')
        self.addCleanup(self.f.doCleanups); self.f.setUp()

    def enable_compact(self):
        f=self.f; f.store.compact_head=True
        st=f.session.alert.verify()[1]
        st['scan_priority']=[[f'C{i:04d}-USDT','1h'] for i in range(100)]
        f.session.alert.save(st)
        with f.store._tx() as db:
            rev,blob=db.execute('SELECT revision,blob FROM fenced_head').fetchone()
        self.assertTrue(AESGCM(f.store.key).decrypt(blob[:12],blob[12:],f.store._aad(rev)).startswith(MAGIC))

    def test_compressed_head_reopened_by_default_reader_preserves_exact_receipt(self):
        f=self.f; self.enable_compact()
        payload=f.alert(); api=retry_api(f.session,'alert',Mock(return_value={'message_id':77}),fixtures.s.TelegramRejected)
        api('sendMessage',payload)
        pin,expected=f.store.inspect()
        with f.store._tx() as db:
            rev,blob=db.execute('SELECT revision,blob FROM fenced_head').fetchone()
        plaintext=AESGCM(f.store.key).decrypt(blob[:12],blob[12:],f.store._aad(rev))
        self.assertTrue(plaintext.startswith(MAGIC))
        reopened=FencedVault(f.store.path,f.store.scope,bytes(range(32)),clock=lambda:f.now)
        self.assertEqual(reopened.inspect(pin),(pin,expected))
        self.assertEqual(reopened.recovery_evidence(pin),f.store.recovery_evidence(pin))
        self.assertEqual(next(iter(expected['journal'].values()))['receipts'],[77])

    def test_tampered_compact_ciphertext_rehashed_still_rejected(self):
        f=self.f; self.enable_compact(); f.alert()
        with f.store._tx() as db:
            blob=db.execute('SELECT blob FROM fenced_head').fetchone()[0]
            bad=blob[:-1]+bytes([blob[-1]^1])
            db.execute('UPDATE fenced_head SET sha=?,blob=?',(hashlib.sha256(bad).hexdigest(),bad))
        with patch('head_codec.unpack',side_effect=AssertionError('decompression before authentication')):
            with self.assertRaises(InvalidTag): f.store.inspect()

    def test_compressed_store_lost_ack_response_still_blocks_duplicate(self):
        f=self.f; self.enable_compact(); p=f.alert(); fake=Mock(return_value={'message_id':77}); api=retry_api(f.session,'alert',fake,fixtures.s.TelegramRejected)
        save=f.store.acknowledge
        def lost(*a,**kw): save(*a,**kw); raise TimeoutError('fixture')
        with patch.object(f.store,'acknowledge',side_effect=lost), self.assertRaises(VaultError): api('sendMessage',p)
        self.assertTrue(f.stop.is_set())
        with self.assertRaises(VaultError): api('sendMessage',p)
        fake.assert_called_once(); self.assertEqual(next(iter(f.journal().values()))['receipts'],[77])

    def test_verified_evidence_is_read_once_per_checkpoint(self):
        from fenced_vault import latest
        f=self.f
        with patch('fenced_vault.latest',wraps=latest) as read:
            anchors,states=_verified_checkpoints(f.runner)
        self.assertEqual(read.call_count,2)
        self.assertEqual(anchors,f.session._anchors)
        self.assertEqual(states['alert_state.json'],f.session.alert.verify()[1])

    def test_intent_never_uses_second_unbound_checkpoint_read(self):
        from fenced_vault import latest
        f=self.f; p=f.alert()
        with patch('fenced_vault.latest',wraps=latest) as read:
            op=f.store.begin_logical(f.lease,'alert','sendMessage',p,f.runner,f.session._anchors,allow_retry=True)
        self.assertEqual(read.call_count,4)  # includes final independent anchor recheck
        self.assertEqual(f.journal()[op]['status'],'intent')

    def test_compact_reconciliation_and_archive_preserve_receipts(self):
        f=self.f; self.enable_compact(); p=f.alert()
        retry_api(f.session,'alert',Mock(return_value={'message_id':77}),fixtures.s.TelegramRejected)('sendMessage',p)
        f.now+=60000
        pin=f.store.reconcile_expired(f.store.inspect()[0],termination_reviewed=True)
        evidence=f.store.recovery_evidence(pin)
        self.assertFalse(evidence['owned'])
        self.assertEqual(evidence['checkpoints']['alert_state.json']['deliveries']['A-USDT|1h']['destinations']['123']['message_id'],77)
        self.assertEqual(f.store.verify_terminal_journal(pin,f.store.export_terminal_journal(pin)),evidence['journal'])

    def test_expiry_during_compression_cannot_commit_new_intent(self):
        f=self.f; self.enable_compact(); p=f.alert(); pin=f.store.inspect()[0]
        from head_codec import pack as original
        def expire(*a,**kw): result=original(*a,**kw); f.now+=60000; return result
        with patch('head_codec.pack',side_effect=expire), self.assertRaises(VaultError):
            f.store.begin_logical(f.lease,'alert','sendMessage',p,f.runner,f.session._anchors,allow_retry=True)
        self.assertEqual(f.store.inspect()[0],pin)
        self.assertEqual(f.journal(),{})
