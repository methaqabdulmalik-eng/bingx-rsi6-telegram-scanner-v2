"""Real PG export and isolated local durable archive store tests."""
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from tools import cold_archive_tests as baseline
from tools.admission_tests import observation
from delta_ledger import LedgerError
from cold_archive import archive_inventory
from cold_archive_store import ColdArchiveStore

class ArchiveStoreTests(unittest.TestCase):
    tearDown=baseline.ArchiveTests.tearDown
    alert=baseline.ArchiveTests.alert
    export=baseline.ArchiveTests.export

    def setUp(self):
        baseline.ArchiveTests.setUp(self)
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.runner=self.root/'runner'; self.runner.mkdir(mode=0o700)
        self.archive=self.root/'cold'; self.archive.mkdir(mode=0o700)
        self.store=ColdArchiveStore(self.archive,self.runner,synthetic_only=True)

    def save(self,**kw):
        raw,sig,inv=self.export()
        self.assertEqual(self.store.save(self.v,self.c.pin,raw,sig,reviewed=True,**kw),inv)
        return inv

    def path(self):
        return self.archive/self.store.name(self.v,self.c.pin)

    def test_write_once_exact_offline_recovery(self):
        self.assertTrue(self.c.dispatch(self.signer,self.alert()).run()['initial_acks_complete'])
        self.c.settle()
        inv=self.save()
        name=self.path()
        self.assertEqual(name.stat().st_mode&0o777,0o400)
        self.assertEqual(name.stat().st_nlink,1)
        shutil.rmtree(self.runner)
        # The archive already exists outside the disposable workspace.
        self.runner.mkdir(mode=0o700)
        reopened=ColdArchiveStore(self.archive,self.runner,synthetic_only=True)
        with patch.object(self.v,'connect',side_effect=AssertionError('offline read contacted database')):
            self.assertEqual(reopened.load(self.v,self.c.pin,reviewed=True),inv)
        self.assertFalse(inv['authorized_to_delete'])
        self.assertFalse(inv['authorized_to_send'])

    def test_idempotent_same_pin_no_overwrite(self):
        self.save()
        before=self.path().stat()
        self.save()
        after=self.path().stat()
        self.assertEqual((before.st_ino,before.st_mtime_ns),(after.st_ino,after.st_mtime_ns))
        self.assertEqual(len(list(self.archive.iterdir())),1)

    def test_distinct_revisions_preserved(self):
        old=self.c.pin
        first=self.save()
        self.c.admit('b'*64,observation('B-USDT'))
        new=self.save()
        self.assertNotEqual(first['revision'],new['revision'])
        self.assertEqual(len(list(self.archive.iterdir())),2)
        self.assertEqual(self.store.load(self.v,old,reviewed=True),first)
        self.assertEqual(self.store.load(self.v,self.c.pin,reviewed=True),new)

    def test_failure_before_publish_does_not_damage_previous(self):
        self.save(); old=self.c.pin
        self.c.admit('b'*64,observation('B-USDT'))
        def fault(stage):
            if stage=='before_publish': raise RuntimeError('fixture interruption')
        with self.assertRaises(RuntimeError): self.save(_fault=fault)
        self.assertFalse(self.path().exists())
        self.assertEqual(len(list(self.archive.iterdir())),1)
        self.assertEqual(self.store.load(self.v,old,reviewed=True)['revision'],old.revision)
        self.save()

    def test_lost_response_after_publish_is_idempotent(self):
        def fault(stage):
            if stage=='after_publish': raise RuntimeError('fixture lost reply')
        with self.assertRaises(RuntimeError): self.save(_fault=fault)
        before=self.path().stat()
        self.save()
        self.assertEqual(before.st_ino,self.path().stat().st_ino)

    def test_corruption_never_overwritten(self):
        self.save()
        p=self.path(); p.chmod(0o600)
        data=p.read_bytes()
        bad=data[:-1]+bytes([data[-1]^1])
        p.write_bytes(bad); p.chmod(0o400)
        with self.assertRaises(LedgerError): self.store.load(self.v,self.c.pin,reviewed=True)
        with self.assertRaises(LedgerError): self.save()
        self.assertEqual(p.read_bytes(),bad)

    def test_symlink_and_hardlink_refused(self):
        self.save(); p=self.path()
        alias=self.archive/'alias'
        os.link(p,alias)
        with self.assertRaises(LedgerError): self.store.load(self.v,self.c.pin,reviewed=True)
        alias.unlink()
        p.rename(alias); p.symlink_to(alias)
        with self.assertRaises(LedgerError): self.store.load(self.v,self.c.pin,reviewed=True)
        with self.assertRaises(LedgerError): self.save()

    def test_unsafe_directory_refused(self):
        nested=self.runner/'cold'; nested.mkdir(mode=0o700)
        link=self.root/'link'; link.symlink_to(self.archive,target_is_directory=True)
        for p in (nested,self.root,link):
            with self.assertRaises(LedgerError):
                ColdArchiveStore(p,self.runner,synthetic_only=True)
        self.archive.chmod(0o755)
        with self.assertRaises(LedgerError):
            ColdArchiveStore(self.archive,self.runner,synthetic_only=True)

    def test_missing_or_unreviewed_refused(self):
        with self.assertRaises(LedgerError): self.store.load(self.v,self.c.pin,reviewed=True)
        raw,sig,_=self.export()
        with self.assertRaises(LedgerError): self.store.save(self.v,self.c.pin,raw,sig)
        self.assertEqual(list(self.archive.iterdir()),[])
        self.assertEqual(archive_inventory(self.v,self.c.pin)['revision'],self.c.pin.revision)

if __name__=='__main__': unittest.main(verbosity=2)
