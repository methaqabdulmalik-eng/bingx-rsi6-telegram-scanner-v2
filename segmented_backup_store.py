"""Write-once encrypted backup storage, separate synthetic role."""
from delta_ledger import LedgerError,sha
from global_pin_witness_fixture import GlobalPinWitness
from segmented_backup_fixture import verify_backup,MAX_BUNDLE
from contextlib import contextmanager

class BackupStore:
    def __init__(self,connect,v,*,synthetic_only=False):
        if synthetic_only is not True or not callable(connect) or type(v) is not GlobalPinWitness or connect is v.connect:
            raise LedgerError('separate synthetic backup connection required')
        self.connect=connect; self.v=v

    @contextmanager
    def _tx(self):
        db=self.connect()
        try:
            with db:
                with db.cursor() as cur:
                    cur.execute("SET LOCAL synchronous_commit = on")
                    cur.execute("SET LOCAL lock_timeout = '3s'")
                    cur.execute("SET LOCAL statement_timeout = '10s'")
                    yield cur
        finally: db.close()

    def _read(self,cur,p):
        # One statement/snapshot, with server-side payload size guard.
        # Oversized data is never returned even if a trusted admin changes
        # the table constraint. Preserve exact pin, length and hash checks.
        cur.execute('SELECT digest,octet_length(blob),CASE WHEN octet_length(blob) BETWEEN 1 AND %s THEN blob ELSE NULL END FROM f75_backup.bundle WHERE scope=%s AND revision=%s AND pin=%s',
                    (MAX_BUNDLE,self.v.scope,p.revision,p.digest))
        meta=cur.fetchone()
        if meta is None or not 1<=meta[1]<=MAX_BUNDLE or meta[2] is None:
            raise LedgerError('exact backup missing or oversized')
        b=bytes(meta[2])
        if len(b)!=meta[1] or sha(b)!=meta[0]: raise LedgerError('stored backup digest mismatch')
        return b

    def publish(self,data,ledger_key,public_key,reviewer_key,key,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit backup publish review required')
        p=self.v.current()
        expected=verify_backup(data,self.v,ledger_key,public_key,reviewer_key,key,reviewed=True)
        if (expected['revision'],expected['digest'])!=(p.revision,p.digest):
            raise LedgerError('backup pin changed')
        with self._tx() as cur:
            cur.execute('INSERT INTO f75_backup.bundle(scope,revision,pin,digest,blob) VALUES(%s,%s,%s,%s,%s) ON CONFLICT(scope,revision) DO NOTHING',
                        (self.v.scope,p.revision,p.digest,sha(data),data))
            if self._read(cur,p)!=data: raise LedgerError('existing backup differs; no overwrite')
        return self.load(ledger_key,public_key,reviewer_key,key,reviewed=True)

    def load(self,ledger_key,public_key,reviewer_key,key,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit backup restore review required')
        p=self.v.current()
        with self._tx() as cur: data=self._read(cur,p)
        result=verify_backup(data,self.v,ledger_key,public_key,reviewer_key,key,reviewed=True)
        if (result['revision'],result['digest'])!=(p.revision,p.digest):
            raise LedgerError('backup pin changed')
        return result
