"""F.7c.2.2 write-once cold archive store, isolated Linux fixture only.

A separately provisioned private directory is trusted; its ancestors and
administrator are outside this fixture's threat model. Files are immutable
by convention, not by privileged OS policy. No live storage or deletion
authorization. Exact external pins are mandatory; no discovery of 'latest'.
"""
import os
from pathlib import Path
import secrets
import stat
from contextlib import contextmanager
from cold_archive import verify_archive,MAX_ARCHIVE_BYTES,_guard
from delta_ledger import LedgerError,sha

MAGIC=b'F7COLD2\x00'
HEADER=len(MAGIC)+64
MAX_FILE=HEADER+MAX_ARCHIVE_BYTES

class ColdArchiveStore:
    def __init__(self,root,runner_root,*,synthetic_only=False):
        if synthetic_only is not True:
            raise LedgerError('explicit isolated archive store required')
        self.root=Path(root).absolute()
        self.runner=Path(runner_root).resolve(strict=True)
        if not self.runner.is_dir():
            raise LedgerError('runner directory required')
        with self._directory():
            pass

    @contextmanager
    def _directory(self):
        fd=None
        try:
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            s=os.fstat(fd)
            resolved=self.root.resolve(strict=True)
            if (not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.geteuid()
                    or stat.S_IMODE(s.st_mode)!=0o700
                    or resolved.is_relative_to(self.runner)
                    or self.runner.is_relative_to(resolved)):
                raise LedgerError('private directory disjoint from runner required')
            # Check the path still identifies the opened directory. Trusted
            # ancestors are a provisioning requirement, not a remote witness.
            r=resolved.stat()
            if (r.st_dev,r.st_ino)!=(s.st_dev,s.st_ino):
                raise LedgerError('archive directory changed')
            yield fd
        except OSError as exc:
            raise LedgerError('archive directory or I/O unavailable') from exc
        finally:
            if fd is not None: os.close(fd)

    def name(self,ledger,pin):
        _guard(ledger,pin)
        return f'{sha(ledger.scope.encode("ascii"))}-{pin.revision}-{pin.digest}.f7a'

    def _read(self,dfd,name):
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        try:
            s=os.fstat(fd)
            if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid()
                    or stat.S_IMODE(s.st_mode)!=0o400 or s.st_nlink!=1
                    or not HEADER<s.st_size<=MAX_FILE):
                raise LedgerError('unsafe archive file or size')
            with os.fdopen(fd,'rb',closefd=False) as stream:
                data=stream.read(MAX_FILE+1)
            end=os.fstat(fd)
            if (len(data)!=s.st_size or end.st_size!=s.st_size
                    or end.st_mtime_ns!=s.st_mtime_ns or end.st_ctime_ns!=s.st_ctime_ns
                    or not data.startswith(MAGIC)):
                raise LedgerError('archive file changed or invalid framing')
            return data
        finally: os.close(fd)

    def _verify(self,ledger,pin,data):
        if not data.startswith(MAGIC) or not HEADER<len(data)<=MAX_FILE:
            raise LedgerError('invalid archive framing')
        return verify_archive(ledger,pin,data[HEADER:],data[len(MAGIC):HEADER].hex())

    def load(self,ledger,pin,*,reviewed=False):
        if reviewed is not True: raise LedgerError('explicit archive read review required')
        with self._directory() as dfd:
            data=self._read(dfd,self.name(ledger,pin))
            return self._verify(ledger,pin,data)

    def save(self,ledger,pin,raw,signature,*,reviewed=False,_fault=None):
        if reviewed is not True: raise LedgerError('explicit archive write review required')
        expected=verify_archive(ledger,pin,raw,signature)
        data=MAGIC+bytes.fromhex(signature)+raw
        name=self.name(ledger,pin)
        with self._directory() as dfd:
            try:
                existing=self._read(dfd,name)
            except FileNotFoundError:
                existing=None
            if existing is not None:
                if existing!=data or self._verify(ledger,pin,existing)!=expected:
                    raise LedgerError('existing archive differs; no overwrite')
                os.fsync(dfd)
                return expected
            temp='.pending-'+secrets.token_hex(16)
            fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dfd)
            try:
                with os.fdopen(fd,'wb') as stream:
                    stream.write(data)
                    stream.flush()
                    os.fchmod(stream.fileno(),0o400)
                    os.fsync(stream.fileno())
                if _fault is not None: _fault('before_publish')
                try:
                    # No replace: concurrent writers cannot overwrite a name.
                    os.link(temp,name,src_dir_fd=dfd,dst_dir_fd=dfd,follow_symlinks=False)
                except FileExistsError:
                    pass
            finally:
                # Remove only this invocation's temporary file, never final
                # archives. A crash leaving two links requires manual review.
                os.unlink(temp,dir_fd=dfd)
            os.fsync(dfd)
            stored=self._read(dfd,name)
            if stored!=data or self._verify(ledger,pin,stored)!=expected:
                raise LedgerError('published archive differs; no overwrite')
            if _fault is not None: _fault('after_publish')
            return expected
