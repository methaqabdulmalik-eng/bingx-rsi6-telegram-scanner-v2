"""Bounded, lossless optional compression inside authenticated vault plaintext.
No migration, compaction or removal of operation evidence. Legacy JSON readable.
"""
import zlib
from disaster_recovery import VaultError

MAGIC = b'Z1\x00'


def pack(data, maximum, *, compact=False):
    if len(data) > maximum:
        raise VaultError('Reference head capacity exceeded')
    if compact and len(data) >= 4096:
        compressed = MAGIC + zlib.compress(data, level=1)
        if len(compressed) * 10 <= len(data) * 9:
            return compressed
    return data


def unpack(data, maximum):
    if len(data) > maximum:
        raise VaultError('Reference head capacity exceeded')
    if not data.startswith(MAGIC):
        return data
    try:
        decoder = zlib.decompressobj()
        plain = decoder.decompress(data[len(MAGIC):], maximum + 1)
    except zlib.error as exc:
        raise VaultError('Invalid compressed head') from exc
    if (len(plain) > maximum or not decoder.eof or decoder.unconsumed_tail
            or decoder.unused_data or not plain.startswith(b'{')):
        raise VaultError('Invalid compressed head or capacity')
    return plain
