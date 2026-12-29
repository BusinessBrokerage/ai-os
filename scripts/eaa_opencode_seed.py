"""Deterministic offline OpenCode fixture package/media preparation, no runtime launch.

The npm integrity value is an official registry pin, not a signature. The
result is a candidate seed only; mounting/NoCloud and runtime behavior require
separate evidence. Caller must attach the seed read-only as the existing vdb.
"""
import base64
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import struct
import tarfile

VERSION = '2.6.7'
PACKAGE = '@opencode/cli-linux-x64-baseline'
PACKAGE_SHA512 = base64.b64decode('Eyx9g0Exkm1EukCL8FWOSwBVfuNxOUHBJz/hsJjizjj+oBD86utXfJ8cs9ucGoJ+vippZe3UfqFSaQS6+39RmA==')
PACKAGE_SIZE = 129175642
BINARY_SIZE = 271288496
BINARY_SHA256 = "e92f7128630d206bd32ae5a8e9adfed106b1c97082ffdc591e742ae6a396d34f"
METADATA_SIZE = 281
MEMBER_LIMIT = 280 * 1024 * 1024
SECTOR = 512
CLUSTER = 8192
FAT_SECTORS = 256
ROOT_ENTRIES = 256
DATA_SECTOR = 1 + 2 * FAT_SECTORS + ROOT_ENTRIES * 32 // SECTOR


def _verified_stream(path):
    fp = Path(path).open('rb')
    try:
        size = fp.seek(0, 2)
        if size != PACKAGE_SIZE:
            raise ValueError('package size outside bound')
        fp.seek(0)
        if not hmac.compare_digest(hashlib.file_digest(fp, 'sha512').digest(), PACKAGE_SHA512):
            raise ValueError('package integrity mismatch')
        fp.seek(0)
        return fp
    except BaseException:
        fp.close()
        raise


def extract_pinned_binary(package, output):
    """Extract only a regular exact package/bin/opencode member; never extractall."""
    out = Path(output)
    created = False
    try:
        with _verified_stream(package) as source, tarfile.open(fileobj=source, mode='r|gz') as archive:
            seen = set()
            total = 0
            metadata = None
            digest = None
            for member in archive:
                name = member.name
                if (name in seen or len(seen) >= 16 or name not in {'package/bin/opencode', 'package/package.json'}):
                    raise ValueError('unexpected or duplicate package member')
                seen.add(name)
                if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse
                        or member.size != (BINARY_SIZE if name == 'package/bin/opencode' else METADATA_SIZE)
                        or not 0 < member.size <= MEMBER_LIMIT
                        or total + member.size > MEMBER_LIMIT):
                    raise ValueError('unsafe package member')
                total += member.size
                with archive.extractfile(member) as content:
                    if name == 'package/package.json':
                        if member.size > 65536:
                            raise ValueError('oversized package metadata')
                        metadata = json.load(content)
                    elif name == 'package/bin/opencode':
                        with out.open('xb') as target:
                            created = True
                            ident = content.read(20)
                            if (len(ident) != 20 or ident[:7] != b'\x7fELF\x02\x01\x01'
                                    or ident[18:20] != b'\x3e\x00'):
                                raise ValueError('expected x86-64 ELF runtime')
                            target.write(ident)
                            shutil.copyfileobj(content, target, 1024 * 1024)
                        if out.stat().st_size != member.size:
                            raise ValueError('binary length mismatch')
                        with out.open('rb') as binary:
                            digest = hashlib.file_digest(binary, 'sha256').hexdigest()
            if (type(metadata) is not dict or metadata.get('name') != PACKAGE
                    or metadata.get('version') != VERSION or digest != BINARY_SHA256
                    or seen != {'package/bin/opencode', 'package/package.json'}):
                raise ValueError('missing or wrong package identity')
            source.seek(0)
            if not hmac.compare_digest(hashlib.file_digest(source, 'sha512').digest(), PACKAGE_SHA512):
                raise ValueError('package changed during extraction')
        return {'sha256': digest, 'size_bytes': out.stat().st_size, 'dispatch_allowed': False}
    except BaseException:
        if created:
            out.unlink()
        raise


def _entry(alias, attr, cluster=0, size=0):
    result = bytearray(32)
    result[:11] = alias
    result[11] = attr
    struct.pack_into('<H', result, 26, cluster)
    struct.pack_into('<I', result, 28, size)
    return bytes(result)


def _lfn(name, alias):
    # All three fixed file names fit in one 13-character VFAT LFN entry.
    chars = name.encode('utf-16le') + b'\0\0'
    chars += b'\xff\xff' * (13 - len(chars)//2)
    checksum = 0
    for b in alias:
        checksum = (((checksum & 1) << 7) + (checksum >> 1) + b) & 255
    result = bytearray(32)
    result[0] = 0x41
    result[1:11] = chars[:10]
    result[11] = 0x0f
    result[13] = checksum
    result[14:26] = chars[10:22]
    result[28:32] = chars[22:26]
    return bytes(result)


def _geometry(lengths):
    needed = sum((length + CLUSTER - 1)//CLUSTER for length in lengths)
    clusters = max(8192, needed + 32)
    if clusters > 65524:
        raise ValueError('FAT16 media bound exceeded')
    return DATA_SECTOR + clusters * (CLUSTER//SECTOR)


def write_seed(output, user_data, meta_data, package):
    """Stream a superfloppy FAT16 CIDATA seed with three fixed root files."""
    if any(type(x) is not bytes or not 0 < len(x) <= 1024 * 1024 for x in (user_data, meta_data)):
        raise ValueError('invalid NoCloud seed content')
    if not user_data.startswith(b'#cloud-config\n'):
        raise ValueError('expected cloud-config payload')
    out = Path(output)
    created = False
    try:
        with _verified_stream(package) as source:
            size = source.seek(0, 2)
            source.seek(0)
            content = ((b'USERDA~1   ', 'user-data', len(user_data), user_data),
                       (b'METADA~1   ', 'meta-data', len(meta_data), meta_data),
                       (b'OPENCODETGZ', 'opencode.tgz', size, source))
            sectors = _geometry(x[2] for x in content)
            boot = bytearray(SECTOR)
            boot[:11] = b'\xeb\x3c\x90MSDOS5.0'
            struct.pack_into('<HBHBHHBHHHII', boot, 11, SECTOR, CLUSTER//SECTOR,
                             1, 2, ROOT_ENTRIES, 0, 0xf8, FAT_SECTORS, 32, 64, 0, sectors)
            boot[36] = 0x80
            boot[38] = 0x29
            struct.pack_into('<I', boot, 39, 0x41494f53)
            boot[43:54] = b'CIDATA     '
            boot[54:62] = b'FAT16   '
            boot[510:512] = b'\x55\xaa'
            fat = bytearray(FAT_SECTORS * SECTOR)
            struct.pack_into('<HH', fat, 0, 0xfff8, 0xffff)
            entries = bytearray(_entry(b'CIDATA     ', 8))
            cluster = 2
            allocations = []
            for alias, longname, length, payload in content:
                count = (length + CLUSTER - 1)//CLUSTER
                if longname:
                    entries.extend(_lfn(longname, alias))
                entries.extend(_entry(alias, 0x20, cluster, length))
                allocations.append((cluster, length, payload))
                for i in range(count):
                    struct.pack_into('<H', fat, (cluster+i)*2,
                                     0xffff if i == count-1 else cluster+i+1)
                cluster += count
            with out.open('xb') as target:
                created = True
                target.write(boot)
                target.write(fat)
                target.write(fat)
                target.write(entries)
                target.truncate(sectors * SECTOR)
                for start, length, payload in allocations:
                    target.seek(DATA_SECTOR*SECTOR+(start-2)*CLUSTER)
                    if isinstance(payload, bytes):
                        target.write(payload)
                    else:
                        h = hashlib.sha512()
                        remaining = length
                        while remaining:
                            block = payload.read(min(remaining, 1024*1024))
                            if not block:
                                raise ValueError('package changed during seed copy')
                            h.update(block)
                            target.write(block)
                            remaining -= len(block)
                        if payload.read(1) or not hmac.compare_digest(h.digest(), PACKAGE_SHA512):
                            raise ValueError('package changed during seed copy')
        with out.open('rb') as seed:
            digest = hashlib.file_digest(seed, 'sha256').hexdigest()
        return {'sha256': digest, 'size_bytes': sectors*SECTOR, 'dispatch_allowed': False}
    except BaseException:
        if created:
            out.unlink()
        raise
