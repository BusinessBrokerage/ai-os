import hashlib
import io
import json
from pathlib import Path
import struct
import random
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from contextlib import contextmanager

from scripts import eaa_opencode_seed as seed

ELF = b'\x7fELF\x02\x01\x01' + b'\0'*11 + b'\x3e\x00' + b'fake executable bytes'


def archive(path, members=None):
    if members is None:
        members = [('package/package.json', json.dumps({'name':seed.PACKAGE,'version':seed.VERSION}).encode()),
                   ('package/bin/opencode', ELF)]
    with tarfile.open(path, 'w:gz') as tf:
        for name, body in members:
            info = tarfile.TarInfo(name)
            if body is None:
                info.type = tarfile.SYMTYPE
                info.linkname = '../escape'
                tf.addfile(info)
            else:
                info.size = len(body)
                tf.addfile(info, io.BytesIO(body))
    return hashlib.sha512(path.read_bytes()).digest()


class SeedTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.pkg = self.root/'package.tgz'
        self.out = self.root/'opencode'
        self.pin = archive(self.pkg)

    @contextmanager
    def fake_pin(self, pin):
        with patch.multiple(seed, PACKAGE_SHA512=pin, PACKAGE_SIZE=self.pkg.stat().st_size,
                BINARY_SIZE=len(ELF), BINARY_SHA256=hashlib.sha256(ELF).hexdigest(),
                METADATA_SIZE=len(json.dumps({'name':seed.PACKAGE,'version':seed.VERSION}).encode())):
            yield

    def test_hash_gate_and_exclusive_output(self):
        with self.assertRaises(ValueError):
            seed.extract_pinned_binary(self.pkg, self.out)
        self.assertFalse(self.out.exists())
        with self.fake_pin(b'\x00'*64), self.assertRaisesRegex(ValueError, 'integrity'):
            seed.extract_pinned_binary(self.pkg, self.out)
        self.assertFalse(self.out.exists())
        with self.fake_pin(self.pin):
            receipt = seed.extract_pinned_binary(self.pkg, self.out)
            self.assertEqual(self.out.read_bytes(), ELF)
            self.assertEqual(receipt['sha256'], hashlib.sha256(ELF).hexdigest())
            self.assertFalse(receipt['dispatch_allowed'])
            with self.assertRaises(FileExistsError):
                seed.extract_pinned_binary(self.pkg, self.out)
            self.assertEqual(self.out.read_bytes(), ELF)

    def test_unsafe_tar_entries_fail_closed(self):
        meta = ('package/package.json', json.dumps({'name':seed.PACKAGE,'version':seed.VERSION}).encode())
        binary = ('package/bin/opencode', ELF)
        for members in ([meta,binary,binary], [meta,('package/bin/opencode',None)],
                        [meta,binary,('../escape',b'bad')], [meta,('package/bin/opencode',b'MZ')], [meta,('package/bin/opencode',ELF[:-1]+b'!')],
                        [binary], [('package/package.json',b'{"version":"wrong"}'),binary]):
            pin = archive(self.pkg, members)
            with self.fake_pin(pin), self.assertRaises(ValueError):
                seed.extract_pinned_binary(self.pkg, self.out)
            self.assertFalse(self.out.exists())
            self.assertFalse((self.root/'escape').exists())

    def test_fat16_geometry_long_names_and_package_chain(self):
        dest = self.root/'seed.raw'
        self.pin=archive(self.pkg,[('package/bin/opencode', ELF + random.Random(7).randbytes(20000))])
        self.assertGreater(self.pkg.stat().st_size,seed.CLUSTER)
        user = b'#cloud-config\n{}\n'
        meta = b'instance-id: fixture\n'
        with self.fake_pin(self.pin):
            receipt = seed.write_seed(dest, user, meta, self.pkg)
            with self.assertRaises(FileExistsError):
                seed.write_seed(dest, user, meta, self.pkg)
        self.assertFalse(receipt['dispatch_allowed'])
        with dest.open('rb') as fp:
            self.assertEqual(hashlib.file_digest(fp, 'sha256').hexdigest(), receipt['sha256'])
            fp.seek(0)
            b = fp.read(512)
            self.assertEqual(b[510:], b'\x55\xaa')
            self.assertEqual(b[43:62], b'CIDATA     FAT16   ')
            sector, spc, reserved, fat_count, roots, _, _, fat_len = struct.unpack_from('<HBHBHHBH',b,11)
            sectors = struct.unpack_from('<I',b,32)[0]
            self.assertEqual(dest.stat().st_size, sector*sectors)
            self.assertEqual(fat_count,2)
            data = reserved+fat_count*fat_len+roots*32//sector
            self.assertGreaterEqual((sectors-data)//spc,4085)
            fp.seek(reserved*sector)
            fat = fp.read(fat_len*sector)
            self.assertEqual(fat,fp.read(fat_len*sector))
            entries = [fp.read(32) for i in range(7)]
            self.assertEqual(entries[0][:12],b'CIDATA     \x08')
            for i, expected in ((1,'user-data'),(3,'meta-data'),(5,'opencode.tgz')):
                e=entries[i]
                self.assertEqual(e[0],0x41)
                self.assertEqual(e[11],0x0f)
                name=(e[1:11]+e[14:26]+e[28:32]).decode('utf-16le').split('\0')[0]
                self.assertEqual(name,expected)
                checksum=0
                for byte in entries[i+1][:11]:
                    checksum=(((checksum&1)<<7)+(checksum>>1)+byte)&255
                self.assertEqual(e[13],checksum)
            self.assertEqual(entries[6][:11],b'OPENCODETGZ')
            for entry,payload in zip((entries[2],entries[4],entries[6]),(user,meta,self.pkg.read_bytes())):
                cluster=struct.unpack_from('<H',entry,26)[0]
                size=struct.unpack_from('<I',entry,28)[0]
                self.assertEqual(size,len(payload))
                observed=bytearray()
                remaining=size
                while remaining:
                    fp.seek(data*sector+(cluster-2)*spc*sector)
                    block=fp.read(min(remaining,spc*sector))
                    observed.extend(block)
                    remaining-=len(block)
                    following=struct.unpack_from('<H',fat,cluster*2)[0]
                    self.assertEqual(following,cluster+1 if remaining else 0xffff)
                    cluster=following
                self.assertEqual(observed,payload)

    def test_pinned_large_media_geometry_without_allocating_it(self):
        sectors=seed._geometry((1024*1024, 1024, seed.PACKAGE_SIZE))
        self.assertGreater(sectors*512, seed.PACKAGE_SIZE+1024*1024)
        self.assertLess(sectors*512, 132*1024*1024)
        self.assertLess((sectors-seed.DATA_SECTOR)//(seed.CLUSTER//512),65524)

    def test_invalid_seed_inputs_do_not_create_output(self):
        dest=self.root/'seed.raw'
        with self.assertRaises(ValueError):
            seed.write_seed(dest,b'not cloud config',b'abc',self.pkg)
        with self.assertRaises(ValueError):
            seed.write_seed(dest,b'#cloud-config\n{}\n',b'abc',self.pkg)
        self.assertFalse(dest.exists())


if __name__ == '__main__':
    unittest.main()
