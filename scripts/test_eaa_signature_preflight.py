import hashlib
import json
import struct
import unittest

from scripts import eaa_signature_preflight as p


FSTAB = (b"# MSYS mount table\n"
         b"none / cygdrive binary,posix=0,noacl,user 0 0\n"
         b"none /tmp usertemp binary,posix=0,noacl 0 0\n")
ROOT = r"C:\reviewed\public-inputs"


def synthetic_pe(names):
    raw = bytearray(1024)
    raw[:2] = b"MZ"
    struct.pack_into("<I",raw,0x3c,0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH",raw,0x84,0x8664,1)
    struct.pack_into("<H",raw,0x94,240)
    opt = 0x98
    struct.pack_into("<H",raw,opt,0x20b)
    struct.pack_into("<I",raw,opt+108,16)
    struct.pack_into("<II",raw,opt+120,0x1000,20*(len(names)+1))
    section=opt+240
    struct.pack_into("<IIII",raw,section+8,512,0x1000,512,0x200)
    for i,name in enumerate(names):
        text = name.encode("ascii")+b"\0"
        loc=0x100+i*32
        struct.pack_into("<IIIII",raw,0x200+i*20,0,0,0,0x1000+loc,0)
        raw[0x200+loc:0x200+loc+len(text)]=text
    return bytes(raw)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class SignaturePreflightTests(unittest.TestCase):
    def plan(self, image=None, fstab=FSTAB, absent=True, root=ROOT, **kwargs):
        image = image if image is not None else synthetic_pe(["msys-2.0.dll","KERNEL32.dll"])
        return p.msys_gpgv_preflight(executable=r"C:\Program Files\Git\usr\bin\gpgv.exe",
            image=image,expected_image_sha256=kwargs.get("image_sha256",digest(image)),
            root=root,fstab=fstab,expected_fstab_sha256=kwargs.get("fstab_sha256",digest(fstab)),
            override_absent=absent)

    def test_exact_msys_abi_and_translated_request(self):
        plan = self.plan()
        self.assertEqual(plan["runtime_abi"],"msys2-pe-x64")
        self.assertEqual(plan["argv"][6],"/c/reviewed/public-inputs/gnupg/pubring.kbx")
        self.assertEqual(plan["environment"]["GNUPGHOME"],"/c/reviewed/public-inputs/gnupg")
        self.assertFalse(plan["authorizes_dispatch"])
        self.assertFalse(plan["signature_verified"])
        self.assertTrue(p.require_exact_request(plan,plan["argv"],plan["environment"]))
        old=list(plan["argv"]);old[6]=ROOT+r"\gnupg\pubring.kbx"
        with self.assertRaises(ValueError):p.require_exact_request(plan,old,plan["environment"])
        with self.assertRaises(ValueError):p.require_exact_request(plan,plan["argv"],
            {**plan["environment"],"GNUPGHOME":ROOT+r"\gnupg"})

    def test_wrong_abi_or_malformed_image_holds(self):
        for names in (["KERNEL32.dll"],["cygwin1.dll"],["msys-2.0.dll","cygwin1.dll"],
                      ["msys-2.0.dll","MSYS-2.0.dll"]):
            with self.assertRaises(ValueError):self.plan(synthetic_pe(names))
        with self.assertRaises(ValueError):self.plan(b"MZ"+b"\0"*100)
        with self.assertRaises(ValueError):self.plan(image_sha256="a"*64)
        with self.assertRaises(ValueError):self.plan(synthetic_pe(["msys-2.0.dll"])[:300])

    def test_mount_mapping_and_override_are_fail_closed(self):
        for unknown in (False,None,1):
            with self.assertRaises(ValueError):self.plan(absent=unknown)
        with self.assertRaises(ValueError):self.plan(fstab=FSTAB.replace(b"none / cygdrive",b"none /mnt cygdrive"))
        with self.assertRaises(ValueError):self.plan(fstab=FSTAB+b"none /c other 0 0\n")
        with self.assertRaises(ValueError):self.plan(fstab_sha256="a"*64)
        for root in ("D:\\other", "C:\\reviewed\\..\\other","C:\\reviewed\\public-inputs\\."):
            with self.assertRaises(ValueError):self.plan(root=root)

    def test_original_failure_diagnostics_are_bounded(self):
        diag=p.diagnostic_result(b"[GNUPG:] ERROR\n",b"invalid key resource URL\n",2)
        self.assertEqual(diag["returncode"],2)
        self.assertIn("invalid key resource",diag["stderr_prefix"])
        self.assertFalse(diag["signature_verified"])
        self.assertFalse(p.diagnostic_result(b"VALIDSIG",b"",0)["signature_verified"])
        oversized=p.diagnostic_result(b"\x1b"*8192,b"\x00"*8192,2)
        self.assertTrue(oversized["stdout_truncated"] and oversized["stderr_truncated"])
        self.assertLessEqual(len(json.dumps(oversized,ensure_ascii=True,separators=(",",":"))),16384)
        with self.assertRaises(ValueError):p.diagnostic_result(b"x"*8193,b"",1)
        with self.assertRaises(ValueError):p.diagnostic_result(b"",b"",True)

    def test_dependency_changes_make_evidence_stale(self):
        plan=self.plan()
        prior={"preflight_sha256":plan["preflight_sha256"]}
        self.assertTrue(p.dependent_evidence_current(prior,plan))
        self.assertFalse(p.dependent_evidence_current({},plan))
        self.assertFalse(p.dependent_evidence_current(prior,self.plan(root=r"C:\other")))
        self.assertFalse(p.dependent_evidence_current(prior,self.plan(fstab=FSTAB+b"# changed version\n")))
        tampered={**plan,"argv":[*plan["argv"][:-1],"changed"]}
        self.assertFalse(p.dependent_evidence_current(prior,tampered))


if __name__ == "__main__":
    unittest.main()
