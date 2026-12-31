"""Pure offline signature-tool ABI preflight (L145); never opens a process.

Callers must separately retain the real executable, mount configuration and
public input identities, and authorize native execution. The preflight rejects
unknown path semantics before dispatch; its digest binds dependent evidence
but does not prove signature validity or confer dispatch authority.
"""
from pathlib import PureWindowsPath
import hashlib
import json
import re
import struct

CONTRACT_VERSION = 1
MAX_IMAGE = 8 * 1024 * 1024
MAX_PIPE = 8192
MAX_DIAGNOSTIC_PREFIX = 1024
GPGV_2_4_9_SHA256 = "e5b9f232083ac4c7427ad4923e21d26bae0c8b8554db3344ef388088f92919fe"
MSYS_FSTAB_SHA256 = "50718b489a9ef0d4590ef6725f903166c50b6291fb1d9a8c86ff8d221b921aea"
_CANONICAL_FSTAB = (
    "none / cygdrive binary,posix=0,noacl,user 0 0",
    "none /tmp usertemp binary,posix=0,noacl 0 0",
)


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def pe_imports(image):
    """Bounded PE import-table inspection; never execute the binary."""
    _require(type(image) is bytes and 64 <= len(image) <= MAX_IMAGE
             and image[:2] == b"MZ", "invalid PE image")

    def get(fmt, offset):
        _require(type(offset) is int and 0 <= offset <= len(image) - struct.calcsize(fmt),
                 "PE offset outside image")
        return struct.unpack_from(fmt, image, offset)

    pe = get("<I", 0x3c)[0]
    _require(pe <= len(image)-24 and image[pe:pe+4] == b"PE\0\0",
             "invalid PE header")
    machine, sections = get("<HH", pe+4)
    option_size = get("<H", pe+20)[0]
    optional = pe+24
    magic = get("<H", optional)[0]
    _require(machine == 0x8664 and magic == 0x20b and 0 < sections <= 96
             and option_size >= 128 and optional+option_size+sections*40 <= len(image),
             "unsupported or malformed PE ABI")
    directories = get("<I", optional+108)[0]
    _require(directories >= 2, "PE import directory missing")
    table_rva, table_size = get("<II", optional+120)
    _require(table_rva > 0 and 20 <= table_size <= 65536,
             "PE import directory outside scope")
    ranges = []
    section_offset = optional+option_size
    for i in range(sections):
        va, size, offset = get("<III", section_offset + i*40 + 12)
        _require(offset+size <= len(image), "PE section outside image")
        if size:
            ranges.append((va, size, offset))

    def rva_to_offset(rva, width):
        hits = [offset+rva-va for va,size,offset in ranges
                if va <= rva and rva+width <= va+size]
        _require(len(hits) == 1, "ambiguous PE import address")
        return hits[0]

    names = []
    for row in range(0, table_size-19, 20):
        entry = get("<IIIII", rva_to_offset(table_rva+row, 20))
        if not any(entry):
            _require(names and len(names) == len(set(names)),
                     "empty or duplicate PE import table")
            return tuple(names)
        name_rva = entry[3]
        # At most 128 ASCII bytes; each byte checked in the exact mapped range.
        raw = bytearray()
        for i in range(128):
            char = image[rva_to_offset(name_rva+i, 1)]
            if char == 0:
                break
            raw.append(char)
        else:
            raise ValueError("unterminated PE import name")
        try:
            name = bytes(raw).decode("ascii").lower()
        except UnicodeDecodeError as exc:
            raise ValueError("non-ASCII PE import name") from exc
        _require(re.fullmatch(r"[a-z0-9_.-]+\.dll", name) is not None,
                 "invalid PE import DLL name")
        names.append(name)
    raise ValueError("unterminated PE import table")


def verified_msys_fstab(raw, expected_sha256, override_absent):
    """Check exact installed mapping bytes and explicit native absence result."""
    _require(type(raw) is bytes and len(raw) <= 8192 and _pin(expected_sha256)
             and _sha(raw) == expected_sha256, "MSYS fstab identity changed")
    _require(override_absent is True, "MSYS alternate mount absence unverified")
    try:
        lines = raw.decode("ascii", "strict").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError("invalid MSYS mount mapping") from exc
    rows = tuple(line.strip() for line in lines if line.strip()
                 and not line.lstrip().startswith("#"))
    _require(rows == _CANONICAL_FSTAB, "MSYS cygdrive root mapping changed")
    return expected_sha256


def _direct(path):
    _require(type(path) is str and "\x00" not in path, "invalid native path")
    p = PureWindowsPath(path)
    _require(p.is_absolute() and p.drive == "C:" and str(p) == path
             and all(part not in (".", "..") and not part.endswith((" ", "."))
                     and not any(ch in part for ch in '<>:"|?*%') for part in p.parts[1:]),
             "native path is not a canonical fixed C: path")
    return p


def msys_gpgv_preflight(*, executable, image, expected_image_sha256, root,
                        fstab, expected_fstab_sha256, override_absent):
    """Pure check and exact argv/env plan for the known MSYS GPGv host profile.

    Pins must come from the approved, independently reviewed manifest. No
    broad path conversion, auto-detection of trust, or subprocess invocation.
    """
    executable = _direct(executable)
    home_root = _direct(root)
    _require(str(executable) == r"C:\Program Files\Git\usr\bin\gpgv.exe",
             "unknown GPGv executable path")
    _require(_pin(expected_image_sha256) and type(image) is bytes
             and _sha(image) == expected_image_sha256, "GPGv image digest mismatch")
    imports = pe_imports(image)
    _require("msys-2.0.dll" in imports and "cygwin1.dll" not in imports,
             "unknown or non-MSYS GPGv runtime ABI")
    mapping_sha = verified_msys_fstab(fstab, expected_fstab_sha256, override_absent)
    fixed = (home_root/"gnupg", home_root/"gnupg"/"pubring.kbx",
             home_root/"SHA256SUMS.gpg", home_root/"SHA256SUMS")

    def translate(p):
        _require(p in fixed and _direct(str(p)) == p, "public GPGv input scope")
        result = "/c/" + "/".join(p.parts[1:])
        _require(":" not in result and "\\" not in result
                 and str(PureWindowsPath("C:/" + result[3:])) == str(p),
                 "MSYS path conversion did not round-trip")
        return result

    home, keybox, signature, manifest = map(translate, fixed)
    args = [str(executable), "--homedir", home, "--status-fd", "1",
            "--keyring", keybox, signature, manifest]
    env = {"SYSTEMROOT": r"C:\Windows", "WINDIR": r"C:\Windows",
           "PATH": r"C:\Windows\System32;C:\Program Files\Git\usr\bin",
           "GNUPGHOME": home, "LANG": "C", "LC_ALL": "C"}
    plan = {"contract_version": CONTRACT_VERSION, "runtime_abi": "msys2-pe-x64",
            "image_sha256": expected_image_sha256, "fstab_sha256": mapping_sha,
            "imports": list(imports), "native_public_paths": list(map(str, fixed)),
            "argv": args, "environment": env, "authorizes_dispatch": False,
            "signature_verified": False}
    return {**plan, "preflight_sha256": _sha(_canonical(plan))}


def require_exact_request(plan, argv, environment):
    """Prevent any caller from replacing translated paths with DOS spellings."""
    _require(type(plan) is dict and _pin(plan.get("preflight_sha256"))
             and type(argv) in (tuple,list) and type(environment) is dict,
             "signature preflight evidence missing")
    body = {k:v for k,v in plan.items() if k != "preflight_sha256"}
    _require(_sha(_canonical(body)) == plan["preflight_sha256"]
             and plan.get("runtime_abi") == "msys2-pe-x64"
             and plan.get("authorizes_dispatch") is False
             and plan.get("signature_verified") is False
             and list(argv) == plan["argv"] and environment == plan["environment"],
             "signature request differs from exact reviewed preflight")
    return True


def diagnostic_result(stdout, stderr, returncode):
    """Bounded evidence from original process; even rc=0 is not a signature pass."""
    _require(type(stdout) is bytes and type(stderr) is bytes
             and len(stdout) <= MAX_PIPE and len(stderr) <= MAX_PIPE
             and type(returncode) is int and 0 <= returncode <= 0xffffffff,
             "signature diagnostic output bound")
    diag = {"returncode": returncode, "stdout_bytes": len(stdout),
            "stderr_bytes": len(stderr), "stdout_sha256": _sha(stdout),
            "stderr_sha256": _sha(stderr),
            "stdout_prefix": stdout[:MAX_DIAGNOSTIC_PREFIX].decode("utf-8", "replace"),
            "stderr_prefix": stderr[:MAX_DIAGNOSTIC_PREFIX].decode("utf-8", "replace"),
            "stdout_truncated": len(stdout)>MAX_DIAGNOSTIC_PREFIX,
            "stderr_truncated": len(stderr)>MAX_DIAGNOSTIC_PREFIX,
            "signature_verified": False, "authorizes_dispatch": False}
    _require(len(_canonical(diag)) <= 16384, "signature diagnostic record bound")
    return diag


def dependent_evidence_current(receipt, plan):
    """A missing/mismatched preflight digest is STALE for future native use."""
    try:
        require_exact_request(plan, plan['argv'], plan['environment'])
    except (ValueError, KeyError, TypeError):
        return False
    return (type(receipt) is dict
            and receipt.get('preflight_sha256') == plan['preflight_sha256'])
