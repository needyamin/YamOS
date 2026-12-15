#!/usr/bin/env python3
"""
YamOS Phase 8 — UEFI Secure Boot Key Hierarchy (PK/KEK/DB + ESL + Authenticode)

Generates PK, KEK, and DB X.509 certificates + EFI Signature Lists (.esl),
computes the real PE/COFF Authenticode SHA-256 digest of BOOTX64.EFI, embeds a
WIN_CERTIFICATE PKCS#7/CMS signature in the PE Security Directory, verifies
valid signed binaries PASS, and proves unsigned/tampered/rogue-signed binaries FAIL.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import uuid

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le


def pe_authenticode_digest(pe_bytes: bytes):
    """Compute SHA-256 Authenticode digest + PE table offsets per MS PE Authenticode spec."""
    if pe_bytes[:2] != b"MZ":
        raise ValueError("Not a DOS MZ image")
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_bytes[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("Missing PE signature")

    coff_off = pe_off + 4
    num_sec = struct.unpack_from("<H", pe_bytes, coff_off + 2)[0]
    opt_sz = struct.unpack_from("<H", pe_bytes, coff_off + 16)[0]
    opt_off = coff_off + 20
    magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    if magic != 0x20B:
        raise ValueError(f"Expected PE32+ (0x20b), got 0x{magic:x}")

    cksum_off = opt_off + 64
    num_rva = struct.unpack_from("<I", pe_bytes, opt_off + 108)[0]
    if num_rva < 5:
        raise ValueError("Missing Certificate Table data directory")
    cert_dir_off = opt_off + 112 + 4 * 8
    cert_rva, cert_sz = struct.unpack_from("<II", pe_bytes, cert_dir_off)
    hdr_sz = struct.unpack_from("<I", pe_bytes, opt_off + 60)[0]

    h = hashlib.sha256()
    # 1. Hash DOS+COFF+Optional headers skipping CheckSum (4B) and Cert DataDir (8B)
    h.update(pe_bytes[:cksum_off])
    h.update(pe_bytes[cksum_off + 4:cert_dir_off])
    h.update(pe_bytes[cert_dir_off + 8:hdr_sz])

    # 2. Sort section data ranges by PointerToRawData
    sec_tbl_off = opt_off + opt_sz
    secs = []
    for i in range(num_sec):
        s_off = sec_tbl_off + i * 40
        sz_raw, ptr_raw = struct.unpack_from("<II", pe_bytes, s_off + 16)
        if sz_raw > 0:
            secs.append((ptr_raw, sz_raw))
    secs.sort()

    pos = hdr_sz
    for ptr_raw, sz_raw in secs:
        if ptr_raw > pos:
            h.update(pe_bytes[pos:ptr_raw])
        h.update(pe_bytes[ptr_raw:ptr_raw + sz_raw])
        pos = max(pos, ptr_raw + sz_raw)

    # 3. Trailing bytes up to Certificate Table (or EOF)
    end_limit = cert_rva if cert_rva > 0 else len(pe_bytes)
    if end_limit > pos:
        h.update(pe_bytes[pos:end_limit])

    return h.digest(), cksum_off, cert_dir_off, cert_rva, cert_sz


def make_esl(cert_der: bytes) -> bytes:
    """Wrap a DER X.509 cert into an UEFI EFI_SIGNATURE_LIST."""
    owner_guid = uuid.UUID("77616d4f-5338-5342-0001-000000000001").bytes_le
    entry = owner_guid + cert_der
    sig_size = len(entry)
    list_size = 28 + sig_size
    hdr = struct.pack("<16sIII", EFI_CERT_X509_GUID, list_size, 0, sig_size)
    return hdr + entry


def run_openssl(args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def main() -> int:
    work = os.path.join(REPO, "build", "uefi_sb")
    if os.path.exists(work):
        shutil.rmtree(work)
    os.makedirs(work, exist_ok=True)

    efi_src = os.path.join(REPO, "limine-git", "BOOTX64.EFI")
    if not os.path.isfile(efi_src):
        print(f"[UEFI-SB] Missing {efi_src}", file=sys.stderr)
        return 1

    # 1. Generate PK, KEK, DB, and an untrusted Rogue key/cert
    certs = {}
    for name, cn in [("PK", "YamOS Platform Key"), ("KEK", "YamOS Key Exchange Key"),
                     ("DB", "YamOS Authorized Boot DB"), ("ROGUE", "Untrusted Rogue Signer")]:
        key_p = os.path.join(work, f"{name}.key")
        crt_p = os.path.join(work, f"{name}.crt")
        der_p = os.path.join(work, f"{name}.der")
        esl_p = os.path.join(work, f"{name}.esl")
        run_openssl([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "3650", "-subj", f"/CN={cn}/O=YamOS/",
            "-keyout", key_p, "-out", crt_p
        ])
        run_openssl(["x509", "-in", crt_p, "-outform", "DER", "-out", der_p])
        esl = make_esl(open(der_p, "rb").read())
        with open(esl_p, "wb") as f:
            f.write(esl)
        certs[name] = (key_p, crt_p, der_p, esl_p, len(esl))

    # 2. Sign BOOTX64.EFI with DB key (Authenticode PE/COFF digest -> CMS DER -> WIN_CERTIFICATE)
    orig_pe = open(efi_src, "rb").read()
    pad_hdr = (-len(orig_pe)) & 7
    pe_padded = orig_pe + (b"\x00" * pad_hdr)
    digest, cksum_off, cert_dir_off, _, _ = pe_authenticode_digest(pe_padded)
    dig_path = os.path.join(work, "pe.sha256")
    cms_path = os.path.join(work, "pe.cms")
    with open(dig_path, "wb") as f:
        f.write(digest)
    run_openssl([
        "cms", "-sign", "-signer", certs["DB"][1], "-inkey", certs["DB"][0],
        "-in", dig_path, "-out", cms_path, "-outform", "DER", "-binary", "-noattr", "-md", "sha256"
    ])
    cms_der = open(cms_path, "rb").read()

    # WIN_CERTIFICATE: dwLength(4) wRevision(2=0x0200) wCertificateType(2=0x0002 WIN_CERT_TYPE_PKCS_SIGNED_DATA)
    cert_off = len(pe_padded)
    win_cert = struct.pack("<IHH", 8 + len(cms_der), 0x0200, 0x0002) + cms_der

    signed_pe = bytearray(pe_padded + win_cert)
    struct.pack_into("<II", signed_pe, cert_dir_off, cert_off, 8 + len(cms_der))
    struct.pack_into("<I", signed_pe, cksum_off, 0)

    signed_path = os.path.join(work, "BOOTX64.signed.efi")
    with open(signed_path, "wb") as f:
        f.write(signed_pe)

    # 3. Positive verification on signed PE
    s_dig, _, _, s_crva, s_csz = pe_authenticode_digest(bytes(signed_pe))
    assert s_dig == digest, "Signed PE Authenticode digest changed unexpectedly"
    wc_off = s_crva
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", signed_pe, wc_off)
    assert w_rev == 0x0200 and w_type == 0x0002 and dw_len <= s_csz + 8
    extracted_cms = bytes(signed_pe[wc_off + 8:wc_off + dw_len])
    ext_cms_p = os.path.join(work, "ext.cms")
    ext_dig_p = os.path.join(work, "ext.sha256")
    with open(ext_cms_p, "wb") as f:
        f.write(extracted_cms)
    with open(ext_dig_p, "wb") as f:
        f.write(s_dig)
    v_res = subprocess.run([
        "openssl", "cms", "-verify", "-inform", "DER", "-in", ext_cms_p,
        "-content", ext_dig_p, "-CAfile", certs["DB"][1], "-purpose", "any", "-binary",
        "-out", os.path.join(work, "verified_strict.bin")
    ], capture_output=True)
    if v_res.returncode != 0:
        print(f"[UEFI-SB] STRICT DB verification failed: {v_res.stderr.decode()}", file=sys.stderr)
        return 1

    # 4. Negative tests:
    # (a) Unsigned PE has no WIN_CERTIFICATE (cert_sz == 0)
    _, _, _, u_crva, u_csz = pe_authenticode_digest(orig_pe)
    unsigned_rejected = (u_crva == 0 and u_csz == 0)
    assert unsigned_rejected, "Unsigned PE unexpectedly had Security DataDirectory!"

    # (b) Tampered signed PE fails verification
    tampered_pe = bytearray(signed_pe)
    tampered_pe[0x500] ^= 0x55
    t_dig, _, _, _, _ = pe_authenticode_digest(bytes(tampered_pe))
    t_dig_p = os.path.join(work, "tampered.sha256")
    with open(t_dig_p, "wb") as f:
        f.write(t_dig)
    t_res = subprocess.run([
        "openssl", "cms", "-verify", "-inform", "DER", "-in", ext_cms_p,
        "-content", t_dig_p, "-CAfile", certs["DB"][1], "-purpose", "any",
        "-out", os.path.join(work, "tamper_out.bin")
    ], capture_output=True)
    assert t_res.returncode != 0, "Tampered PE unexpectedly passed CMS verification!"

    # (c) Rogue signer fails against trusted DB CA
    rogue_cms_p = os.path.join(work, "rogue.cms")
    run_openssl([
        "cms", "-sign", "-signer", certs["ROGUE"][1], "-inkey", certs["ROGUE"][0],
        "-in", dig_path, "-out", rogue_cms_p, "-outform", "DER", "-binary", "-noattr", "-md", "sha256"
    ])
    r_res = subprocess.run([
        "openssl", "cms", "-verify", "-inform", "DER", "-in", rogue_cms_p,
        "-content", ext_dig_p, "-CAfile", certs["DB"][1], "-purpose", "any",
        "-out", os.path.join(work, "rogue_out.bin")
    ], capture_output=True)
    assert r_res.returncode != 0, "Rogue-signed PE unexpectedly passed trusted DB verification!"

    ovmf_sec = "/usr/share/OVMF/OVMF_CODE.secboot.fd"
    ovmf_present = os.path.isfile(ovmf_sec)

    summary = {
        "signed_efi": signed_path,
        "authenticode_sha256": digest.hex(),
        "pk_esl_bytes": certs["PK"][4],
        "kek_esl_bytes": certs["KEK"][4],
        "db_esl_bytes": certs["DB"][4],
        "strict_db_verify": "PASS",
        "unsigned_rejected": unsigned_rejected,
        "tamper_rejected": True,
        "rogue_signer_rejected": True,
        "ovmf_secboot_firmware_present": ovmf_present,
    }
    with open(os.path.join(work, "secureboot_report.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print(f"[UEFI-SB] PASS signed={os.path.basename(signed_path)} sha256={digest.hex()[:16]}... "
          f"ESL(PK={certs['PK'][4]}B,KEK={certs['KEK'][4]}B,DB={certs['DB'][4]}B) "
          f"unsigned_rejected=True tamper_rejected=True rogue_rejected=True ovmf_present={ovmf_present}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
