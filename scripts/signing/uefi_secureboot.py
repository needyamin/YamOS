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

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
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

    # 2. Hash section raw data in ascending PointerToRawData order (EDK2
    # HashPeImage order). EDK2 accumulates SumOfBytesHashed = SizeOfHeaders +
    # sum(SizeOfRawData) and hashes the overlay from that total, not from the
    # end of the last section, so mirror that exactly.
    sec_tbl_off = opt_off + opt_sz
    secs = []
    for i in range(num_sec):
        s_off = sec_tbl_off + i * 40
        sz_raw, ptr_raw = struct.unpack_from("<II", pe_bytes, s_off + 16)
        if sz_raw > 0:
            secs.append((ptr_raw, sz_raw))
    secs.sort()

    sum_hashed = hdr_sz
    for ptr_raw, sz_raw in secs:
        h.update(pe_bytes[ptr_raw:ptr_raw + sz_raw])
        sum_hashed += sz_raw

    # 3. Overlay bytes from SumOfBytesHashed up to the Certificate Table (or EOF)
    end_limit = cert_rva if cert_rva > 0 else len(pe_bytes)
    if end_limit > sum_hashed:
        h.update(pe_bytes[sum_hashed:end_limit])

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


AUTHENTICODE_OID_DER = bytes.fromhex("2b060104018237020104")
SPC_PE_IMAGE_DATA_OID = bytes.fromhex("2b06010401823702010f")
SHA256_ALG_ID_DER = bytes.fromhex("300d06096086480165030402010500")
RSA_ALG_ID_DER = bytes.fromhex("300d06092a864886f70d0101010500")
SIGNED_DATA_OID_DER = bytes.fromhex("2a864886f70d010702")


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_read_tlv(data: bytes, off: int = 0):
    """Return (tag, raw_start, content_start, content_len, end)."""
    raw_start = off
    tag = data[off]
    off += 1
    l = data[off]
    off += 1
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(data[off:off + n], "big")
        off += n
    return tag, raw_start, off, l, off + l


def _der_children(data: bytes, start: int, end: int):
    off = start
    while off < end:
        tag, raw_start, cs, cl, nxt = _der_read_tlv(data, off)
        yield tag, raw_start, cs, cl, nxt
        off = nxt


def _cert_issuer_serial(cert_der: bytes):
    """Extract raw DER TLVs of the certificate issuer Name and serialNumber."""
    tag, _, cs, cl, _ = _der_read_tlv(cert_der, 0)
    assert tag == 0x30, "cert is not a SEQUENCE"
    cert_children = list(_der_children(cert_der, cs, cs + cl))
    assert cert_children and cert_children[0][0] == 0x30, "missing tbsCertificate"
    _, _, tcs, tcl, _ = cert_children[0]
    tbs_children = list(_der_children(cert_der, tcs, tcs + tcl))
    serial_raw = None
    issuer_raw = None
    seen_serial = False
    seen_sig_alg = False
    for tag, raw_start, _, _, nxt in tbs_children:
        if not seen_serial:
            if tag == 0x02:  # serialNumber (after optional [0] version)
                serial_raw = cert_der[raw_start:nxt]
                seen_serial = True
            continue
        if not seen_sig_alg:
            if tag == 0x30:  # signature AlgorithmIdentifier
                seen_sig_alg = True
            continue
        if tag == 0x30:      # issuer Name
            issuer_raw = cert_der[raw_start:nxt]
            break
    assert serial_raw and issuer_raw, "failed to parse issuer/serial from certificate"
    return issuer_raw, serial_raw


def build_spc_indirect_data(pe_digest: bytes) -> bytes:
    """Build a DER SpcIndirectDataContent whose trailing field is the PE digest.

    EDK2's AuthenticodeVerify reads the ASN.1 SEQUENCE length and compares the
    last HashSize bytes of the content against the computed PE image hash, then
    verifies the PKCS#7 signature over the SEQUENCE contents.
    """
    assert len(pe_digest) == 32
    flags = _der_tlv(0x03, b"\x00")                 # SpcPeImageFlags (0)
    spc_string = _der_tlv(0x81, b"\x00")            # SpcString.ascii [1]
    file_link = _der_tlv(0xA2, spc_string)           # SpcLink.file [2] EXPLICIT
    pe_image_data = _der_tlv(0x30, flags + file_link)
    spc_data = _der_tlv(0x30, _der_tlv(0x06, SPC_PE_IMAGE_DATA_OID) + pe_image_data)
    digest_info = _der_tlv(0x30, SHA256_ALG_ID_DER + _der_tlv(0x04, pe_digest))
    return _der_tlv(0x30, spc_data + digest_info)


def _sign_pkcs1_sha256(key_path: str, data: bytes) -> bytes:
    res = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path],
                         input=data, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(f"openssl dgst sign failed: {res.stderr.decode('utf-8', 'replace')}")
    return res.stdout


def sign_authenticode_cms(spc_content: bytes, key_path: str, cert_der: bytes, out_path: str):
    """Build a real Authenticode PKCS#7 SignedData.

    ContentInfo.contentType is SPC_INDIRECT_DATA_OBJID and content[0] is the
    SpcIndirectDataContent SEQUENCE directly (no OCTET STRING wrapper), exactly
    as Authenticode/EDK2 expect. The RSA-SHA256 signature covers the SEQUENCE
    contents (excluding its tag+length), which is what EDK2 passes to
    PKCS7_verify via AuthenticodeVerify.
    """
    tag, _, cs, cl, _ = _der_read_tlv(spc_content, 0)
    assert tag == 0x30
    inner = spc_content[cs:cs + cl]
    sig = _sign_pkcs1_sha256(key_path, inner)
    issuer_raw, serial_raw = _cert_issuer_serial(cert_der)

    issuer_and_serial = _der_tlv(0x30, issuer_raw + serial_raw)
    signer_info = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x01") + issuer_and_serial + SHA256_ALG_ID_DER +
        RSA_ALG_ID_DER + _der_tlv(0x04, sig),
    )
    inner_content_info = _der_tlv(
        0x30,
        _der_tlv(0x06, AUTHENTICODE_OID_DER) + _der_tlv(0xA0, spc_content),
    )
    certificates = _der_tlv(0xA0, cert_der)
    signed_data = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x01") + _der_tlv(0x31, SHA256_ALG_ID_DER) +
        inner_content_info + certificates + _der_tlv(0x31, signer_info),
    )
    content_info = _der_tlv(
        0x30,
        _der_tlv(0x06, SIGNED_DATA_OID_DER) + _der_tlv(0xA0, signed_data),
    )
    with open(out_path, "wb") as f:
        f.write(content_info)
    return content_info


def extract_authenticode_signature(cms_der: bytes) -> bytes:
    """Return the signerInfo encryptedDigest OCTET STRING from our PKCS#7."""
    _, _, ocs, ocl, _ = _der_read_tlv(cms_der, 0)
    ci = list(_der_children(cms_der, ocs, ocs + ocl))
    assert len(ci) >= 2 and ci[1][0] == 0xA0
    sd_seq = cms_der[ci[1][2]:ci[1][4]]
    tag, _, scs, scl, _ = _der_read_tlv(sd_seq, 0)
    assert tag == 0x30
    fields = list(_der_children(sd_seq, scs, scs + scl))
    assert fields and fields[-1][0] == 0x31, "missing signerInfos SET"
    signer_set = sd_seq[fields[-1][2]:fields[-1][4]]
    si = list(_der_children(signer_set, 0, len(signer_set)))
    assert si and si[0][0] == 0x30
    si_seq = signer_set[si[0][2]:si[0][4]]
    sif = list(_der_children(si_seq, 0, len(si_seq)))
    octets = [f for f in sif if f[0] == 0x04]
    assert octets, "missing signature OCTET STRING"
    return si_seq[octets[-1][2]:octets[-1][4]]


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

    # 2. Build a real Authenticode SpcIndirectDataContent and sign it as a
    # PKCS#7 SignedData with content type SPC_INDIRECT_DATA_OBJID
    # (1.3.6.1.4.1.311.2.1.4). EDK2/OVMF AuthenticodeVerify requires this exact
    # content type and compares the trailing digest of SpcIndirectDataContent
    # against the PE/COFF image hash.
    orig_pe = open(efi_src, "rb").read()
    pad_hdr = (-len(orig_pe)) & 7
    pe_padded = orig_pe + (b"\x00" * pad_hdr)
    digest, cksum_off, cert_dir_off, _, _ = pe_authenticode_digest(pe_padded)
    dig_path = os.path.join(work, "pe.sha256")
    spc_path = os.path.join(work, "spc_indirect.der")
    cms_path = os.path.join(work, "pe.cms")
    with open(dig_path, "wb") as f:
        f.write(digest)
    spc_content = build_spc_indirect_data(digest)
    with open(spc_path, "wb") as f:
        f.write(spc_content)
    db_cert_der = open(certs["DB"][2], "rb").read()
    cms_der = sign_authenticode_cms(spc_content, certs["DB"][0], db_cert_der, cms_path)

    # Authenticode sanity: custom content type OID present, trailing digest matches.
    assert AUTHENTICODE_OID_DER in cms_der, "CMS is missing SPC_INDIRECT_DATA_OBJID content type"
    assert spc_content[-32:] == digest, "SpcIndirectDataContent does not end in PE digest"

    # WIN_CERTIFICATE: dwLength(4) wRevision(2=0x0200) wCertificateType(2=0x0002).
    # dwLength is the unaligned certificate length; the PE certificate table
    # itself is padded to an 8-byte boundary as required by the PE/COFF spec
    # and EDK2's DxeImageVerificationLib loop.
    cert_off = len(pe_padded)
    wc_len = 8 + len(cms_der)
    wc_pad = (-wc_len) & 7
    win_cert = struct.pack("<IHH", wc_len, 0x0200, 0x0002) + cms_der + (b"\x00" * wc_pad)
    dir_size = len(win_cert)

    signed_pe = bytearray(pe_padded + win_cert)
    struct.pack_into("<II", signed_pe, cert_dir_off, cert_off, dir_size)
    struct.pack_into("<I", signed_pe, cksum_off, 0)

    signed_path = os.path.join(work, "BOOTX64.signed.efi")
    with open(signed_path, "wb") as f:
        f.write(signed_pe)

    # 3. Positive verification on signed PE
    s_dig, _, _, s_crva, s_csz = pe_authenticode_digest(bytes(signed_pe))
    assert s_dig == digest, "Signed PE Authenticode digest changed unexpectedly"
    assert s_crva == cert_off and s_csz == dir_size, "Security directory geometry mismatch"
    wc_off = s_crva
    dw_len, w_rev, w_type = struct.unpack_from("<IHH", signed_pe, wc_off)
    assert w_rev == 0x0200 and w_type == 0x0002, "Bad WIN_CERTIFICATE header"
    assert dw_len == wc_len and dir_size >= dw_len, "Bad WIN_CERTIFICATE length/padding"
    extracted_cms = bytes(signed_pe[wc_off + 8:wc_off + dw_len])
    assert extracted_cms == cms_der, "Extracted CMS differs from signed CMS"
    ext_cms_p = os.path.join(work, "ext.cms")
    with open(ext_cms_p, "wb") as f:
        f.write(extracted_cms)
    # Verify the Authenticode signature over the SpcIndirectDataContent
    # contents (EDK2 AuthenticodeVerify semantics) against the DB public key.
    db_pub_path = os.path.join(work, "DB.pub.pem")
    run_openssl(["x509", "-in", certs["DB"][1], "-pubkey", "-noout", "-out", db_pub_path])
    _, _, inner_cs, inner_cl, _ = _der_read_tlv(spc_content, 0)
    inner_path = os.path.join(work, "spc_inner.bin")
    with open(inner_path, "wb") as f:
        f.write(spc_content[inner_cs:inner_cs + inner_cl])
    sig_path = os.path.join(work, "db.sig.bin")
    sig_bytes = extract_authenticode_signature(cms_der)
    with open(sig_path, "wb") as f:
        f.write(sig_bytes)
    v_res = subprocess.run([
        "openssl", "dgst", "-sha256", "-verify", db_pub_path,
        "-signature", sig_path, inner_path
    ], capture_output=True)
    if v_res.returncode != 0:
        print(f"[UEFI-SB] STRICT DB verification failed: {v_res.stderr.decode()}", file=sys.stderr)
        return 1

    # 4. Negative tests:
    # (a) Unsigned PE has no WIN_CERTIFICATE (cert_sz == 0)
    _, _, _, u_crva, u_csz = pe_authenticode_digest(orig_pe)
    unsigned_rejected = (u_crva == 0 and u_csz == 0)
    assert unsigned_rejected, "Unsigned PE unexpectedly had Security DataDirectory!"

    # (b) Tampered signed PE: image digest changes and CMS no longer verifies
    # against the tampered SpcIndirectDataContent.
    tampered_pe = bytearray(signed_pe)
    tampered_pe[0x500] ^= 0x55
    t_dig, _, _, _, _ = pe_authenticode_digest(bytes(tampered_pe))
    assert t_dig != digest, "Tampered PE digest unexpectedly unchanged"
    tampered_spc = build_spc_indirect_data(t_dig)
    _, _, t_cs, t_cl, _ = _der_read_tlv(tampered_spc, 0)
    tampered_inner_p = os.path.join(work, "tampered_inner.bin")
    with open(tampered_inner_p, "wb") as f:
        f.write(tampered_spc[t_cs:t_cs + t_cl])
    t_res = subprocess.run([
        "openssl", "dgst", "-sha256", "-verify", db_pub_path,
        "-signature", sig_path, tampered_inner_p
    ], capture_output=True)
    assert t_res.returncode != 0, "Tampered PE unexpectedly passed Authenticode verification!"

    # (c) Rogue signer fails against trusted DB CA
    rogue_cms_p = os.path.join(work, "rogue.cms")
    rogue_der = open(certs["ROGUE"][2], "rb").read()
    sign_authenticode_cms(spc_content, certs["ROGUE"][0], rogue_der, rogue_cms_p)
    rogue_sig_p = os.path.join(work, "rogue.sig.bin")
    rogue_cms = open(rogue_cms_p, "rb").read()
    with open(rogue_sig_p, "wb") as f:
        f.write(extract_authenticode_signature(rogue_cms))
    r_res = subprocess.run([
        "openssl", "dgst", "-sha256", "-verify", db_pub_path,
        "-signature", rogue_sig_p, inner_path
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
        "authenticode_content_type": "1.3.6.1.4.1.311.2.1.4",
        "spc_indirect_data": True,
        "pe_digest_match": True,
        "win_cert_dir_size": dir_size,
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
