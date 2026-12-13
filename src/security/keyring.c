/* ============================================================================
 * YamKernel — Kernel Keyring (Ed25519 Trust Store for SEC-B Runtime Verification)
 * ============================================================================ */
#include "keyring.h"
#include "../lib/kprintf.h"
#include "../lib/string.h"

extern void kpanic(const char *msg);

/* Pinned SEC-B development Ed25519 public key (tools/ypkg/spid3r-runtime-ed25519.pub). */
static const u8 g_spid3r_runtime_ed25519_pub[ED25519_PUBKEY_BYTES] = {
    0x16, 0x4c, 0xde, 0x3e, 0xfe, 0xe9, 0xb1, 0x83,
    0xf9, 0x3e, 0x93, 0xff, 0x2b, 0xd8, 0x65, 0x69,
    0x43, 0xb7, 0x51, 0xad, 0x71, 0x84, 0xbf, 0x80,
    0xf1, 0xae, 0xd2, 0x26, 0x4f, 0xec, 0x0a, 0x4c
};

const u8 *keyring_spid3r_pubkey(void) {
    return g_spid3r_runtime_ed25519_pub;
}

bool keyring_verify_ed25519(const u8 *msg, usize msg_len,
                            const u8 sig[ED25519_SIG_BYTES],
                            const u8 *opt_pubkey, u32 flags) {
    if (!sig || (!msg && msg_len > 0)) return false;

    const u8 *pk = g_spid3r_runtime_ed25519_pub;
    if (opt_pubkey) {
        if (flags & YAM_KEYRING_FLAG_PINNED) {
            u32 diff = 0;
            for (u32 i = 0; i < ED25519_PUBKEY_BYTES; i++) {
                diff |= (u32)(opt_pubkey[i] ^ g_spid3r_runtime_ed25519_pub[i]);
            }
            if (diff != 0) return false;
        }
        pk = opt_pubkey;
    }

    return ed25519_verify(msg, msg_len, sig, pk);
}

void keyring_self_test(void) {
    /* RFC 8032 §7.1 Test Vector 1 (empty message) */
    static const u8 tv_pk[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    static const u8 tv_sig[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };

    if (!ed25519_verify((const u8 *)"", 0, tv_sig, tv_pk)) {
        kpanic("[KEYRING] RFC 8032 Ed25519 positive vector failed");
    }

    u8 bad_sig[64];
    memcpy(bad_sig, tv_sig, sizeof(bad_sig));
    bad_sig[0] ^= 0x01u;
    if (ed25519_verify((const u8 *)"", 0, bad_sig, tv_pk)) {
        kpanic("[KEYRING] RFC 8032 Ed25519 negative vector accepted tampered sig");
    }

    /* Check wrong-message rejection against pinned Spid3r key */
    static const u8 dummy_msg[8] = { 'S','P','I','D','3','R','!','0' };
    if (keyring_verify_ed25519(dummy_msg, sizeof(dummy_msg), tv_sig, NULL, YAM_KEYRING_FLAG_PINNED)) {
        kpanic("[KEYRING] Pinned Ed25519 key accepted invalid signature");
    }

    kprintf_color(0xFF00FF88, "[KEYRING] Ed25519 RFC 8032 self-test: PASS (pinned SEC-B key active)\n");
}
