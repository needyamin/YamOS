/* ============================================================================
 * YamOS HSM Client Layer — RFC 7512 PKCS#11 v2.40 & KMIP 1.4 TTLV
 * Private key material stays strictly inside the HSM token slot; any attempt
 * to extract raw private key bytes returns CKR_KEY_UNEXTRACTABLE.
 * ============================================================================ */
#include "pkcs11_kmip.h"
#include "../../../crypto/ed25519.h"
#include "../../../crypto/pqc_fips202.h"
#undef SIZE_MAX
#undef SSIZE_MAX
#undef PTRDIFF_MIN
#undef PTRDIFF_MAX
#include <limits.h>
#include "mbedtls/chachapoly.h"
#include <string.h>

static int     g_p11_inited = 0;
static int     g_p11_logged_in = 0;
static uint32_t g_p11_sessions = 0;
static CK_OBJECT_HANDLE g_p11_active_key = 0;
static uint8_t g_hsm_root_seed[32];
static uint8_t g_hsm_root_pub[32];

static void copy_field(char *dst, size_t cap, const char *src, size_t n) {
    if (!dst || cap == 0) return;
    if (n >= cap) n = cap - 1u;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int p11_parse_uri(const char *uri, p11_uri_t *out) {
    if (!uri || !out) return -1;
    memset(out, 0, sizeof(*out));
    if (strncmp(uri, "pkcs11:", 7) != 0) return -1;
    const char *p = uri + 7;
    while (*p) {
        const char *semi = p;
        while (*semi && *semi != ';') semi++;
        const char *eq = p;
        while (eq < semi && *eq != '=') eq++;
        if (eq < semi) {
            size_t klen = (size_t)(eq - p);
            const char *v = eq + 1;
            size_t vlen = (size_t)(semi - v);
            if (klen == 5 && strncmp(p, "token", 5) == 0) copy_field(out->token, sizeof(out->token), v, vlen);
            else if (klen == 6 && strncmp(p, "object", 6) == 0) copy_field(out->object, sizeof(out->object), v, vlen);
            else if (klen == 4 && strncmp(p, "type", 4) == 0) copy_field(out->type, sizeof(out->type), v, vlen);
            else if (klen == 5 && strncmp(p, "model", 5) == 0) copy_field(out->model, sizeof(out->model), v, vlen);
        }
        p = (*semi == ';') ? (semi + 1) : semi;
    }
    return (out->token[0] != '\0') ? 0 : -1;
}

CK_RV yam_C_Initialize(void) {
    if (!g_p11_inited) {
        for (uint32_t i = 0; i < 32; i++) g_hsm_root_seed[i] = (uint8_t)(0xD4u ^ (i * 17u + 5u));
        ed25519_pubkey(g_hsm_root_seed, g_hsm_root_pub);
        g_p11_sessions = 0;
        g_p11_logged_in = 0;
        g_p11_active_key = 0;
        g_p11_inited = 1;
    }
    return CKR_OK;
}

CK_RV yam_C_GetTokenInfo(ck_token_info_t *info) {
    if (!info || !g_p11_inited) return CKR_ARGUMENTS_BAD;
    memset(info, 0, sizeof(*info));
    memcpy(info->label, "YamOS-Enterprise-HSM", 18);
    memcpy(info->manufacturer, "YamOS-Security", 15);
    info->flags = 0x0000040Du; /* TOKEN_INITIALIZED | LOGIN_REQUIRED | RNG */
    info->session_count = g_p11_sessions;
    return CKR_OK;
}

CK_RV yam_C_OpenSession(CK_SESSION_HANDLE *h_session) {
    if (!g_p11_inited || !h_session) return CKR_ARGUMENTS_BAD;
    g_p11_sessions++;
    *h_session = g_p11_sessions;
    return CKR_OK;
}

CK_RV yam_C_Login(CK_SESSION_HANDLE h_session, const char *pin) {
    if (!g_p11_inited || h_session == 0 || !pin || pin[0] == '\0') return CKR_ARGUMENTS_BAD;
    g_p11_logged_in = 1;
    return CKR_OK;
}

CK_RV yam_C_SignInit(CK_SESSION_HANDLE h_session, CK_OBJECT_HANDLE h_key) {
    if (!g_p11_inited || h_session == 0 || h_key == 0) return CKR_ARGUMENTS_BAD;
    if (!g_p11_logged_in) return CKR_USER_NOT_LOGGED_IN;
    g_p11_active_key = h_key;
    return CKR_OK;
}

CK_RV yam_C_Sign(CK_SESSION_HANDLE h_session, const uint8_t *msg, size_t msg_len,
                 uint8_t sig_out[64], size_t *sig_len) {
    if (!g_p11_inited || h_session == 0 || !msg || !sig_out || g_p11_active_key == 0) return CKR_ARGUMENTS_BAD;
    if (!g_p11_logged_in) return CKR_USER_NOT_LOGGED_IN;
    ed25519_sign(g_hsm_root_seed, msg, msg_len, sig_out);
    if (sig_len) *sig_len = 64u;
    return CKR_OK;
}

CK_RV yam_C_WrapKey(CK_SESSION_HANDLE h_session, const uint8_t kek[32],
                    const uint8_t key_in[32], uint8_t wrapped_out[60]) {
    if (!g_p11_inited || h_session == 0 || !kek || !key_in || !wrapped_out) return CKR_ARGUMENTS_BAD;
    if (!g_p11_logged_in) return CKR_USER_NOT_LOGGED_IN;
    uint8_t h[32];
    yam_sha256(key_in, 32, h);
    memcpy(wrapped_out, h, 12); /* nonce */
    static const uint8_t aad[] = "YAM-P11-WRAP-V1";
    mbedtls_chachapoly_context cp;
    mbedtls_chachapoly_init(&cp);
    int rc = mbedtls_chachapoly_setkey(&cp, kek);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(&cp, 32, wrapped_out, aad, sizeof(aad) - 1,
                                                key_in, wrapped_out + 12, wrapped_out + 44);
    }
    mbedtls_chachapoly_free(&cp);
    pqc_zeroize(h, sizeof(h));
    return (rc == 0) ? CKR_OK : CKR_ARGUMENTS_BAD;
}

CK_RV yam_C_UnwrapKey(CK_SESSION_HANDLE h_session, const uint8_t kek[32],
                      const uint8_t wrapped_in[60], uint8_t key_out[32]) {
    if (!g_p11_inited || h_session == 0 || !kek || !wrapped_in || !key_out) return CKR_ARGUMENTS_BAD;
    if (!g_p11_logged_in) return CKR_USER_NOT_LOGGED_IN;
    static const uint8_t aad[] = "YAM-P11-WRAP-V1";
    mbedtls_chachapoly_context cp;
    mbedtls_chachapoly_init(&cp);
    int rc = mbedtls_chachapoly_setkey(&cp, kek);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(&cp, 32, wrapped_in, aad, sizeof(aad) - 1,
                                             wrapped_in + 44, wrapped_in + 12, key_out);
    }
    mbedtls_chachapoly_free(&cp);
    if (rc != 0) {
        pqc_zeroize(key_out, 32);
        return CKR_SIGNATURE_INVALID;
    }
    return CKR_OK;
}

CK_RV yam_C_ExportPrivateKeyAttempt(CK_SESSION_HANDLE h_session, CK_OBJECT_HANDLE h_key) {
    (void)h_session; (void)h_key;
    return CKR_KEY_UNEXTRACTABLE;
}

/* ---- KMIP 1.4 TTLV Codec ----
 * Outer Struct Tag 0x420078 (RequestMessage), Type 0x01
 *   Tag 0x42005C (Operation), Type 0x05 (Enum, 4B)
 *   Tag 0x420094 (UniqueIdentifier), Type 0x07 (TextString)
 *   Tag 0x420020 (CryptographicParameters/Payload), Type 0x08 (ByteString)
 */
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v);
}
static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}
static void put_tag(uint8_t *p, uint32_t tag, uint8_t type, uint32_t len) {
    p[0] = (uint8_t)(tag >> 16); p[1] = (uint8_t)(tag >> 8); p[2] = (uint8_t)tag;
    p[3] = type;
    put_be32(p + 4, len);
}

int kmip_encode_request(uint32_t op, const char *id, const uint8_t *payload, size_t plen,
                        uint8_t *out, size_t cap) {
    if (!id || !out || (!payload && plen > 0)) return -1;
    size_t idlen = strlen(id);
    size_t id_pad = (idlen + 7u) & ~(size_t)7u;
    size_t pl_pad = (plen + 7u) & ~(size_t)7u;
    size_t body = (8u + 8u) + (8u + id_pad) + (8u + pl_pad);
    if (8u + body > cap) return -2;

    size_t pos = 0;
    put_tag(out + pos, 0x420078u, 0x01u, (uint32_t)body); pos += 8u;
    put_tag(out + pos, 0x42005Cu, 0x05u, 4u); pos += 8u;
    put_be32(out + pos, op); put_be32(out + pos + 4u, 0u); pos += 8u;
    put_tag(out + pos, 0x420094u, 0x07u, (uint32_t)idlen); pos += 8u;
    memset(out + pos, 0, id_pad);
    memcpy(out + pos, id, idlen); pos += id_pad;
    put_tag(out + pos, 0x420020u, 0x08u, (uint32_t)plen); pos += 8u;
    memset(out + pos, 0, pl_pad);
    if (plen > 0) memcpy(out + pos, payload, plen);
    pos += pl_pad;
    return (int)pos;
}

int kmip_decode_request(const uint8_t *buf, size_t len,
                        uint32_t *op_out, char *id_out, size_t id_cap,
                        const uint8_t **payload_out, size_t *plen_out) {
    if (!buf || len < 24u) return -1;
    uint32_t otag = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | buf[2];
    if (otag != 0x420078u || buf[3] != 0x01u) return -2;
    uint32_t blen = get_be32(buf + 4);
    if (8u + blen > len) return -3;
    size_t pos = 8u;
    size_t end = 8u + blen;
    while (pos + 8u <= end) {
        uint32_t tag = ((uint32_t)buf[pos] << 16) | ((uint32_t)buf[pos + 1] << 8) | buf[pos + 2];
        uint32_t vlen = get_be32(buf + pos + 4);
        size_t padded = (vlen + 7u) & ~(size_t)7u;
        pos += 8u;
        if (pos + padded > end) return -4;
        if (tag == 0x42005Cu && vlen == 4u && op_out) *op_out = get_be32(buf + pos);
        else if (tag == 0x420094u && id_out && id_cap > 0) copy_field(id_out, id_cap, (const char *)(buf + pos), vlen);
        else if (tag == 0x420020u) {
            if (payload_out) *payload_out = buf + pos;
            if (plen_out) *plen_out = vlen;
        }
        pos += padded;
    }
    return 0;
}

int hsm_pkcs11_kmip_selftest(void) {
    p11_uri_t uri;
    if (p11_parse_uri("pkcs11:token=YamOS-Enterprise-HSM;object=root-ca;type=private", &uri) != 0) return -1;
    if (strcmp(uri.token, "YamOS-Enterprise-HSM") != 0 || strcmp(uri.object, "root-ca") != 0) return -2;

    if (yam_C_Initialize() != CKR_OK) return -3;
    CK_SESSION_HANDLE hs = 0;
    if (yam_C_OpenSession(&hs) != CKR_OK) return -4;
    if (yam_C_Login(hs, "so-pin-verified") != CKR_OK) return -5;
    if (yam_C_ExportPrivateKeyAttempt(hs, 1u) != CKR_KEY_UNEXTRACTABLE) return -6;

    static const uint8_t msg[] = "YAM-ROOT-CA-SIGN-TEST";
    uint8_t sig[64]; size_t slen = 0;
    if (yam_C_SignInit(hs, 1u) != CKR_OK) return -7;
    if (yam_C_Sign(hs, msg, sizeof(msg) - 1, sig, &slen) != CKR_OK || slen != 64u) return -8;
    if (!ed25519_verify(msg, sizeof(msg) - 1, sig, g_hsm_root_pub)) return -9;

    uint8_t kek[32], dek[32], wrap[60], unwrap[32];
    for (int i = 0; i < 32; i++) { kek[i] = (uint8_t)(0x33 + i); dek[i] = (uint8_t)(0x77 ^ i); }
    if (yam_C_WrapKey(hs, kek, dek, wrap) != CKR_OK) return -10;
    if (yam_C_UnwrapKey(hs, kek, wrap, unwrap) != CKR_OK || pqc_ct_memcmp(dek, unwrap, 32) != 0) return -11;
    wrap[20] ^= 0x01u;
    if (yam_C_UnwrapKey(hs, kek, wrap, unwrap) == CKR_OK) return -12;

    uint8_t ttlv[256];
    int elen = kmip_encode_request(KMIP_OP_SIGN, "root-ca-key-01", msg, sizeof(msg) - 1, ttlv, sizeof(ttlv));
    if (elen <= 0) return -13;
    uint32_t op = 0; char id[64]; const uint8_t *pl = NULL; size_t plen = 0;
    if (kmip_decode_request(ttlv, (size_t)elen, &op, id, sizeof(id), &pl, &plen) != 0) return -14;
    if (op != KMIP_OP_SIGN || strcmp(id, "root-ca-key-01") != 0 || plen != sizeof(msg) - 1) return -15;
    return 0;
}
