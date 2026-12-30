/* ============================================================================
 * YamOS National-Security HSM Layer — RFC 7512 PKCS#11 v2.40 & KMIP 1.4 TTLV
 * Pure C11, non-exportable private key boundary, freestanding Ring-3 compatible.
 * ============================================================================ */
#ifndef _OS_LIB_HSM_PKCS11_KMIP_H
#define _OS_LIB_HSM_PKCS11_KMIP_H

#include <stdint.h>
#include <stddef.h>

typedef uint32_t CK_ULONG;
typedef uint32_t CK_RV;
typedef uint32_t CK_SESSION_HANDLE;
typedef uint32_t CK_OBJECT_HANDLE;

#define CKR_OK                     0x00000000u
#define CKR_ARGUMENTS_BAD          0x00000007u
#define CKR_KEY_UNEXTRACTABLE      0x0000006Au
#define CKR_USER_NOT_LOGGED_IN     0x00000101u
#define CKR_SIGNATURE_INVALID      0x000000C0u

typedef struct {
    char token[64];
    char object[64];
    char type[32];
    char model[32];
} p11_uri_t;

typedef struct {
    char     label[32];
    char     manufacturer[32];
    uint32_t flags;
    uint32_t session_count;
} ck_token_info_t;

/* RFC 7512 PKCS#11 URI parser (`pkcs11:token=...;object=...;type=...`) */
int p11_parse_uri(const char *uri, p11_uri_t *out);

/* Minimal Cryptoki v2.40 token API (keys are non-exportable) */
CK_RV yam_C_Initialize(void);
CK_RV yam_C_GetTokenInfo(ck_token_info_t *info);
CK_RV yam_C_OpenSession(CK_SESSION_HANDLE *h_session);
CK_RV yam_C_Login(CK_SESSION_HANDLE h_session, const char *pin);
CK_RV yam_C_SignInit(CK_SESSION_HANDLE h_session, CK_OBJECT_HANDLE h_key);
CK_RV yam_C_Sign(CK_SESSION_HANDLE h_session, const uint8_t *msg, size_t msg_len,
                 uint8_t sig_out[64], size_t *sig_len);
CK_RV yam_C_WrapKey(CK_SESSION_HANDLE h_session, const uint8_t kek[32],
                    const uint8_t key_in[32], uint8_t wrapped_out[60]);
CK_RV yam_C_UnwrapKey(CK_SESSION_HANDLE h_session, const uint8_t kek[32],
                      const uint8_t wrapped_in[60], uint8_t key_out[32]);
CK_RV yam_C_ExportPrivateKeyAttempt(CK_SESSION_HANDLE h_session, CK_OBJECT_HANDLE h_key);

/* KMIP 1.4 TTLV binary wire codec */
#define KMIP_OP_CREATE    0x01u
#define KMIP_OP_LOCATE    0x08u
#define KMIP_OP_GET       0x0Au
#define KMIP_OP_ENCRYPT   0x1Bu
#define KMIP_OP_DECRYPT   0x1Cu
#define KMIP_OP_SIGN      0x1Du

int kmip_encode_request(uint32_t op, const char *id, const uint8_t *payload, size_t plen,
                        uint8_t *out, size_t cap);
int kmip_decode_request(const uint8_t *buf, size_t len,
                        uint32_t *op_out, char *id_out, size_t id_cap,
                        const uint8_t **payload_out, size_t *plen_out);

/* Full self-test (RFC 7512 URI, Cryptoki non-exportable sign/wrap, KMIP TTLV) */
int hsm_pkcs11_kmip_selftest(void);

#endif /* _OS_LIB_HSM_PKCS11_KMIP_H */
