/* ============================================================================
 * YamKernel — TPM 2.0 CRB/TIS measured boot & remote attestation (Phase 7 t5)
 * ============================================================================ */
#ifndef _DRIVERS_CRYPTO_TPM2_H
#define _DRIVERS_CRYPTO_TPM2_H

#include <nexus/types.h>
#include "../../kernel/api/syscall.h"

/* Probe ACPI TPM2 table, map the interface and issue TPM2_Startup. Safe to
 * call on machines without a TPM: the driver simply stays absent. */
void tpm2_init(void);

/* Measured boot: extend OS static PCR 12 (kernel text+rodata), PCR 13 (boot manifest),
 * PCR 14 (kernel cmdline), PCR 15 (YamBoot boot mode), maintaining a binary
 * event log in kernel memory. Works with or without a hardware TPM. */
void tpm2_measure_boot(const void *manifest, usize manifest_len,
                       const char *cmdline, u32 boot_mode);

/* Self-test: compares hardware PCRs against the software event-log replay
 * and verifies a TPM-backed Ed25519-signed attestation quote. */
void tpm2_self_test(void);

bool tpm2_present(void);
void tpm2_status(yam_tpm_status_t *out);
int  tpm2_pcr_read(u32 index, u8 out[32]);
int  tpm2_quote(const u8 nonce[YAM_TPM_QUOTE_NONCE_BYTES], yam_tpm_quote_t *out);
int  tpm2_attest_verify(const yam_tpm_quote_t *q);
bool tpm2_event_get(u32 index, yam_tpm_event_t *out);
u32  tpm2_event_count(void);

/* Phase 4: EK/AK metadata + PCR-bound key sealing/unsealing for unattended unlock */
#define YAM_TPM_SEALED_KEY_BYTES 64u
void tpm2_ek_info(u8 ek_pub_hash_out[32], u8 ak_pub_out[32], u32 *pcr_mask_out);
int  tpm2_pcr_seal_key(u32 pcr_mask, const u8 key32[32], u8 blob_out[YAM_TPM_SEALED_KEY_BYTES]);
int  tpm2_pcr_unseal_key(const u8 blob_in[YAM_TPM_SEALED_KEY_BYTES], u8 key32_out[32]);

#endif /* _DRIVERS_CRYPTO_TPM2_H */
