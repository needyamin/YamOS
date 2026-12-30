/* ============================================================================
 * Host ASan/UBSan test for YamOS Phase 4 PQC & AES-256-GCM-SIV Core
 * Compiled with: gcc -O2 -Wall -Wextra -Werror -fsanitize=address,undefined
 * ============================================================================ */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "crypto/pqc_fips202.h"
#include "crypto/ml_kem768.h"
#include "crypto/ml_dsa65.h"
#include "crypto/aes_gcm_siv.h"

int main(int argc, char **argv) {
    (void)argc; (void)argv;
    int r1 = pqc_fips202_selftest();
    printf("[HOST-PQC] fips202=%d\n", r1);
    if (r1 != 0) return 1;

    int r2 = pqc_hybrid_kex_selftest();
    printf("[HOST-PQC] mlkem768_x25519_hybrid=%d\n", r2);
    if (r2 != 0) return 2;

    int r3 = mldsa65_selftest();
    printf("[HOST-PQC] mldsa65_ed25519_dual=%d\n", r3);
    if (r3 != 0) return 3;

    int r4 = aes256_gcm_siv_selftest();
    printf("[HOST-PQC] aes256_gcm_siv_rfc8452=%d\n", r4);
    if (r4 != 0) return 4;

    printf("[HOST-PQC] PASS (0 ASan/UBSan hits)\n");
    return 0;
}
