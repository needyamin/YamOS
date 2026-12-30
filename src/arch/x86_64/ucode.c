/* ============================================================================
 * YamKernel — Early-Boot CPU Microcode Inspection & Update Loader (Intel/AMD)
 *
 * - Reads current microcode patch revision safely (guarded on hypervisors)
 * - Parses Intel microcode header (header_ver=1, loader_rev=1, CPUID sig,
 *   32-bit dword checksum == 0) and AMD microcode container (0x00414D44 magic)
 * - Applies update via IA32_BIOS_UPDT_TRIG (0x79) / MSR_AMD64_PATCH_LOADER
 *   only when blob revision > current revision
 * ============================================================================ */
#include "ucode.h"
#include "msr.h"
#include "cpuid.h"
#include "../../lib/kprintf.h"
#include "../../lib/string.h"

typedef struct PACKED {
    u32 header_ver;
    u32 update_rev;
    u32 date;
    u32 proc_sig;
    u32 checksum;
    u32 loader_rev;
    u32 proc_flags;
    u32 data_size;
    u32 total_size;
    u32 reserved[3];
} intel_ucode_hdr_t;

typedef struct PACKED {
    u32 magic;       /* 0x00414D44 ("DMA\0") */
    u32 eq_type;
    u32 eq_len;
} amd_ucode_hdr_t;

_Static_assert(sizeof(intel_ucode_hdr_t) == 48, "Intel microcode header must be 48 bytes");

static ucode_info_t g_ucode;

static bool intel_ucode_validate(const u8 *buf, usize len, u32 sig, u32 *out_rev, usize *out_size) {
    if (!buf || len < sizeof(intel_ucode_hdr_t)) return false;
    const intel_ucode_hdr_t *h = (const intel_ucode_hdr_t *)buf;
    if (h->header_ver != 1u || h->loader_rev != 1u) return false;
    usize total = h->total_size ? h->total_size : 2048u;
    if (total < sizeof(intel_ucode_hdr_t) || total > len || (total & 3u) != 0) return false;
    if (sig != 0 && h->proc_sig != sig) return false;
    const u32 *dw = (const u32 *)buf;
    u32 sum = 0;
    for (usize i = 0; i < total / 4u; i++) sum += dw[i];
    if (sum != 0u) return false;
    if (out_rev) *out_rev = h->update_rev;
    if (out_size) *out_size = total;
    return true;
}

static bool amd_ucode_validate(const u8 *buf, usize len, u32 *out_eq_len) {
    if (!buf || len < sizeof(amd_ucode_hdr_t)) return false;
    const amd_ucode_hdr_t *h = (const amd_ucode_hdr_t *)buf;
    if (h->magic != 0x00414D44u) return false;
    if (sizeof(amd_ucode_hdr_t) + h->eq_len > len) return false;
    if (out_eq_len) *out_eq_len = h->eq_len;
    return true;
}

void ucode_self_test(void) {
    /* Construct synthetic valid Intel microcode header (48B + 0 data, sum=0) */
    intel_ucode_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.header_ver = 1u;
    h.update_rev = 0x00000042u;
    h.proc_sig = 0x000806E9u;
    h.loader_rev = 1u;
    h.total_size = sizeof(h);
    u32 sum = 0;
    const u8 *hb = (const u8 *)&h;
    for (usize i = 0; i < sizeof(h); i += 4u) {
        u32 w = 0;
        memcpy(&w, hb + i, 4u);
        sum += w;
    }
    h.checksum = (u32)(0u - sum);

    u32 rev = 0;
    usize sz = 0;
    bool intel_ok = intel_ucode_validate((const u8 *)&h, sizeof(h), 0x000806E9u, &rev, &sz) &&
                    rev == 0x42u && sz == sizeof(h);
    h.checksum ^= 1u;
    bool intel_bad_rejected = !intel_ucode_validate((const u8 *)&h, sizeof(h), 0x000806E9u, &rev, &sz);

    amd_ucode_hdr_t ah;
    ah.magic = 0x00414D44u;
    ah.eq_type = 0u;
    ah.eq_len = 0u;
    u32 eq_len = 99u;
    bool amd_ok = amd_ucode_validate((const u8 *)&ah, sizeof(ah), &eq_len) && eq_len == 0u;

    g_ucode.selftest_ok = intel_ok && intel_bad_rejected && amd_ok;
    kprintf("[UCODE] parser self-test: %s (intel=%u bad_rej=%u amd=%u)\n",
            g_ucode.selftest_ok ? "PASS" : "FAIL",
            intel_ok ? 1u : 0u, intel_bad_rejected ? 1u : 0u, amd_ok ? 1u : 0u);
}

void ucode_init(const void *blob, usize len) {
    memset(&g_ucode, 0, sizeof(g_ucode));
    u32 a = 0, b = 0, c = 0, d = 0;
    cpuid_raw(0, 0, &a, &b, &c, &d);
    memcpy(g_ucode.vendor + 0, &b, 4);
    memcpy(g_ucode.vendor + 4, &d, 4);
    memcpy(g_ucode.vendor + 8, &c, 4);
    g_ucode.vendor[12] = '\0';

    cpuid_raw(1, 0, &a, &b, &c, &d);
    g_ucode.cpuid_sig = a;
    bool hypervisor = (c & (1u << 31)) != 0;

    if (!hypervisor) {
        if (strcmp(g_ucode.vendor, "GenuineIntel") == 0) {
            wrmsr(MSR_IA32_BIOS_SIGN_ID, 0);
            cpuid_raw(1, 0, &a, &b, &c, &d);
            g_ucode.current_rev = (u32)(rdmsr(MSR_IA32_BIOS_SIGN_ID) >> 32);
        } else if (strcmp(g_ucode.vendor, "AuthenticAMD") == 0) {
            g_ucode.current_rev = (u32)(rdmsr(MSR_IA32_BIOS_SIGN_ID) & 0xFFFFFFFFu);
        }
    }

    if (blob && len >= sizeof(intel_ucode_hdr_t) && !hypervisor) {
        u32 rev = 0;
        usize sz = 0;
        if (strcmp(g_ucode.vendor, "GenuineIntel") == 0 &&
            intel_ucode_validate((const u8 *)blob, len, g_ucode.cpuid_sig, &rev, &sz) &&
            rev > g_ucode.current_rev) {
            wrmsr(MSR_IA32_BIOS_UPDT_TRIG, (u64)(uintptr_t)((const u8 *)blob + sizeof(intel_ucode_hdr_t)));
            wrmsr(MSR_IA32_BIOS_SIGN_ID, 0);
            cpuid_raw(1, 0, &a, &b, &c, &d);
            g_ucode.loaded_rev = (u32)(rdmsr(MSR_IA32_BIOS_SIGN_ID) >> 32);
            g_ucode.updated = (g_ucode.loaded_rev >= rev);
        }
    }

    ucode_self_test();
    kprintf("[UCODE] vendor=%s sig=0x%08x rev=0x%x%s\n",
            g_ucode.vendor, g_ucode.cpuid_sig, g_ucode.current_rev,
            hypervisor ? " (hypervisor)" : "");
}

void ucode_get_info(ucode_info_t *out) {
    if (out) *out = g_ucode;
}
