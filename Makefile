# ============================================================================
#  YamKernel - Graph-Based Adaptive Operating System Kernel
#  Build System
# ============================================================================

KERNEL_NAME := yamkernel

# Toolchain (requires x86_64-elf cross-compiler or native Linux GCC)
CC      := x86_64-elf-gcc
AS      := nasm
LD      := x86_64-elf-ld
OBJCOPY := x86_64-elf-objcopy

# If cross-compiler not found, try native (for WSL/Linux)
ifeq ($(shell which $(CC) 2>/dev/null),)
    CC      := gcc
    LD      := ld
    OBJCOPY := objcopy
endif

HOST_CC := gcc

# Reproducible build epoch & stamp
SOURCE_DATE_EPOCH ?= 1766400000
export SOURCE_DATE_EPOCH
YAMOS_BUILD_STAMP := $(shell date -u -d @$(SOURCE_DATE_EPOCH) "+%b %d %Y %H:%M:%S" 2>/dev/null || echo "Dec 22 2026 00:00:00")
YAMOS_ISO_DT      := $(shell date -u -d @$(SOURCE_DATE_EPOCH) "+%Y%m%d%H%M%S00" 2>/dev/null || echo "2026122200000000")

# Flags
CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
          -fno-pie -fno-pic -fno-omit-frame-pointer -m64 -march=x86-64 -mno-80387 -mno-mmx \
          -mno-sse -mno-sse2 -mno-red-zone -mcmodel=kernel \
          -Wall -Wextra -Werror -O2 -g \
          -frandom-seed=$(SOURCE_DATE_EPOCH) -fdebug-prefix-map=$(CURDIR)=. \
          -Isrc/include -Isrc

KERNEL_CFLAGS := $(patsubst -fno-stack-protector,-fstack-protector-strong -mstack-protector-guard=global,$(CFLAGS)) -fcf-protection=branch -DYAM_KERNEL -DYAM_LOCKDEP \
                 -DYAMOS_BUILD_STAMP='"$(YAMOS_BUILD_STAMP)"' \
                 -Ibuild/keys \
                 -Ithird_party/mbedtls/include \
                 -Ithird_party/fatfs/source -Isrc/fs/fatfs_port \
                 -MMD -MP

LDFLAGS := -nostdlib -static -T linker.ld -z max-page-size=0x1000

LIBGCC := $(shell $(CC) -print-libgcc-file-name 2>/dev/null)
ifeq ($(LIBGCC),)
    LIBGCC :=
endif

MBEDTLS_LIBS := third_party/mbedtls/library/libmbedcrypto.a \
                third_party/mbedtls/library/libmbedx509.a \
                third_party/mbedtls/library/libmbedtls.a

ASFLAGS := -f elf64

# Directories
SRC_DIR   := src
BUILD_DIR := build
ISO_DIR   := $(BUILD_DIR)/iso_root

# Embedded PEM for HTTPS trust store (xxd -i -> unsigned char isrgrootx1_pem[])
CA_EMBED_SRC := $(BUILD_DIR)/net/isrgrootx1_pem.c
CA_EMBED_OBJ := $(BUILD_DIR)/net/isrgrootx1_pem.o
CA_BUNDLE_EMBED_SRC := $(BUILD_DIR)/net/yamos_ca_bundle_pem.c
CA_BUNDLE_EMBED_OBJ := $(BUILD_DIR)/net/yamos_ca_bundle_pem.o

# Server certificate for the TLS console. Generated per build
# tree instead of committed: a private key does not belong in the repository,
# and `make clean` regenerating it keeps the image self-contained. init seeds
# /etc/yamos from these on first boot so an operator can replace them.
SERVER_CERT        := $(BUILD_DIR)/net/yamos-server.crt
SERVER_KEY         := $(BUILD_DIR)/net/yamos-server.key
ADMIN_CA_CERT      := $(BUILD_DIR)/net/yamos-admin-ca.crt
ADMIN_CA_KEY       := $(BUILD_DIR)/net/yamos-admin-ca.key
ADMIN_CLIENT_CERT  := $(BUILD_DIR)/net/yamos-client.crt
ADMIN_CLIENT_KEY   := $(BUILD_DIR)/net/yamos-client.key
TLS_CERT_EMBED_SRC := $(BUILD_DIR)/net/yamos_cert_pem.c
TLS_CERT_EMBED_OBJ := $(BUILD_DIR)/net/yamos_cert_pem.o
TLS_KEY_EMBED_SRC  := $(BUILD_DIR)/net/yamos_key_pem.c
TLS_KEY_EMBED_OBJ  := $(BUILD_DIR)/net/yamos_key_pem.o
ADMIN_CA_EMBED_SRC := $(BUILD_DIR)/net/yamos_admin_ca_pem.c
ADMIN_CA_EMBED_OBJ := $(BUILD_DIR)/net/yamos_admin_ca_pem.o
ADMIN_UI_EMBED_SRC := $(BUILD_DIR)/os/services/httpd/admin_ui_html.c
ADMIN_UI_EMBED_OBJ := $(BUILD_DIR)/os/services/httpd/admin_ui_html.o
YAMOS_FAVICON_EMBED_SRC := $(BUILD_DIR)/os/services/httpd/yamos_favicon_ico.c
YAMOS_FAVICON_EMBED_OBJ := $(BUILD_DIR)/os/services/httpd/yamos_favicon_ico.o
YAMOS_LOGO_EMBED_SRC := $(BUILD_DIR)/os/services/httpd/yamos_logo_png.c
YAMOS_LOGO_EMBED_OBJ := $(BUILD_DIR)/os/services/httpd/yamos_logo_png.o
YAMOS_APPICON_EMBED_SRC := $(BUILD_DIR)/os/services/httpd/yamos_app_icon_png.c
YAMOS_APPICON_EMBED_OBJ := $(BUILD_DIR)/os/services/httpd/yamos_app_icon_png.o

# Source files (Exclude OS-level apps, drivers, and userspace libs from kernel build; services are kept)
# Multi-arch ports (src/arch/aarch64, src/arch/riscv64) are built by their own targets.
C_SRCS := $(shell find $(SRC_DIR) -name '*.c' -type f -not -path '$(SRC_DIR)/os/apps/*' -not -path '$(SRC_DIR)/os/fixtures/*' -not -path '$(SRC_DIR)/os/drivers/*' -not -path '$(SRC_DIR)/os/lib/*' -not -path '$(SRC_DIR)/os/ports/*' -not -path '$(SRC_DIR)/arch/aarch64/*' -not -path '$(SRC_DIR)/arch/riscv64/*' -not -path '$(SRC_DIR)/arch/common/*')
ASM_SRCS := $(shell find $(SRC_DIR) -name '*.asm' -type f -not -path '$(SRC_DIR)/os/apps/*' -not -path '$(SRC_DIR)/os/drivers/*' -not -path '$(SRC_DIR)/os/lib/*' -not -path '$(SRC_DIR)/os/ports/*' -not -path '$(SRC_DIR)/arch/aarch64/*' -not -path '$(SRC_DIR)/arch/riscv64/*')

# Object files
C_OBJS   := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(C_SRCS))
ASM_OBJS := $(patsubst $(SRC_DIR)/%.asm,$(BUILD_DIR)/%.asm.o,$(ASM_SRCS))
OBJS     := $(C_OBJS) $(ASM_OBJS)

# ---- FatFs (FAT32/exFAT backend) ------------------------------------------
# Vendored under third_party (gitignored, like mbedtls); `make setup` fetches it.
# The vendor ffconf.h is deliberately not used: ff.h does #include "ffconf.h"
# with quotes, so the config must NOT sit next to ff.h or it would win over
# ours. src/fs/fatfs_port/ffconf.h is the authoritative one, and the same goes
# for diskio.c -- the port supplies its own. `make setup` therefore fetches
# only the six files below and never the vendor config or glue.
#
# Pinned to an immutable commit rather than "latest": abbrev/fatfs mirrors
# ChaN's release, and this tree is byte-for-byte the R0.16 + patch 2 source
# the port was verified against. elm-chan.org/fsw/ff/arc/ff16.zip is the
# canonical download but currently ships plain R0.16 (patch 2 lives on the
# separate "Latest Patch" page), so it would silently change ff.c under us.
FATFS_SRC_DIR := third_party/fatfs/source
FATFS_PIN     := ab992fcf2926b8a1ee3f0a8f9cefb6584174100d
FATFS_BASE    := https://raw.githubusercontent.com/abbrev/fatfs/$(FATFS_PIN)/source
FATFS_FILES   := ff.c ff.h ffunicode.c diskio.h 00readme.txt 00history.txt

FATFS_DIR  := $(FATFS_SRC_DIR)
FATFS_SRCS := $(FATFS_DIR)/ff.c $(FATFS_DIR)/ffunicode.c
FATFS_OBJS := $(patsubst $(FATFS_DIR)/%.c,$(BUILD_DIR)/fatfs/%.o,$(FATFS_SRCS))

FATFS_CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
                -fno-pie -fno-pic -m64 -march=x86-64 -mno-80387 -mno-mmx \
                -mno-sse -mno-sse2 -mno-red-zone -mcmodel=kernel -O2 -g \
                -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
                -I$(FATFS_DIR) -Isrc/fs/fatfs_port -Isrc/include -Isrc

OBJS     += $(FATFS_OBJS)

# Final targets
KERNEL_ELF := $(BUILD_DIR)/$(KERNEL_NAME).elf
KERNEL_ISO := $(BUILD_DIR)/$(KERNEL_NAME).iso
DISK_IMG   := $(BUILD_DIR)/yamos-fat32.disk

# Spid3r Native Toolchain (`x86_64-unknown-yamos`) & YamOS PAL Sysroot
SPID3R        ?= $(shell command -v spid3r 2>/dev/null || echo spid3r)
SYSROOT_DIR   := $(BUILD_DIR)/sysroot
PAL_DIR       := $(SRC_DIR)/os/lib/pal
PAL_SRCS      := $(PAL_DIR)/yam_pal_mem.c $(PAL_DIR)/yam_pal_thread.c $(PAL_DIR)/yam_pal_vfs.c $(PAL_DIR)/yam_pal_net.c $(PAL_DIR)/yam_pal_libm.c $(PAL_DIR)/yam_pal_yamos.c $(PAL_DIR)/yam_pal_crypto.c $(PAL_DIR)/yam_pal_web.c $(PAL_DIR)/yam_pal_cache.c $(PAL_DIR)/yam_pal_stream.c $(PAL_DIR)/yam_pal_quic.c $(PAL_DIR)/yam_pal_mail.c $(PAL_DIR)/yam_pal_pods.c $(PAL_DIR)/yam_pal_tunnel.c $(PAL_DIR)/yam_pal_ssh.c $(PAL_DIR)/yam_pal_git.c $(PAL_DIR)/yam_pal_tar.c $(PAL_DIR)/yam_pal_curl.c $(PAL_DIR)/yam_pal_utils.c $(PAL_DIR)/yam_pal_edit.c src/os/lib/yamssh/ssh_client.c src/os/lib/yamssh/ssh_xfer.c src/os/lib/yamgit/yam_zlib.c src/os/lib/yamgit/yam_git_obj.c src/os/lib/yamgit/yam_git_pack.c src/os/lib/yamgit/yam_git_index.c src/os/lib/yamgit/yam_git_proto.c src/os/lib/yamgit/yam_git_cmd.c src/os/lib/yamarchive/yam_tar_gz.c src/os/lib/yamnet_cli/yam_curl.c src/os/lib/yamutils/yam_utils.c src/os/lib/yamedit/yam_edit.c src/os/services/dockerproxy/docker_policy.c src/os/lib/netp9/quic_h3.c src/os/lib/netp9/wasm_mini.c src/os/lib/hsm/pkcs11_kmip.c src/crypto/ed25519.c src/crypto/x25519.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/ml_dsa65.c src/security/update_verify.c $(LIBC_DIR)/string.c
PAL_OBJS      := $(BUILD_DIR)/pal/yam_pal_mem.o $(BUILD_DIR)/pal/yam_pal_thread.o $(BUILD_DIR)/pal/yam_pal_vfs.o $(BUILD_DIR)/pal/yam_pal_net.o $(BUILD_DIR)/pal/yam_pal_libm.o $(BUILD_DIR)/pal/yam_pal_yamos.o $(BUILD_DIR)/pal/yam_pal_crypto.o $(BUILD_DIR)/pal/yam_pal_web.o $(BUILD_DIR)/pal/yam_pal_cache.o $(BUILD_DIR)/pal/yam_pal_stream.o $(BUILD_DIR)/pal/yam_pal_quic.o $(BUILD_DIR)/pal/yam_pal_mail.o $(BUILD_DIR)/pal/yam_pal_tunnel.o $(BUILD_DIR)/pal/yam_pal_ssh.o $(BUILD_DIR)/pal/yam_pal_git.o $(BUILD_DIR)/pal/yam_pal_tar.o $(BUILD_DIR)/pal/yam_pal_curl.o $(BUILD_DIR)/pal/yam_pal_utils.o $(BUILD_DIR)/pal/yam_pal_edit.o $(BUILD_DIR)/pal/ssh_client.o $(BUILD_DIR)/pal/ssh_xfer.o $(BUILD_DIR)/pal/yam_zlib.o $(BUILD_DIR)/pal/yam_git_obj.o $(BUILD_DIR)/pal/yam_git_pack.o $(BUILD_DIR)/pal/yam_git_index.o $(BUILD_DIR)/pal/yam_git_proto.o $(BUILD_DIR)/pal/yam_git_cmd.o $(BUILD_DIR)/pal/yam_tar_gz.o $(BUILD_DIR)/pal/yam_curl.o $(BUILD_DIR)/pal/yam_utils.o $(BUILD_DIR)/pal/yam_edit.o $(BUILD_DIR)/pal/docker_policy.o $(BUILD_DIR)/pal/yam_pal_pods.o $(BUILD_DIR)/pal/quic_h3.o $(BUILD_DIR)/pal/wasm_mini.o $(BUILD_DIR)/pal/pkcs11_kmip.o $(BUILD_DIR)/pal/ed25519.o $(BUILD_DIR)/pal/x25519.o $(BUILD_DIR)/pal/pqc_fips202.o $(BUILD_DIR)/pal/ml_kem768.o $(BUILD_DIR)/pal/ml_dsa65.o $(BUILD_DIR)/pal/update_verify.o $(BUILD_DIR)/pal/libc_string.o
PAL_CRT0_OBJ  := $(SYSROOT_DIR)/lib/crt0.o
PAL_LIB       := $(SYSROOT_DIR)/lib/libyam_pal.a
PAL_LDSCRIPT  := $(SYSROOT_DIR)/lib/yamos.ld
SPID3R_KHELPER_OBJ := $(BUILD_DIR)/kernel/spid3r_khelper.o
YAMFS_ENGINE_OBJ   := $(BUILD_DIR)/kernel/yamfs_engine.o
YAMFILTER_ENGINE_OBJ := $(BUILD_DIR)/kernel/yamfilter.o
SPID3R_HELLO_ELF    := $(BUILD_DIR)/spid3r-hello.elf
SPID3R_SVC_ELF      := $(BUILD_DIR)/spid3r-svc.elf
SPID3R_IPC_TEST_ELF := $(BUILD_DIR)/spid3r-ipc-test.elf
SPID3R_SIMD_TEST_ELF := $(BUILD_DIR)/spid3r-simd-test.elf
SPID3R_MEM_TEST_ELF   := $(BUILD_DIR)/spid3r-mem-test.elf
SPID3R_NET_TEST_ELF   := $(BUILD_DIR)/spid3r-net-test.elf
YFW_ELF              := $(BUILD_DIR)/yfw.elf
TEST_XSAVE_ELF   := $(BUILD_DIR)/test-xsave.elf
TEST_CONF_RUNNER_ELF  := $(BUILD_DIR)/test-conformance-runner.elf
CONF_DISK        := $(BUILD_DIR)/conformance.disk
TEST_WX_ELF      := $(BUILD_DIR)/test-wx.elf
TEST_EXEC_ELF         := $(BUILD_DIR)/test-exec-elf.elf
TOOLCHAIN_DISK   := $(BUILD_DIR)/toolchain.disk
TEST_MM_ELF      := $(BUILD_DIR)/test-mm.elf
TEST_FB_ELF      := $(BUILD_DIR)/test-fb.elf
TEST_OVERLOAD_ELF     := $(BUILD_DIR)/test-overload.elf
TEST_STORAGE_ELF      := $(BUILD_DIR)/test-storage.elf
TEST_NET_ELF     := $(BUILD_DIR)/test-net.elf
TLS_WORKER_ELF      := $(BUILD_DIR)/tls-worker.elf
YAMSSH_ELF          := $(BUILD_DIR)/yamssh.elf
YAMSSH_CLI_ELF      := $(BUILD_DIR)/yamssh-cli.elf
YAMGIT_ELF          := $(BUILD_DIR)/yamgit.elf
YAMTAR_ELF          := $(BUILD_DIR)/yamtar.elf
YAMCURL_ELF         := $(BUILD_DIR)/yamcurl.elf
YAMUTILS_ELF        := $(BUILD_DIR)/yamutils.elf
YAMEDIT_ELF         := $(BUILD_DIR)/yamedit.elf
MTLS_ADMIN_ELF      := $(BUILD_DIR)/mtls-admin.elf
YAMNTPD_ELF         := $(BUILD_DIR)/yamntpd.elf
YAMROUTED_ELF       := $(BUILD_DIR)/yamrouted.elf
YAMDNSD_ELF         := $(BUILD_DIR)/yamdnsd.elf
YAMATTESTD_ELF      := $(BUILD_DIR)/yamattestd.elf
YAM_BMC_ELF         := $(BUILD_DIR)/yam-bmc.elf
YAUDIT_ELF          := $(BUILD_DIR)/yaudit.elf
TEST_SEC_REDTEAM_ELF      := $(BUILD_DIR)/test-security-redteam.elf
TEST_HW_STORAGE_ELF      := $(BUILD_DIR)/test-hw-storage.elf
TEST_NET_SCALE_ELF    := $(BUILD_DIR)/test-net-scale.elf
HCL_PROBE_ELF       := $(BUILD_DIR)/hcl-probe.elf
YAMINSTALL_ELF      := $(BUILD_DIR)/yaminstall.elf
SPID3R_SEC_TEST_ELF       := $(BUILD_DIR)/spid3r-sec-test.elf
YSBASE_DIR          ?= ../YSBASE
YSBASED_ELF         := $(BUILD_DIR)/ysbased.elf
YAMWEB_ELF          := $(BUILD_DIR)/yamweb.elf
YAMWEBCTL_ELF       := $(BUILD_DIR)/yamwebctl.elf
YAMMAIL_ELF         := $(BUILD_DIR)/yammail.elf
YAMMAILCTL_ELF      := $(BUILD_DIR)/yammailctl.elf
YAMWEB_APP_ELF      := $(BUILD_DIR)/yamweb-app.elf
SPID3R_WEB_TEST_ELF       := $(BUILD_DIR)/spid3r-web-test.elf
YAMFSCTL_ELF        := $(BUILD_DIR)/yamfsctl.elf
YAMDBCTL_ELF        := $(BUILD_DIR)/yamdbctl.elf
YAMCLUSTERD_ELF     := $(BUILD_DIR)/yamclusterd.elf
YAMFLEETD_ELF       := $(BUILD_DIR)/yamfleetd.elf
YAMOBSD_ELF         := $(BUILD_DIR)/yamobsd.elf
YAMPOD_SCHED_ELF    := $(BUILD_DIR)/yampod-sched.elf
DB_POSIX_TEST_ELF   := $(BUILD_DIR)/db-posix-test.elf
YAMD_ELF            := $(BUILD_DIR)/yamd.elf
YAMSTACKD_ELF       := $(BUILD_DIR)/yamstackd.elf
SPID3RWEBD_ELF      := $(BUILD_DIR)/spid3rwebd.elf
YAMTUNNEL_ELF       := $(BUILD_DIR)/yamtunnel.elf
DOCKER_MOCKD_ELF    := $(BUILD_DIR)/docker_mockd.elf
YPKG3_ELF           := $(BUILD_DIR)/ypkg3.elf
YAMCTL_ELF          := $(BUILD_DIR)/yamctl.elf
YAMSTACKCTL_ELF     := $(BUILD_DIR)/yamstackctl.elf
CLOUD_INIT_ELF      := $(BUILD_DIR)/cloud-init.elf
YSH_ELF             := $(BUILD_DIR)/ysh.elf
YAMLOG_ELF          := $(BUILD_DIR)/yamlog.elf
SPID3R_CLOUD_TEST_ELF      := $(BUILD_DIR)/spid3r-cloud-test.elf
YAM_FUZZ_ELF        := $(BUILD_DIR)/yam-fuzz.elf
CLOUD_SOAK_ELF      := $(BUILD_DIR)/cloud-soak.elf
YAMGUESTD_ELF       := $(BUILD_DIR)/yamguestd.elf
VMWARE_PROBE_ELF    := $(BUILD_DIR)/vmware-probe.elf

PAL_CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
              -fPIC -m64 -march=x86-64 -msse2 -mfpmath=sse \
              -mno-red-zone -O2 -g -Wall -Wextra -Werror \
              -ffunction-sections -fdata-sections \
              -Isrc -Isrc/include -Isrc/os/lib -Isrc/os/lib/libc -Ibuild/keys -Ithird_party/mbedtls/include

OBJS += $(SPID3R_KHELPER_OBJ) $(YAMFS_ENGINE_OBJ) $(YAMFILTER_ENGINE_OBJ)

# ---- NIC selection for the QEMU targets -----------------------------------
# The network stack binds whichever driver matches the device present, so the
# only difference between the two lines is this flag. Override per run:
#   make verify-log NIC=virtio-net
#   make verify-tls-virtio
NIC ?= e1000
QEMU_NIC := -device e1000,netdev=net0
ifeq ($(NIC),virtio-net)
QEMU_NIC := -device virtio-net-pci,netdev=net0
endif

# Geometry check for the persistent volume; python3 is required by the build
# (sign_boot_modules.py), so never silently downgrade verification to `true`.
VERIFY_FAT32 := python3 scripts/build/verify_fat32.py

# User-space OS services
AUTHD_ELF   := $(BUILD_DIR)/authd.elf
HELLO_ELF   := $(BUILD_DIR)/hello.elf
EXEC_TEST_ELF := $(BUILD_DIR)/exec-test.elf
ORPHAN_TEST_ELF := $(BUILD_DIR)/orphan-test.elf
RENAME_TEST_ELF := $(BUILD_DIR)/rename-test.elf
CLOCK_TEST_ELF  := $(BUILD_DIR)/clock-test.elf
YAMTOOL_ELF := $(BUILD_DIR)/yamtool.elf
LDSO_SO     := $(BUILD_DIR)/ld-yamos.so
LIBC_SO     := $(BUILD_DIR)/libc.so
LIBYAMTEST_SO := $(BUILD_DIR)/libyamtest.so
LIBYAMPLUG_SO := $(BUILD_DIR)/libyamplug.so
DYN_TEST_ELF  := $(BUILD_DIR)/dyn-test.elf
POSIX_CONF_ELF  := $(BUILD_DIR)/posix-conformance.elf
LINUX_SMOKE_ELF := $(BUILD_DIR)/linux-smoke.elf
LINUX_FS_ELF    := $(BUILD_DIR)/linux-fs.elf
TEST_SMP_ELF  := $(BUILD_DIR)/test-smp.elf
TEST_FD_ELF   := $(BUILD_DIR)/test-fd.elf
TEST_TLB_ELF  := $(BUILD_DIR)/test-tlb.elf
TEST_PROC_ELF := $(BUILD_DIR)/test-proc.elf
TEST_SCHED_STRESS_ELF := $(BUILD_DIR)/test-sched-stress.elf
# User-space libc
LIBC_DIR := src/os/lib/libc
LIBC_SRCS := $(LIBC_DIR)/stdio.c $(LIBC_DIR)/stdlib.c $(LIBC_DIR)/string.c $(LIBC_DIR)/ctype.c $(LIBC_DIR)/posix.c $(LIBC_DIR)/time.c $(LIBC_DIR)/wchar.c $(LIBC_DIR)/pthread.c $(LIBC_DIR)/signal.c $(LIBC_DIR)/dlfcn.c $(LIBC_DIR)/spawn.c
LIBC_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIBC_SRCS))
LIBC_PIC_OBJS := $(patsubst src/os/lib/libc/%.c,$(BUILD_DIR)/os/lib/libc_pic/%.o,$(LIBC_SRCS))
CRT1_OBJ := $(BUILD_DIR)/os/lib/ldso/crt1.o
LDSO_START_OBJ := $(BUILD_DIR)/os/lib/ldso/start.o
LDSO_C_OBJ := $(BUILD_DIR)/os/lib/ldso/ldso.o

USER_CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
               -fno-pie -fno-pic -no-pie -static -m64 -march=x86-64 -msse2 -mfpmath=sse \
               -mno-red-zone -O2 -g \
               -Isrc -Isrc/include -Isrc/os/lib -Isrc/os/lib/libc

USER_PIC_CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
                   -fPIC -m64 -march=x86-64 -msse2 -mfpmath=sse \
                   -mno-red-zone -O2 -g \
                   -Isrc -Isrc/include -Isrc/os/lib -Isrc/os/lib/libc

USER_PIE_CFLAGS := -std=c11 -ffreestanding -fno-stack-protector -fno-stack-check \
                   -fPIE -m64 -march=x86-64 -msse2 -mfpmath=sse \
                   -mno-red-zone -O2 -g \
                   -Isrc -Isrc/include -Isrc/os/lib -Isrc/os/lib/libc

# ============================================================================
#  Targets
# ============================================================================

.PHONY: all clean run run-vmware run-serial run-serial-only check-contracts check-vendor-lock check-secrets ensure-keys analyze verify-sec-baseline verify-spid3rweb verify-docker verify-tunnel verify-matrix verify-fuzz verify-all verify-log verify-tls verify-tls-virtio verify-irq verify-runtime verify-clock verify-clock-drift verify-smp verify-spid3r-pal verify-spid3r-selfhost verify-selfhost verify-memory verify-mm verify-reclaim verify-storage verify-net verify-security verify-hw verify-web verify-cache verify-stream-proxy verify-quic verify-net-scale verify-cloud-ops verify-cloud-gate verify-lts verify-hcl verify-installer verify-vmware verify-cloud-publish verify-soak verify-arch verify-posix verify-service-dag verify-nts verify-signing-production cloud-images vmware-ova sbom verify-reproducible soak-24h sysroot-pal debug iso setup arch-userland-aarch64 arch-userland-riscv64 arch-aarch64 arch-riscv64 multiarch-release

# Pinned, because the -include at the bottom of this file pulls in generated .d
# rules whose first target would otherwise become the default goal.
.DEFAULT_GOAL := all

all: $(KERNEL_ELF)

iso: $(KERNEL_ISO)

# Link kernel
$(KERNEL_ELF): $(OBJS) $(CA_EMBED_OBJ) $(CA_BUNDLE_EMBED_OBJ) $(TLS_CERT_EMBED_OBJ) $(TLS_KEY_EMBED_OBJ) $(ADMIN_CA_EMBED_OBJ) $(ADMIN_UI_EMBED_OBJ) $(YAMOS_FAVICON_EMBED_OBJ) $(YAMOS_LOGO_EMBED_OBJ) $(YAMOS_APPICON_EMBED_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(LDFLAGS) -o $@ $^ -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[LINK] $@"

$(BUILD_DIR)/net/isrgrootx1_pem.c: src/net/certs/isrgrootx1.pem
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/src_net_certs_isrgrootx1_pem/isrgrootx1_pem/g' > $@

$(BUILD_DIR)/net/isrgrootx1_pem.o: $(BUILD_DIR)/net/isrgrootx1_pem.c
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(CA_BUNDLE_EMBED_SRC): src/net/certs/ca-bundle.pem
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/src_net_certs_ca_bundle_pem/yamos_ca_bundle_pem/g' > $@

$(CA_BUNDLE_EMBED_OBJ): $(CA_BUNDLE_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

# Self-signed server certificate. RSA-2048 because it is the one key type every
# mbedTLS server build is guaranteed to accept; the subject is a placeholder,
# not a hostname any resolver will ever agree with.
$(SERVER_CERT):
	@mkdir -p $(dir $@)
	@echo "[CERT] Generating self-signed TLS server certificate..."
	@openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
		-subj "/CN=yamos.local/O=YamOS lab console" \
		-keyout $(SERVER_KEY) -out $@ 2>/dev/null
	@echo "[CERT] $(notdir $@) + $(notdir $(SERVER_KEY))"

$(SERVER_KEY): $(SERVER_CERT) ;

$(TLS_CERT_EMBED_SRC): $(SERVER_CERT)
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/build_net_yamos_server_crt/yamos_cert_pem/g' > $@

$(TLS_KEY_EMBED_SRC): $(SERVER_KEY)
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/build_net_yamos_server_key/yamos_key_pem/g' > $@

$(TLS_CERT_EMBED_OBJ): $(TLS_CERT_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(TLS_KEY_EMBED_OBJ): $(TLS_KEY_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(ADMIN_CA_CERT):
	@mkdir -p $(dir $@)
	@echo "[CERT] Generating mTLS Admin CA + client certificate..."
	@openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
		-subj "/CN=YamOS-Admin-CA/O=YamOS" \
		-keyout $(ADMIN_CA_KEY) -out $@ 2>/dev/null
	@openssl req -newkey rsa:2048 -nodes \
		-subj "/CN=yamos-operator/O=YamOS" \
		-keyout $(ADMIN_CLIENT_KEY) -out $(BUILD_DIR)/net/yamos-client.csr 2>/dev/null
	@openssl x509 -req -in $(BUILD_DIR)/net/yamos-client.csr \
		-CA $@ -CAkey $(ADMIN_CA_KEY) -CAcreateserial \
		-out $(ADMIN_CLIENT_CERT) -days 3650 -sha256 2>/dev/null

$(ADMIN_CA_KEY) $(ADMIN_CLIENT_CERT) $(ADMIN_CLIENT_KEY): $(ADMIN_CA_CERT) ;

$(ADMIN_CA_EMBED_SRC): $(ADMIN_CA_CERT)
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/build_net_yamos_admin_ca_crt/yamos_admin_ca_pem/g' > $@

$(ADMIN_CA_EMBED_OBJ): $(ADMIN_CA_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(ADMIN_UI_EMBED_SRC): src/os/services/httpd/admin_ui.html
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/src_os_services_httpd_admin_ui_html/admin_ui_html/g' > $@

$(ADMIN_UI_EMBED_OBJ): $(ADMIN_UI_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(YAMOS_FAVICON_EMBED_SRC): docs/assets/favicon.ico
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/docs_assets_favicon_ico/yamos_favicon_ico/g' > $@

$(YAMOS_FAVICON_EMBED_OBJ): $(YAMOS_FAVICON_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(YAMOS_LOGO_EMBED_SRC): docs/assets/yamos-logo-96.png
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/docs_assets_yamos_logo_96_png/yamos_logo_png/g' > $@

$(YAMOS_LOGO_EMBED_OBJ): $(YAMOS_LOGO_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

$(YAMOS_APPICON_EMBED_SRC): docs/assets/yamos-app-icon-64.png
	@mkdir -p $(dir $@)
	xxd -i $< | sed 's/docs_assets_yamos_app_icon_64_png/yamos_app_icon_png/g' > $@

$(YAMOS_APPICON_EMBED_OBJ): $(YAMOS_APPICON_EMBED_SRC)
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[EMBED] $<"

# Materialise build-time trust anchors (external KMS/env keys or
# ephemeral build/keys/ dev keys) and expose them to keyring.c / ypkg.c.
ensure-keys:
	@python3 scripts/signing/ensure_signing_keys.py --emit-header $(BUILD_DIR)/keys/yamos_build_keys.h --quiet

$(BUILD_DIR)/keys/yamos_build_keys.h: ensure-keys ;

$(BUILD_DIR)/security/keyring.o $(BUILD_DIR)/os/services/ypkg/ypkg.o: $(BUILD_DIR)/keys/yamos_build_keys.h

# Compile C sources (Kernel)
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(KERNEL_CFLAGS) -c $< -o $@
	@echo "[CC]   $<"

# Assemble NASM sources
$(BUILD_DIR)/%.asm.o: $(SRC_DIR)/%.asm
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) $< -o $@
	@echo "[ASM]  $<"

# Compile vendored FatFs with its own flags (no -Werror) and our ffconf.h.
$(BUILD_DIR)/fatfs/%.o: $(FATFS_DIR)/%.c src/fs/fatfs_port/ffconf.h
	@mkdir -p $(dir $@)
	$(CC) $(FATFS_CFLAGS) -c $< -o $@
	@echo "[CC]   $<"

# Compile user-space libc with userland ABI flags, not kernel no-FPU flags.
$(BUILD_DIR)/os/lib/libc/%.o: $(SRC_DIR)/os/lib/libc/%.c
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -c $< -o $@
	@echo "[LIBC] $<"

$(BUILD_DIR)/os/lib/libc_pic/%.o: $(SRC_DIR)/os/lib/libc/%.c
	@mkdir -p $(dir $@)
	$(CC) $(USER_PIC_CFLAGS) -c $< -o $@
	@echo "[LIBC-PIC] $<"

$(CRT1_OBJ): src/os/lib/ldso/crt1.asm
	@mkdir -p $(dir $@)
	$(AS) -f elf64 $< -o $@
	@echo "[CRT1] $<"

$(LDSO_START_OBJ): src/os/lib/ldso/start.asm
	@mkdir -p $(dir $@)
	$(AS) -f elf64 $< -o $@
	@echo "[LDSO-ASM] $<"

$(LDSO_C_OBJ): src/os/lib/ldso/ldso.c
	@mkdir -p $(dir $@)
	$(CC) $(USER_PIC_CFLAGS) -Wall -Wextra -Werror -c $< -o $@
	@echo "[LDSO-CC] $<"

$(LDSO_SO): $(LDSO_START_OBJ) $(LDSO_C_OBJ)
	@mkdir -p $(dir $@)
	$(CC) -shared -nostdlib -Wl,-e,_dl_start_asm -Wl,-Bsymbolic -Wl,--hash-style=both -Wl,-soname,ld-yamos.so -o $@ $^
	@echo "[LDSO] $@"

$(LIBC_SO): $(LIBC_PIC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) -shared -nostdlib -Wl,--hash-style=both -Wl,-soname,libc.so -o $@ $^
	@echo "[LIBC-SO] $@"

$(LIBYAMTEST_SO): src/os/apps/libyamtest.c $(LIBC_SO)
	@mkdir -p $(dir $@)
	$(CC) $(USER_PIC_CFLAGS) -shared -nostdlib -L$(BUILD_DIR) -lc -Wl,--hash-style=both -Wl,-soname,libyamtest.so -o $@ src/os/apps/libyamtest.c
	@echo "[SO]   $@"

$(LIBYAMPLUG_SO): src/os/apps/libyamplug.c $(LIBC_SO)
	@mkdir -p $(dir $@)
	$(CC) $(USER_PIC_CFLAGS) -shared -nostdlib -L$(BUILD_DIR) -lc -Wl,--hash-style=both -Wl,-soname,libyamplug.so -o $@ src/os/apps/libyamplug.c
	@echo "[SO]   $@"

$(DYN_TEST_ELF): $(CRT1_OBJ) src/os/apps/dyn_test.c $(LIBYAMTEST_SO) $(LIBC_SO)
	@mkdir -p $(dir $@) $(BUILD_DIR)/os/apps
	$(CC) $(USER_PIE_CFLAGS) -c src/os/apps/dyn_test.c -o $(BUILD_DIR)/os/apps/dyn_test.o
	$(CC) -pie -nostdlib -L$(BUILD_DIR) $(CRT1_OBJ) $(BUILD_DIR)/os/apps/dyn_test.o -lyamtest -lc -Wl,-dynamic-linker,/lib/ld-yamos.so -Wl,--hash-style=both -o $@
	@echo "[DYN]  $@"

# POSIX & Linux compatibility conformance probe (dynamic PIE against libc.so)
$(POSIX_CONF_ELF): $(CRT1_OBJ) src/os/apps/posix_conformance.c $(LIBYAMPLUG_SO) $(LIBC_SO)
	@mkdir -p $(dir $@) $(BUILD_DIR)/os/apps
	$(CC) $(USER_PIE_CFLAGS) -c src/os/apps/posix_conformance.c -o $(BUILD_DIR)/os/apps/posix_conformance.o
	$(CC) -pie -nostdlib -L$(BUILD_DIR) $(CRT1_OBJ) $(BUILD_DIR)/os/apps/posix_conformance.o -lc -Wl,-dynamic-linker,/lib/ld-yamos.so -Wl,--hash-style=both -o $@
	@echo "[POSIX] $@"

# Curated static Linux x86_64 ELF smoke fixtures (raw Linux syscall ABI)
LINUX_FIXTURE_CFLAGS := -std=c11 -ffreestanding -nostdlib -static -no-pie -fno-pie \
                        -fno-stack-protector -mno-red-zone -mno-sse -fcf-protection=none \
                        -O2 -Wl,-e,_start -Wl,--build-id=none -Wl,-z,max-page-size=0x1000

$(LINUX_SMOKE_ELF): src/os/fixtures/linux_smoke.c
	@mkdir -p $(dir $@)
	$(CC) $(LINUX_FIXTURE_CFLAGS) -o $@ $<
	@echo "[FIX]  $@"

$(LINUX_FS_ELF): src/os/fixtures/linux_fs.c
	@mkdir -p $(dir $@)
	$(CC) $(LINUX_FIXTURE_CFLAGS) -o $@ $<
	@echo "[FIX]  $@"

$(TEST_SMP_ELF): src/os/apps/test_smp.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_smp.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_FD_ELF): src/os/apps/test_fd.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_fd.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_TLB_ELF): src/os/apps/test_tlb.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_tlb.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_PROC_ELF): src/os/apps/test_proc.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_proc.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_SCHED_STRESS_ELF): src/os/apps/test_sched_stress.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_sched_stress.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_XSAVE_ELF): src/os/apps/test_xsave.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_xsave.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_CONF_RUNNER_ELF): src/os/apps/test_conformance_runner.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_conformance_runner.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_WX_ELF): src/os/apps/test_wx.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_wx.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_EXEC_ELF): src/os/apps/test_exec_elf.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_exec_elf.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_MM_ELF): src/os/apps/test_mm.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_mm.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_FB_ELF): src/os/apps/test_fb.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_fb.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_OVERLOAD_ELF): src/os/apps/test_overload.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_overload.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_STORAGE_ELF): src/os/apps/test_storage.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_storage.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_NET_ELF): src/os/apps/test_net.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_net.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TLS_WORKER_ELF): src/os/apps/tls_worker.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/x25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/tls_worker.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/x25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(BUILD_DIR)/pal/spid3r_cli_entry.o: src/os/apps/spid3r_cli_entry.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

# ---- YamOS PAL Sysroot & Spid3r Native Targets -----------------------------
$(BUILD_DIR)/pal/%.o: $(PAL_DIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/libc_string.o: $(LIBC_DIR)/string.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/ed25519.o: src/crypto/ed25519.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/update_verify.o: src/security/update_verify.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/update_verify.o: $(BUILD_DIR)/keys/yamos_build_keys.h

$(BUILD_DIR)/pal/quic_h3.o: src/os/lib/netp9/quic_h3.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/docker_policy.o: src/os/services/dockerproxy/docker_policy.c src/os/services/dockerproxy/docker_policy.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/wasm_mini.o: src/os/lib/netp9/wasm_mini.c
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/ssh_client.o: src/os/lib/yamssh/ssh_client.c src/os/lib/yamssh/ssh_client.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/ssh_xfer.o: src/os/lib/yamssh/ssh_xfer.c src/os/lib/yamssh/ssh_xfer.h src/os/lib/yamssh/ssh_client.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_tar_gz.o: src/os/lib/yamarchive/yam_tar_gz.c src/os/lib/yamarchive/yam_tar_gz.h src/os/lib/yamgit/yam_zlib.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_curl.o: src/os/lib/yamnet_cli/yam_curl.c src/os/lib/yamnet_cli/yam_curl.h src/os/lib/yamarchive/yam_tar_gz.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_utils.o: src/os/lib/yamutils/yam_utils.c src/os/lib/yamutils/yam_utils.h src/os/lib/yamgit/yam_git.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_edit.o: src/os/lib/yamedit/yam_edit.c src/os/lib/yamedit/yam_edit.h src/os/lib/yamgit/yam_git.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_zlib.o: src/os/lib/yamgit/yam_zlib.c src/os/lib/yamgit/yam_zlib.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_git_obj.o: src/os/lib/yamgit/yam_git_obj.c src/os/lib/yamgit/yam_git.h src/os/lib/yamgit/yam_zlib.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_git_pack.o: src/os/lib/yamgit/yam_git_pack.c src/os/lib/yamgit/yam_git.h src/os/lib/yamgit/yam_zlib.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_git_index.o: src/os/lib/yamgit/yam_git_index.c src/os/lib/yamgit/yam_git.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_git_proto.o: src/os/lib/yamgit/yam_git_proto.c src/os/lib/yamgit/yam_git.h src/os/lib/yamssh/ssh_client.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/x25519.o: src/crypto/x25519.c src/crypto/x25519.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/pqc_fips202.o: src/crypto/pqc_fips202.c src/crypto/pqc_fips202.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/ml_kem768.o: src/crypto/ml_kem768.c src/crypto/ml_kem768.h src/crypto/pqc_fips202.h src/crypto/x25519.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/ml_dsa65.o: src/crypto/ml_dsa65.c src/crypto/ml_dsa65.h src/crypto/pqc_fips202.h src/crypto/ed25519.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/pkcs11_kmip.o: src/os/lib/hsm/pkcs11_kmip.c src/os/lib/hsm/pkcs11_kmip.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(BUILD_DIR)/pal/yam_git_cmd.o: src/os/lib/yamgit/yam_git_cmd.c src/os/lib/yamgit/yam_git.h
	@mkdir -p $(dir $@)
	$(CC) $(PAL_CFLAGS) -c $< -o $@
	@echo "[PAL]  $<"

$(PAL_CRT0_OBJ): $(PAL_DIR)/crt0.asm
	@mkdir -p $(dir $@)
	$(AS) $(ASFLAGS) $< -o $@
	@echo "[PAL]  $<"

$(PAL_LDSCRIPT): $(PAL_DIR)/yamos.ld
	@mkdir -p $(dir $@)
	cp $< $@

$(PAL_LIB): $(PAL_OBJS) $(MBEDTLS_LIBS)
	@mkdir -p $(dir $@) $(BUILD_DIR)/pal/mbed
	@rm -f $(BUILD_DIR)/pal/mbed/*.o $@
	@(cd $(BUILD_DIR)/pal/mbed && \
		ar x $(CURDIR)/third_party/mbedtls/library/libmbedcrypto.a && \
		ar x $(CURDIR)/third_party/mbedtls/library/libmbedx509.a && \
		ar x $(CURDIR)/third_party/mbedtls/library/libmbedtls.a)
	ar rcs $@ $(PAL_OBJS) $(BUILD_DIR)/pal/mbed/*.o
	@echo "[PAL]  $@ (+mbedtls)"

sysroot-pal: $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT) $(BUILD_DIR)/pal/spid3r_cli_entry.o
	@echo "[SYSROOT] PAL ready in $(SYSROOT_DIR)/lib"

# First-class Spid3r Ring-0 (.matrix --profile=kernel) and Ring-3 build rules
$(BUILD_DIR)/kernel/%.o: $(SRC_DIR)/kernel/%.matrix
	@mkdir -p $(dir $@)
	@if command -v "$(SPID3R)" >/dev/null 2>&1; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --profile=kernel --release --emit-obj -o $@; \
	elif [ -f "$@" ]; then \
		echo "[SPID3R-R0] using host-built $@"; \
	else \
		echo "error: $@ missing and '$(SPID3R)' not in PATH (run scripts/build/build_spid3r_host.ps1 on host)" >&2; exit 1; \
	fi

$(BUILD_DIR)/kernel/%.o: $(SRC_DIR)/kernel/%.mt
	@mkdir -p $(dir $@)
	@if command -v "$(SPID3R)" >/dev/null 2>&1; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --profile=kernel --release --emit-obj -o $@; \
	elif [ -f "$@" ]; then \
		echo "[SPID3R-R0] using host-built $@"; \
	else \
		echo "error: $@ missing and '$(SPID3R)' not in PATH (run scripts/build/build_spid3r_host.ps1 on host)" >&2; exit 1; \
	fi

$(BUILD_DIR)/%.elf: $(SRC_DIR)/os/apps/%.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@mkdir -p $(dir $@)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then \
		echo "[SPID3R-R3] using host-built $@"; \
	else \
		echo "error: $@ missing and '$(SPID3R)'/sysroot not ready (run scripts/build/build_spid3r_host.ps1 on host)" >&2; exit 1; \
	fi

$(SPID3R_HELLO_ELF): $(SRC_DIR)/os/apps/spid3r_hello.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_SVC_ELF): $(SRC_DIR)/os/apps/spid3r_svc.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_IPC_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_ipc_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_SIMD_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_simd_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_MEM_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_mem_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_NET_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_net_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(MTLS_ADMIN_ELF): src/os/apps/mtls_admin.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/x25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/mtls_admin.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/x25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMNTPD_ELF): src/os/apps/yamntpd.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamntpd.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMROUTED_ELF): src/os/apps/yamrouted.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamrouted.c $(LIBC_OBJS) $(LIBGCC)
	@echo "[APP]  $@"

$(YAMDNSD_ELF): src/os/apps/yamdnsd.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamdnsd.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMATTESTD_ELF): src/os/apps/yamattestd.c src/os/lib/hsm/pkcs11_kmip.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/ml_dsa65.c src/crypto/x25519.c src/crypto/ed25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamattestd.c src/os/lib/hsm/pkcs11_kmip.c src/crypto/pqc_fips202.c src/crypto/ml_kem768.c src/crypto/ml_dsa65.c src/crypto/x25519.c src/crypto/ed25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAM_BMC_ELF): src/os/apps/yam_bmc.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yam_bmc.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(TEST_SEC_REDTEAM_ELF): src/os/apps/test_security_redteam.c $(LIBC_SO) $(CRT1_OBJ)
	@mkdir -p $(dir $@) $(BUILD_DIR)/os/apps
	$(CC) $(USER_PIE_CFLAGS) -c src/os/apps/test_security_redteam.c -o $(BUILD_DIR)/os/apps/test_security_redteam.o
	$(CC) -pie -nostdlib -L$(BUILD_DIR) $(CRT1_OBJ) $(BUILD_DIR)/os/apps/test_security_redteam.o -lc -Wl,-dynamic-linker,/lib/ld-yamos.so -Wl,--hash-style=both -o $@
	@echo "[PIE]  $@"

$(TEST_HW_STORAGE_ELF): src/os/apps/test_hw_storage.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_hw_storage.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(TEST_NET_SCALE_ELF): src/os/apps/test_net_scale.c src/os/lib/netp9/quic_h3.c src/os/lib/netp9/wasm_mini.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/test_net_scale.c src/os/lib/netp9/quic_h3.c src/os/lib/netp9/wasm_mini.c $(LIBC_OBJS)
	@echo "[APP]  $@"
# NIC Hardware Compatibility List probe (/bin/hcl-probe)
# Disk installer (TUI + answer-file)
$(YAMINSTALL_ELF): src/os/apps/yaminstall.c src/crypto/ed25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yaminstall.c src/crypto/ed25519.c $(LIBC_OBJS)
	@echo "[INSTALLER] $@"

$(HCL_PROBE_ELF): src/os/apps/hcl_probe.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/hcl_probe.c $(LIBC_OBJS)
	@echo "[HCL]  $@"


$(YSBASED_ELF):
	@if [ -f "$(YSBASE_DIR)/build/ysbased.elf" ]; then \
		mkdir -p $(dir $@); \
		cp "$(YSBASE_DIR)/build/ysbased.elf" $@; \
		echo "[DB]   $@ (copied from $(YSBASE_DIR)/build/ysbased.elf)"; \
	elif [ -f "$@" ]; then \
		echo "[DB]   using staged $@"; \
	else \
		echo "error: $@ missing (run python YSBASE/tools/build_yamos.py --no-tests)" >&2; exit 1; \
	fi

$(YAMWEB_ELF): $(SRC_DIR)/os/apps/yamweb.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMWEBCTL_ELF): $(SRC_DIR)/os/apps/cli/yamwebctl.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMMAIL_ELF): $(SRC_DIR)/os/apps/yammail.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMMAILCTL_ELF): src/os/apps/yammailctl.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yammailctl.c $(LIBC_OBJS) $(LIBGCC)
	@echo "[APP]  $@"

$(YAMWEB_APP_ELF): $(SRC_DIR)/os/apps/yamweb_app.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_WEB_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_web_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMGUESTD_ELF): $(SRC_DIR)/os/apps/yamguestd.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(VMWARE_PROBE_ELF): $(SRC_DIR)/os/apps/vmware_probe.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMFSCTL_ELF): src/os/apps/yamfsctl.c src/crypto/ed25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamfsctl.c src/crypto/ed25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMDBCTL_ELF): src/os/apps/yamdbctl.c src/crypto/ed25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamdbctl.c src/crypto/ed25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[DB]   $@"

$(YAMCLUSTERD_ELF): src/os/apps/yamclusterd.c src/crypto/ed25519.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamclusterd.c src/crypto/ed25519.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMFLEETD_ELF): src/os/apps/yamfleetd.c src/os/lib/yamgit/yam_zlib.c src/crypto/ed25519.c src/crypto/pqc_fips202.c src/crypto/ml_dsa65.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamfleetd.c src/os/lib/yamgit/yam_zlib.c src/crypto/ed25519.c src/crypto/pqc_fips202.c src/crypto/ml_dsa65.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMOBSD_ELF): src/os/apps/yamobsd.c src/os/lib/yamgit/yam_zlib.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -Ithird_party/mbedtls/include -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamobsd.c src/os/lib/yamgit/yam_zlib.c $(LIBC_OBJS) -Wl,--start-group $(MBEDTLS_LIBS) -Wl,--end-group $(LIBGCC)
	@echo "[APP]  $@"

$(YAMPOD_SCHED_ELF): src/os/apps/yampod_sched.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yampod_sched.c $(LIBC_OBJS) $(LIBGCC)
	@echo "[APP]  $@"

$(DB_POSIX_TEST_ELF): ports/db_posix_test.c $(LIBC_SO) $(CRT1_OBJ)
	@mkdir -p $(dir $@) $(BUILD_DIR)/ports
	$(CC) $(USER_PIE_CFLAGS) -c ports/db_posix_test.c -o $(BUILD_DIR)/ports/db_posix_test.o
	$(CC) -pie -nostdlib -L$(BUILD_DIR) $(CRT1_OBJ) $(BUILD_DIR)/ports/db_posix_test.o -lc -Wl,-dynamic-linker,/lib/ld-yamos.so -Wl,--hash-style=both -o $@
	@echo "[PIE]  $@"

$(YAMD_ELF): $(SRC_DIR)/os/apps/yamd.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMSTACKD_ELF): $(SRC_DIR)/os/apps/yamstackd.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3RWEBD_ELF): $(SRC_DIR)/os/apps/spid3rwebd.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMTUNNEL_ELF): $(SRC_DIR)/os/apps/yamtunnel.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(DOCKER_MOCKD_ELF): src/os/apps/docker_mockd.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/docker_mockd.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(YPKG3_ELF): $(SRC_DIR)/os/apps/cli/ypkg3.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMCTL_ELF): $(SRC_DIR)/os/apps/cli/yamctl.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMSTACKCTL_ELF): src/os/apps/yamstackctl.c src/os/apps/user.ld
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -ffreestanding -fno-builtin -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamstackctl.c
	@echo "[APP]  $@"

$(CLOUD_INIT_ELF): $(SRC_DIR)/os/apps/cloud_init.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YSH_ELF): $(SRC_DIR)/os/apps/cli/ysh.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMLOG_ELF): $(SRC_DIR)/os/apps/cli/yamlog.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_CLOUD_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_cloud_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAUDIT_ELF): $(SRC_DIR)/os/apps/cli/yaudit.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

# Checked-in fuzz corpus compiled into the in-guest harness as a
# deterministic C include (sorted inputs, fixed formatting) during `make iso`.
FUZZ_CORPUS_DIR := fuzz/corpus
FUZZ_CORPUS_INC := $(BUILD_DIR)/fuzz/fuzz_corpus.inc
FUZZ_CORPUS_SRCS := $(wildcard $(FUZZ_CORPUS_DIR)/*)

$(FUZZ_CORPUS_INC): scripts/build/generate_fuzz_corpus.py $(FUZZ_CORPUS_SRCS)
	@mkdir -p $(dir $@)
	@python3 scripts/build/generate_fuzz_corpus.py --corpus-dir $(FUZZ_CORPUS_DIR) --out $@

$(YAM_FUZZ_ELF): fuzz/yam_fuzz.c $(FUZZ_CORPUS_INC) src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ fuzz/yam_fuzz.c $(LIBC_OBJS)
	@echo "[FUZZ] $@"

# In-tree C soak workload (src/os/apps/cloud_soak.c). The legacy
# Spid3r matrix (scripts/build/cloud_soak_reference.matrix) remains as reference.
$(CLOUD_SOAK_ELF): src/os/apps/cloud_soak.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/cloud_soak.c $(LIBC_OBJS)
	@echo "[SOAK] $@"

$(YAMSSH_ELF): $(SRC_DIR)/os/apps/yamssh.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMSSH_CLI_ELF): $(SRC_DIR)/os/apps/cli/yamssh_cli.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMGIT_ELF): $(SRC_DIR)/os/apps/cli/yamgit.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMTAR_ELF): $(SRC_DIR)/os/apps/cli/yamtar.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMCURL_ELF): $(SRC_DIR)/os/apps/cli/yamcurl.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMUTILS_ELF): $(SRC_DIR)/os/apps/cli/yamutils.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YAMEDIT_ELF): $(SRC_DIR)/os/apps/cli/yamedit.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(SPID3R_SEC_TEST_ELF): $(SRC_DIR)/os/apps/spid3r_sec_test.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

$(YFW_ELF): $(SRC_DIR)/os/apps/cli/yfw.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi

# ============================================================================
#  Host Tools & Resources
# ============================================================================

$(AUTHD_ELF): $(SRC_DIR)/os/apps/authd.matrix $(PAL_CRT0_OBJ) $(PAL_LIB) $(PAL_LDSCRIPT)
	@mkdir -p $(dir $@)
	@if command -v "$(SPID3R)" >/dev/null 2>&1 && [ -f "$(SYSROOT_DIR)/lib/libspid3r_lang.a" ]; then \
		$(SPID3R) build $< --target x86_64-unknown-yamos --sysroot $(SYSROOT_DIR) --release -o $@; \
	elif [ -f "$@" ]; then echo "[SPID3R-R3] using host-built $@"; else echo "error: $@ missing" >&2; exit 1; fi
	@echo "[SVC_AUTH] $@"

$(HELLO_ELF): src/os/apps/hello.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/hello.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(EXEC_TEST_ELF): src/os/apps/exec_test.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/exec_test.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(ORPHAN_TEST_ELF): src/os/apps/orphan_test.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/orphan_test.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(RENAME_TEST_ELF): src/os/apps/rename_test.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/rename_test.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(CLOCK_TEST_ELF): src/os/apps/clock_test.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/clock_test.c $(LIBC_OBJS)
	@echo "[APP]  $@"

$(YAMTOOL_ELF): src/os/apps/yamtool.c src/os/apps/user.ld $(LIBC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(USER_CFLAGS) -nostdlib -Wl,-T,src/os/apps/user.ld -o $@ src/os/apps/yamtool.c $(LIBC_OBJS)
	@echo "[APP]  $@"

# The persistent volume is a real FAT32 filesystem, and FatFs identifies the
# sub-type from the *cluster count*, not from BS_FilSysType32.  FAT32 needs
# more than 65525 clusters; with 1-sector (512-byte) clusters that means the
# volume must be larger than ~34 MiB.  A 32 MiB volume formatted with
# `-F 32` gets a FAT32-looking BPB but only 64496 clusters, which FatFs
# classifies as FAT16 and then rejects because BPB_RootEntCnt is 0 --
# f_mount failed with FR_NO_FILESYSTEM (13) and the whole filesystem vanished.
# 40 MiB leaves a comfortable margin, and `-c 1` / `-s 1` pin the cluster size
# so the geometry cannot drift between mtools and dosfstools versions.
DISK_SIZE := 40M

$(DISK_IMG):
	@mkdir -p $(dir $@)
	truncate -s $(DISK_SIZE) $@
	@if command -v mkfs.fat >/dev/null 2>&1; then \
		mkfs.fat -F 32 -s 1 -n YAMOS $@ >/dev/null; \
		$(VERIFY_FAT32) $@; \
	elif command -v mformat >/dev/null 2>&1; then \
		mformat -i $@ -F -c 1 -v YAMOS ::; \
		$(VERIFY_FAT32) $@; \
	else \
		echo "[DISK] warning: mkfs.fat/mformat not found; disk will remain unformatted"; \
	fi
	@echo "[DISK] $@"

$(CONF_DISK): $(BUILD_DIR)/conformance/manifest.json
	@mkdir -p $(dir $@)
	@rm -f $@
	truncate -s 256M $@
	@if command -v mkfs.fat >/dev/null 2>&1; then \
		mkfs.fat -F 32 -s 4 -n YAMP2 $@ >/dev/null; \
	elif command -v mformat >/dev/null 2>&1; then \
		mformat -i $@ -F -c 4 -v YAMP2 ::; \
	else \
		echo "error: mkfs.fat and mformat missing" >&2; exit 1; \
	fi
	$(VERIFY_FAT32) $@
	mmd -i $@ ::/p2
	mcopy -i $@ $(BUILD_DIR)/conformance/bins/*.elf ::/p2/
	@echo "[DISK-P2] $@"

# ============================================================================
#  ISO Creation (Limine-based bootable ISO)
# ============================================================================

$(KERNEL_ISO): $(KERNEL_ELF) $(YAMSTACKD_ELF) $(AUTHD_ELF) $(HELLO_ELF) $(EXEC_TEST_ELF) $(ORPHAN_TEST_ELF) $(RENAME_TEST_ELF) $(CLOCK_TEST_ELF) $(LDSO_SO) $(LIBC_SO) $(LIBYAMTEST_SO) $(LIBYAMPLUG_SO) $(DYN_TEST_ELF) $(TEST_SMP_ELF) $(TEST_FD_ELF) $(TEST_TLB_ELF) $(TEST_PROC_ELF) $(TEST_SCHED_STRESS_ELF) $(TEST_XSAVE_ELF) $(TEST_CONF_RUNNER_ELF) $(TEST_WX_ELF) $(TEST_EXEC_ELF) $(TEST_MM_ELF) $(TEST_FB_ELF) $(TEST_OVERLOAD_ELF) $(TEST_STORAGE_ELF) $(TEST_NET_ELF) $(TLS_WORKER_ELF) $(SPID3R_HELLO_ELF) $(SPID3R_SVC_ELF) $(SPID3R_IPC_TEST_ELF) $(SPID3R_SIMD_TEST_ELF) $(SPID3R_MEM_TEST_ELF) $(SPID3R_NET_TEST_ELF) $(YFW_ELF) $(YAMSSH_ELF) $(YAMSSH_CLI_ELF) $(YAMGIT_ELF) $(YAMTAR_ELF) $(YAMCURL_ELF) $(YAMUTILS_ELF) $(YAMEDIT_ELF) $(MTLS_ADMIN_ELF) $(YAMNTPD_ELF) $(YAMROUTED_ELF) $(YAMDNSD_ELF) $(YAMATTESTD_ELF) $(YAM_BMC_ELF) $(YAUDIT_ELF) $(TEST_SEC_REDTEAM_ELF) $(TEST_HW_STORAGE_ELF) $(TEST_NET_SCALE_ELF) $(SPID3R_SEC_TEST_ELF) $(YSBASED_ELF) $(YAMWEB_ELF) $(YAMWEBCTL_ELF) $(YAMMAIL_ELF) $(YAMMAILCTL_ELF) $(YAMWEB_APP_ELF) $(SPID3R_WEB_TEST_ELF) $(YAMFSCTL_ELF) $(YAMDBCTL_ELF) $(YAMCLUSTERD_ELF) $(YAMFLEETD_ELF) $(YAMOBSD_ELF) $(YAMPOD_SCHED_ELF) $(DB_POSIX_TEST_ELF) $(YAMD_ELF) $(SPID3RWEBD_ELF) $(YAMTUNNEL_ELF) $(YPKG3_ELF) $(YAMCTL_ELF) $(YAMSTACKCTL_ELF) $(CLOUD_INIT_ELF) $(YSH_ELF) $(YAMLOG_ELF) $(SPID3R_CLOUD_TEST_ELF) $(YAM_FUZZ_ELF) $(CLOUD_SOAK_ELF) $(HCL_PROBE_ELF) $(YAMINSTALL_ELF) $(POSIX_CONF_ELF) $(LINUX_SMOKE_ELF) $(LINUX_FS_ELF) $(YAMGUESTD_ELF) $(VMWARE_PROBE_ELF) limine.conf
	@echo "[ISO]  Building bootable ISO..."
	@rm -rf $(ISO_DIR)
	@mkdir -p $(ISO_DIR)/boot/limine
	@mkdir -p $(ISO_DIR)/boot/grub
	@mkdir -p $(ISO_DIR)/EFI/BOOT
	
	# Copy kernel and modules
	cp $(KERNEL_ELF) $(ISO_DIR)/boot/$(KERNEL_NAME).elf
	cp $(AUTHD_ELF) $(ISO_DIR)/boot/authd.elf
	cp $(HELLO_ELF) $(ISO_DIR)/boot/hello.elf
	cp $(EXEC_TEST_ELF) $(ISO_DIR)/boot/exec-test.elf
	cp $(ORPHAN_TEST_ELF) $(ISO_DIR)/boot/orphan-test.elf
	cp $(RENAME_TEST_ELF) $(ISO_DIR)/boot/rename-test.elf
	cp $(CLOCK_TEST_ELF) $(ISO_DIR)/boot/clock-test.elf
	cp $(LDSO_SO) $(ISO_DIR)/boot/ld-yamos.so
	cp $(LIBC_SO) $(ISO_DIR)/boot/libc.so
	cp $(LIBYAMTEST_SO) $(ISO_DIR)/boot/libyamtest.so
	cp $(LIBYAMPLUG_SO) $(ISO_DIR)/boot/libyamplug.so
	cp $(DYN_TEST_ELF) $(ISO_DIR)/boot/dyn-test.elf
	cp $(TEST_SMP_ELF) $(ISO_DIR)/boot/test-smp.elf
	cp $(TEST_FD_ELF) $(ISO_DIR)/boot/test-fd.elf
	cp $(TEST_TLB_ELF) $(ISO_DIR)/boot/test-tlb.elf
	cp $(TEST_PROC_ELF) $(ISO_DIR)/boot/test-proc.elf
	cp $(TEST_SCHED_STRESS_ELF) $(ISO_DIR)/boot/test-sched-stress.elf
	cp $(TEST_XSAVE_ELF) $(ISO_DIR)/boot/test-xsave.elf
	cp $(TEST_CONF_RUNNER_ELF) $(ISO_DIR)/boot/test-conformance-runner.elf
	cp $(TEST_WX_ELF) $(ISO_DIR)/boot/test-wx.elf
	cp $(TEST_EXEC_ELF) $(ISO_DIR)/boot/test-exec-elf.elf
	cp $(TEST_MM_ELF) $(ISO_DIR)/boot/test-mm.elf
	cp $(TEST_FB_ELF) $(ISO_DIR)/boot/test-fb.elf
	cp $(TEST_OVERLOAD_ELF) $(ISO_DIR)/boot/test-overload.elf
	cp $(TEST_STORAGE_ELF) $(ISO_DIR)/boot/test-storage.elf
	cp $(TEST_NET_ELF) $(ISO_DIR)/boot/test-net.elf
	cp $(TLS_WORKER_ELF) $(ISO_DIR)/boot/tls-worker.elf
	cp $(SPID3R_HELLO_ELF) $(ISO_DIR)/boot/spid3r-hello.elf
	cp $(SPID3R_SVC_ELF) $(ISO_DIR)/boot/spid3r-svc.elf
	cp $(SPID3R_IPC_TEST_ELF) $(ISO_DIR)/boot/spid3r-ipc-test.elf
	cp $(SPID3R_SIMD_TEST_ELF) $(ISO_DIR)/boot/spid3r-simd-test.elf
	cp $(SPID3R_MEM_TEST_ELF) $(ISO_DIR)/boot/spid3r-mem-test.elf
	cp $(SPID3R_NET_TEST_ELF) $(ISO_DIR)/boot/spid3r-net-test.elf
	cp $(YFW_ELF) $(ISO_DIR)/boot/yfw.elf
	cp $(YAMSSH_ELF) $(ISO_DIR)/boot/yamssh.elf
	cp $(YAMSSH_CLI_ELF) $(ISO_DIR)/boot/yamssh-cli.elf
	cp $(YAMGIT_ELF) $(ISO_DIR)/boot/yamgit.elf
	cp $(YAMTAR_ELF) $(ISO_DIR)/boot/yamtar.elf
	cp $(YAMCURL_ELF) $(ISO_DIR)/boot/yamcurl.elf
	cp $(YAMUTILS_ELF) $(ISO_DIR)/boot/yamutils.elf
	cp $(YAMEDIT_ELF) $(ISO_DIR)/boot/yamedit.elf
	cp $(MTLS_ADMIN_ELF) $(ISO_DIR)/boot/mtls-admin.elf
	cp $(YAMNTPD_ELF) $(ISO_DIR)/boot/yamntpd.elf
	cp $(YAMROUTED_ELF) $(ISO_DIR)/boot/yamrouted.elf
	cp $(YAMDNSD_ELF) $(ISO_DIR)/boot/yamdnsd.elf
	cp $(YAMATTESTD_ELF) $(ISO_DIR)/boot/yamattestd.elf
	cp $(YAM_BMC_ELF) $(ISO_DIR)/boot/yam-bmc.elf
	cp $(YAUDIT_ELF) $(ISO_DIR)/boot/yaudit.elf
	cp $(TEST_SEC_REDTEAM_ELF) $(ISO_DIR)/boot/test-security-redteam.elf
	cp $(TEST_HW_STORAGE_ELF) $(ISO_DIR)/boot/test-hw-storage.elf
	cp $(TEST_NET_SCALE_ELF) $(ISO_DIR)/boot/test-net-scale.elf
	cp $(HCL_PROBE_ELF) $(ISO_DIR)/boot/hcl-probe.elf
	cp $(YAMINSTALL_ELF) $(ISO_DIR)/boot/yaminstall.elf
	cp $(SPID3R_SEC_TEST_ELF) $(ISO_DIR)/boot/spid3r-sec-test.elf
	cp $(YSBASED_ELF) $(ISO_DIR)/boot/ysbased.elf
	cp $(YAMWEB_ELF) $(ISO_DIR)/boot/yamweb.elf
	cp $(YAMWEBCTL_ELF) $(ISO_DIR)/boot/yamwebctl.elf
	cp $(YAMMAIL_ELF) $(ISO_DIR)/boot/yammail.elf
	cp $(YAMMAILCTL_ELF) $(ISO_DIR)/boot/yammailctl.elf
	cp $(YAMWEB_APP_ELF) $(ISO_DIR)/boot/yamweb-app.elf
	cp $(SPID3R_WEB_TEST_ELF) $(ISO_DIR)/boot/spid3r-web-test.elf
	cp $(YAMFSCTL_ELF) $(ISO_DIR)/boot/yamfsctl.elf
	cp $(YAMDBCTL_ELF) $(ISO_DIR)/boot/yamdbctl.elf
	cp $(YAMCLUSTERD_ELF) $(ISO_DIR)/boot/yamclusterd.elf
	cp $(YAMFLEETD_ELF) $(ISO_DIR)/boot/yamfleetd.elf
	cp $(YAMOBSD_ELF) $(ISO_DIR)/boot/yamobsd.elf
	cp $(YAMPOD_SCHED_ELF) $(ISO_DIR)/boot/yampod-sched.elf
	cp $(DB_POSIX_TEST_ELF) $(ISO_DIR)/boot/db-posix-test.elf
	cp $(YAMD_ELF) $(ISO_DIR)/boot/yamd.elf
	cp $(YAMSTACKD_ELF) $(ISO_DIR)/boot/yamstackd.elf
	cp $(SPID3RWEBD_ELF) $(ISO_DIR)/boot/spid3rwebd.elf
	cp $(YAMTUNNEL_ELF) $(ISO_DIR)/boot/yamtunnel.elf
	cp $(YPKG3_ELF) $(ISO_DIR)/boot/ypkg3.elf
	cp $(YAMCTL_ELF) $(ISO_DIR)/boot/yamctl.elf
	cp $(YAMSTACKCTL_ELF) $(ISO_DIR)/boot/yamstackctl.elf
	cp $(CLOUD_INIT_ELF) $(ISO_DIR)/boot/cloud-init.elf
	cp $(YSH_ELF) $(ISO_DIR)/boot/ysh.elf
	cp $(YAMLOG_ELF) $(ISO_DIR)/boot/yamlog.elf
	cp $(SPID3R_CLOUD_TEST_ELF) $(ISO_DIR)/boot/spid3r-cloud-test.elf
	cp $(YAM_FUZZ_ELF) $(ISO_DIR)/boot/yam-fuzz.elf
	cp $(CLOUD_SOAK_ELF) $(ISO_DIR)/boot/cloud-soak.elf
	cp $(POSIX_CONF_ELF) $(ISO_DIR)/boot/posix-conformance.elf
	cp $(LINUX_SMOKE_ELF) $(ISO_DIR)/boot/linux-smoke.elf
	cp $(LINUX_FS_ELF) $(ISO_DIR)/boot/linux-fs.elf
	cp $(YAMGUESTD_ELF) $(ISO_DIR)/boot/yamguestd.elf
	cp $(VMWARE_PROBE_ELF) $(ISO_DIR)/boot/vmware-probe.elf
	python3 scripts/signing/ensure_signing_keys.py --ensure-ed25519 --ensure-ecdsa --quiet
	python3 scripts/signing/sign_boot_modules.py --boot-dir $(ISO_DIR)/boot --seed-file $(BUILD_DIR)/keys/spid3r-runtime-ed25519.seed --out $(ISO_DIR)/boot/modules.manifest
	
	# Copy limine config
	cp limine.conf $(ISO_DIR)/boot/limine/limine.conf
	
	# Copy limine binaries (built via make setup). No `|| true`: a missing
	# bootloader file must fail the ISO build instead of producing a half-bootable image.
	@for f in limine-bios.sys limine-bios-cd.bin limine-uefi-cd.bin BOOTX64.EFI BOOTIA32.EFI; do \
		if [ ! -f "limine-git/$$f" ]; then \
			echo "error: missing limine-git/$$f (run 'make setup')" >&2; exit 1; \
		fi; \
	done
	cp limine-git/limine-bios.sys $(ISO_DIR)/boot/limine/
	cp limine-git/limine-bios-cd.bin $(ISO_DIR)/boot/limine/
	cp limine-git/limine-uefi-cd.bin $(ISO_DIR)/boot/limine/
	cp limine-git/BOOTX64.EFI $(ISO_DIR)/EFI/BOOT/
	# Installer payload (kernel self-copy + Limine files) in /boot
	cp limine-git/BOOTX64.EFI $(ISO_DIR)/boot/BOOTX64.EFI
	cp limine-git/BOOTIA32.EFI $(ISO_DIR)/EFI/BOOT/
	
	# Pin deterministic mtimes across ISO staging for bit-for-bit reproducible builds
	find $(ISO_DIR) -exec touch -h -d @$(SOURCE_DATE_EPOCH) {} +
	
	# Create ISO with xorriso
	xorriso -as mkisofs \
		-b boot/limine/limine-bios-cd.bin \
		-no-emul-boot -boot-load-size 4 -boot-info-table \
		--efi-boot boot/limine/limine-uefi-cd.bin \
		-efi-boot-part --efi-boot-image --protective-msdos-label \
		--modification-date=$(YAMOS_ISO_DT) \
		$(ISO_DIR) -o $@
	
	# Install limine to ISO (must succeed for BIOS hybrid boot)
	./limine-git/limine bios-install $@
	
	@echo "============================================"
	@echo "  YamKernel ISO ready: $@"
	@echo "  Use with VMware, VirtualBox, or bare metal"
	@echo "============================================"

# ============================================================================
#  Run in QEMU
# ============================================================================

run: $(KERNEL_ISO) $(DISK_IMG)
	qemu-system-x86_64 \
		-cdrom $(KERNEL_ISO) \
		-drive file=$(DISK_IMG),format=raw,if=none,id=vd0 \
		-device virtio-blk-pci,drive=vd0 \
		-serial stdio \
		-netdev user,id=net0 \
		$(QEMU_NIC) \
		-m 256M \
		-smp 2 \
		-boot d \
		-no-reboot \
		-no-shutdown

# Run with GDB server enabled (listens on localhost:1234)
debug: $(KERNEL_ISO) $(DISK_IMG)
	qemu-system-x86_64 \
		-cdrom $(KERNEL_ISO) \
		-drive file=$(DISK_IMG),format=raw,if=none,id=vd0 \
		-device virtio-blk-pci,drive=vd0 \
		-serial stdio \
		-netdev user,id=net0 \
		$(QEMU_NIC) \
		-m 256M \
		-smp 2 \
		-boot d \
		-s -S \
		-no-reboot \
		-no-shutdown

# Run with UEFI (requires OVMF)
run-uefi: $(KERNEL_ISO) $(DISK_IMG)
	qemu-system-x86_64 \
		-cdrom $(KERNEL_ISO) \
		-drive file=$(DISK_IMG),format=raw,if=none,id=vd0 \
		-device virtio-blk-pci,drive=vd0 \
		-bios /usr/share/OVMF/OVMF_CODE.fd \
		-serial stdio \
		-netdev user,id=net0 \
		$(QEMU_NIC) \
		-m 256M \
		-smp 2 \
		-boot d \
		-no-reboot \
		-no-shutdown

# Run with serial output captured to a log file
run-serial: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[SERIAL] Starting QEMU with serial log -> build/serial.log"
	@echo "[SERIAL] View log:  tail -f build/serial.log"
	qemu-system-x86_64 \
		-cdrom $(KERNEL_ISO) \
		-drive file=$(DISK_IMG),format=raw,if=none,id=vd0 \
		-device virtio-blk-pci,drive=vd0 \
		-serial file:build/serial.log \
		-netdev user,id=net0 \
		$(QEMU_NIC) \
		-m 256M \
		-smp 2 \
		-boot d \
		-no-reboot \
		-no-shutdown

# Run headless â€” serial only, no graphical window (fastest for CI/debug)
run-serial-only: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[SERIAL] Headless mode â€” all output on terminal"
	qemu-system-x86_64 \
		-cdrom $(KERNEL_ISO) \
		-drive file=$(DISK_IMG),format=raw,if=none,id=vd0 \
		-device virtio-blk-pci,drive=vd0 \
		-nographic \
		-netdev user,id=net0 \
		$(QEMU_NIC) \
		-m 256M \
		-smp 2 \
		-boot d \
		-no-reboot \
		-no-shutdown

# TLS remote console gate on e1000 (needs host forwarding, separate boot).
verify-tls: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Driving a real TLS handshake against port 2323 (e1000)"
	@YAMOS_NIC=e1000 bash scripts/probes/security/tls_console_probe.sh

# VirtIO-net TLS gate: DHCP -> ARP -> TCP -> TLS -> console proves the whole
# stack on virtio-net and asserts that virtio-net is the bound driver.
verify-tls-virtio: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Driving a real TLS handshake against port 2323 (virtio-net)"
	@YAMOS_NIC=virtio-net bash scripts/probes/security/tls_console_probe.sh

# verify-log boots and asserts, but nothing ever presses a key, so a routed-but-
# silent IRQ1 and a working keyboard look identical there. This types through
# QEMU's monitor and requires the shell to echo the command back.
verify-irq: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Typing through QEMU's monitor to prove IRQ1 delivery"
	@python3 scripts/probes/boot/keyboard_irq_probe.py build/irq_probe.log

DRIFT_SECS ?= 2

# Carrier routing & DNSSEC verification gates
verify-carrier: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running carrier routing & fabric gate (VRF, LACP, RSTP, QinQ, ECMP, BGP/OSPF/BFD/RPKI, YamFilter 1M)"
	@python3 scripts/probes/network/carrier_routing_probe.py

verify-dnssec: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running validating DNSSEC + DoT/DoH gate (RFC 4034/4035, SERVFAIL on tamper, zero plaintext UDP:53)"
	@python3 scripts/probes/network/dnssec_probe.py

# PQC/HSM, remote attestation/SIEM, and sanitizer gates
.PHONY: verify-pqc-hsm verify-attestation verify-sanitizers
verify-pqc-hsm: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running PQC + HSM + Quorum ceremony gate"
	@python3 scripts/probes/security/pqc_hsm_probe.py

verify-attestation: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running remote attestation + tamper quarantine + mTLS SIEM gate"
	@python3 scripts/probes/security/attestation_siem_probe.py

verify-sanitizers: $(DISK_IMG)
	@echo "[VERIFY] Running UBSAN + KASAN-lite kernel sanitizer fuzz gate"
	@python3 scripts/probes/security/sanitizers_probe.py

# Enterprise storage, Raft clustering, STONITH & 3-DC Geo-DR gates
.PHONY: verify-storage-ha verify-cluster verify-geo-dr
verify-storage-ha: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamFS RAID-Z2/bit-rot/hot-spare/quota/WORM/send-recv gate"
	@python3 scripts/probes/storage/storage_ha_probe.py

verify-cluster: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Raft 5-node consensus + mTLS + STONITH + PR fencing gate"
	@python3 scripts/probes/storage/cluster_raft_probe.py

verify-geo-dr: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running dual-VM 3-DC Geo-DR failover gate (RPO <= 5s, RTO <= 60s)"
	@python3 scripts/probes/storage/geo_dr_probe.py

# Enterprise fleet, air-gapped supply chain, reproducible build/SSO & direct git-pull gates
.PHONY: verify-fleet-scale verify-airgap verify-repro-sso verify-git-updates
verify-fleet-scale: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running 1,024-node fleet + relays + GitOps + A/B canary rollback gate"
	@python3 scripts/probes/platform/fleet_scale_probe.py

verify-airgap: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running offline air-gap bundle + signed zero-touch answer gate (-nic none)"
	@python3 scripts/probes/platform/airgap_supply_probe.py

verify-repro-sso: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running 2-host reproducible SLSA L3 + SSO/FIDO2/PKI/LDAPS/SSH-cert gate"
	@python3 scripts/probes/platform/repro_sso_probe.py

verify-git-updates: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running direct HTTPS/SSH git-pull + signed-tag + git-bundle update gate"
	@python3 scripts/probes/platform/git_pull_update_probe.py

# Observability, kdump, mTLS SIEM & multi-tenant RBAC/four-eyes gates
.PHONY: verify-rbac-governance verify-kdump-siem
verify-rbac-governance: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running multi-tenant RBAC & four-eyes cryptographic approval gate"
	@python3 scripts/probes/platform/rbac_governance_probe.py

verify-kdump-siem: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running observability, redaction, mTLS SIEM replay & kdump symbolication gate"
	@python3 scripts/probes/platform/kdump_siem_probe.py

# Multi-node YamPods, 5/10-year LTS ABI contract & web-scale benchmark gates
.PHONY: check-abi verify-yampods-multinode verify-abi-compat verify-web-scale
check-abi:
	@python3 tools/ci/check_abi_contract.py --self-test
	@python3 tools/ci/check_abi_contract.py

verify-yampods-multinode: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running multi-node YamPods scheduler & policy presets gate"
	@python3 scripts/probes/platform/yampods_multinode_probe.py

verify-abi-compat: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running 5y/10y LTS ABI lock & PIE dynamic binary compatibility gate"
	@python3 scripts/probes/platform/abi_compat_probe.py

verify-web-scale: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb scale benchmark harness (QEMU baseline / bare-metal 50k+ RPS ready)"
	@python3 scripts/probes/platform/web_scale_bench.py

# Chaos engineering matrix & rollout readiness gates
.PHONY: verify-chaos-matrix verify-rollout-readiness soak-72h
verify-chaos-matrix: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Chaos Engineering Matrix (scenarios a-h)"
	@python3 scripts/probes/platform/chaos_matrix_probe.py

verify-rollout-readiness:
	@echo "[VERIFY] Checking compliance dossier, rollout plan & supply-chain readiness"
	@python3 tools/ci/check_rollout_readiness.py


verify-runtime: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running runtime ABI, VFS, PMM & clock probes (drift=$(DRIFT_SECS)s)"
	@python3 scripts/probes/boot/runtime_probe.py --drift-seconds $(DRIFT_SECS)

verify-clock: verify-runtime

verify-clock-drift: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running 60s wall-clock drift probe"
	@python3 scripts/probes/boot/runtime_probe.py --only drift --drift-seconds 60

verify-smp: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running SMP/FD/TLB/Proc/Dyn/Gate probes"
	@python3 scripts/probes/boot/smp_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-spid3r-pal: $(KERNEL_ISO) $(DISK_IMG) $(CONF_DISK)
	@echo "[VERIFY] Running Spid3r PAL/Kernel/XSAVE/Conformance probes"
	@python3 scripts/probes/platform/spid3r_pal_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --conf-disk $(CONF_DISK)

verify-spid3r-selfhost: $(KERNEL_ISO) $(TOOLCHAIN_DISK)
	@echo "[VERIFY] Running Self-Hosted Spid3r / Tier-1 JIT / binfmt / CLI probes"
	@python3 scripts/probes/platform/spid3r_selfhost_probe.py --iso $(KERNEL_ISO) --disk $(TOOLCHAIN_DISK)

verify-selfhost: verify-spid3r-selfhost

verify-memory: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Huge-RAM (64G + 4T vmemmap), PCP, Demand Paging & Page Cache probes"
	@python3 scripts/probes/boot/memory_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-mm: verify-memory

verify-reclaim: $(KERNEL_ISO) $(TOOLCHAIN_DISK)
	@echo "[VERIFY] Running Memory Reclamation, YamGC 3.0, Off-Heap Buffers, Pressure Signaling & Cgroup/PSI probes"
	@python3 scripts/probes/boot/memory_reclaim_probe.py --iso $(KERNEL_ISO) --disk $(TOOLCHAIN_DISK)

verify-storage: $(KERNEL_ISO)
	@echo "[VERIFY] Running Cloud Storage (ECAM/MSI-X, VirtIO 1.2 + SCSI, NVMe + GPT, POSIX VFS + FatFs /boot/efi, YamFS CoW + SIGKILL Crash Gate)"
	@python3 scripts/probes/boot/storage_probe.py --iso $(KERNEL_ISO)

verify-net: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Cloud Networking (MQ VirtIO-net/ENA/gVNIC, NetNS/Bridge/Veth, 100k epoll/YamRing, SYN cookies, YamFilter & Ring-3 TLS)"
	@python3 scripts/probes/network/network_probe.py $(KERNEL_ISO) $(DISK_IMG) $(SERVER_CERT)

# Static security baseline gate (docs, capability/seccomp
# profiles for the new daemons, default-off rules, admin hardening invariants).
verify-sec-baseline:
	@echo "[VERIFY] Running security baseline gate (threat model, profiles, default-off, admin hardening)"
	@python3 scripts/probes/security/security_baseline_probe.py

# Signed spid3r_web update trust chain gate (manifest
# contract, pinned maintainer key, host tamper harness, local mirror replay).
verify-spid3rweb:
	@echo "[VERIFY] Running update trust-chain & Spid3rWeb pipeline gate (Ed25519 + SHA-256 tamper suite, QEMU local mirror install/update/tamper-refuse/rollback)"
	@python3 scripts/probes/platform/spid3rweb_update_probe.py

verify-tunnel: check-secrets $(KERNEL_ISO) $(DISK_IMG)
	@python3 scripts/probes/security/tunnel_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-docker: check-secrets $(KERNEL_ISO) $(DISK_IMG)
	@python3 scripts/probes/platform/docker_yampods_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-security: verify-sec-baseline verify-spid3rweb check-secrets $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Zero-Trust & Production Security Gate (VT-d IOMMU, SMEP/SMAP/UMIP/KASLR/PIE/W^X, Spid3r Authd/YamSSH/SFTP, mTLS, Audit, OVMF Secure Boot, Seccomp, Volume Crypto, TPM2)"
	@python3 scripts/probes/security/security_redteam_probe.py $(KERNEL_ISO) $(DISK_IMG)

# Storage/resilience hardware gate (q35 AHCI + xHCI USB MSC/HID + YamFS pools +
# ext4 host e2fsck + swap/zram/MGLRU + I2C/SPI/GPIO/ACPI).
verify-hw: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Hardware & Storage Gate (zram/swap/MGLRU, YamFS mirror+RAID-Z pools, ext4 + e2fsck, AHCI SATA, xHCI USB MSC/HID hotplug, I2C/SPI/GPIO/ACPI)"
	@python3 scripts/probes/boot/hardware_storage_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# NIC Hardware Compatibility List probe (QEMU igb + e1000 regression)
verify-hcl: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running NIC HCL probe (Intel igb 82576 live bind, catalog completeness, e1000 regression)"
	@python3 scripts/probes/boot/nic_hcl_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# RAS (MCE/EDAC/AER), IPMI KCS, Redfish BMC & Hardware Watchdog gate
verify-ras: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running RAS / IPMI KCS / Redfish / i6300esb Watchdog gate"
	@python3 scripts/probes/boot/ras_wdt_bmc_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Enterprise Storage HBA (multi-NS NVMe, AHCI NCQ/SMART, MegaRAID, MPT SAS) gate
verify-storage-hba: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Enterprise Storage HBA gate"
	@python3 scripts/probes/boot/storage_hba_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Interactive TUI + unattended answer-file disk installer gate
verify-installer: $(KERNEL_ISO)
	@echo "[VERIFY] Running disk installer gate (unattended + TUI + BIOS/UEFI boot + encrypted volume)"
	@python3 scripts/probes/boot/installer_probe.py --iso $(KERNEL_ISO)

# VMware guest integration & boot experience gate
# (vmxnet3 link + DHCP, backdoor version, guestinfo publish, time sync, clean
# shutdown/reboot, boot splash/banner static checks, AHCI BIOS/UEFI install+boot)
verify-vmware: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running VMware guest gate (vmxnet3 + backdoor + yamguestd + boot experience)"
	@python3 scripts/probes/boot/vmware_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-net-scale: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Dual-Stack Networking & Scale Gate: IPv6/VLAN/WireGuard/BBRv2/QUIC+H3/Wasm/metrics+LA57+NUMA"
	@python3 scripts/probes/network/network_scale_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-stream-proxy: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb L4 TCP/UDP stream proxy (SYS_SPLICE zero-copy, half-close FIN, UDP NAT, PROXY v1/v2, TLS SNI passthrough, policing, active probes) gate"
	@python3 scripts/probes/platform/yamweb_stream_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-quic: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb HTTP/3 & QUIC v1 (RFC 9000/9001/9002/9114, Retry, 0-RTT anti-replay, PTO retransmit, Alt-Svc, cert hot-swap, Admin telemetry) gate"
	@python3 scripts/probes/platform/yamweb_quic_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-mail-proxy: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamMail native mail proxy (SMTP/SMTPS/Submission, IMAP4/IMAPS, POP3/POP3S, auth_http, SPF/DKIM/DMARC, smuggling, DNSBL, tarpit, audit/seccomp) gate"
	@python3 scripts/probes/platform/yammail_proxy_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-cache: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb hybrid two-tier content cache (SHM+disk CRC32C, RFC 9111, Vary, 304, single-flight lock, SWR/SIE, Range slicing, purge, warmer, quota, Admin RBAC) gate"
	@python3 scripts/probes/platform/yamweb_cache_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-web: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb (HTTP/1.1+h2+TLS1.3+ACMEv2+FastCGI+WS+SSE+RollingReload) & YSBASE (SQL :5432 + RESP :6379 + DbPool + 2M SHM + YamFS PIT)"
	@python3 scripts/probes/platform/web_db_probe.py $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb upstream load balancer (round-robin, passive health, failover, XFF) gate"
	@python3 scripts/probes/platform/yamweb_lb_probe.py $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb HTTP web server (vhost routing, rewrites, try_files, Range, compression, binary h2, wildcard TLS/HSM, Wasm edge filters) gate"
	@python3 scripts/probes/platform/yamweb_webserver_probe.py $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running YamWeb L7 reverse proxy (RFC 7239 headers, mTLS, WS tunnel, gRPC, timeouts, circuit breaker, canary/mirror, auth/JWT/CORS, WAF/rate-limit) gate"
	@python3 scripts/probes/platform/yamweb_proxy_probe.py $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Framebuffer (/dev/fb0 graphical/headless) & graceful shutdown persistence gate"
	@python3 scripts/probes/boot/framebuffer_shutdown_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-cloud-ops: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Cloud Ops (/sbin/yamd DAG, /bin/ypkg3 + Atomic A/B Rollback, /bin/yamctl YamPods, Musl DB POSIX, /bin/cloud-init, /bin/ysh, /bin/yamlog)"
	@python3 scripts/probes/network/cloud_ops_probe.py $(KERNEL_ISO) $(DISK_IMG)

cloud-images: $(KERNEL_ISO)
	@echo "[CLOUD] Generating reproducible AWS EC2, GCE, Proxmox VE, and KVM VPS images..."
	@python3 scripts/release/build_cloud_images.py --epoch $(SOURCE_DATE_EPOCH)

vmware-ova: $(KERNEL_ISO)
	@echo "[OVA]   Building reproducible VMware OVA appliance (VmxNet3 + SATA AHCI)..."
	@python3 scripts/release/build_vmware_ova.py --iso $(KERNEL_ISO) --epoch $(SOURCE_DATE_EPOCH)

# Signed cloud image validation + credential-free publication dry-run
verify-cloud-publish: cloud-images
	@echo "[VERIFY] Running cloud image publication pipeline (Ed25519 SHA256SUMS + provider metadata + dry-run upload plan + negative self-tests)"
	@python3 scripts/release/publish_cloud_images.py --dir $(BUILD_DIR)/cloud --dry-run --selftest --report $(BUILD_DIR)/publish_report.json

sbom: $(KERNEL_ISO)
	@echo "[SBOM]  Generating SPDX 2.3 + CycloneDX 1.5 JSON SBOMs + Ed25519 signatures..."
	@python3 scripts/release/generate_sbom.py --epoch $(SOURCE_DATE_EPOCH)

verify-reproducible:
	@echo "[REPRO] Verifying bit-for-bit reproducible rebuilds (SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH))..."
	@python3 scripts/release/verify_reproducible.py

soak-24h: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[SOAK]  Running full 24-hour (86400s) mixed-workload soak + leak/latency drift report..."
	@python3 scripts/probes/network/soak_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --duration 86400

soak-72h: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[SOAK]  Running full 72-hour (259200s) 3-node bare-metal soak certification..."
	@python3 scripts/probes/network/soak_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --duration 259200 --mode bare-metal --cluster-nodes 3

# Bounded CI soak gate (same analyzer as soak-24h, 20s window)
verify-soak: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running bounded mixed-workload soak gate (cloud-soak + leak/latency drift analyzer)"
	@python3 scripts/probes/network/soak_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --duration 20

# Multi-architecture userland + kernels + signed release bundle (x86_64 + AArch64 + RISC-V 64)
A64_CC      ?= aarch64-linux-gnu-gcc
A64_OBJCOPY ?= aarch64-linux-gnu-objcopy
RV64_CC     ?= riscv64-linux-gnu-gcc
A64_CFLAGS  := -std=c11 -ffreestanding -nostdlib -fno-stack-protector -O2 -Wall -Wextra -Werror -march=armv8-a -mno-outline-atomics -mgeneral-regs-only -frandom-seed=$(SOURCE_DATE_EPOCH) -fdebug-prefix-map=$(CURDIR)=.
RV64_CFLAGS := -std=c11 -ffreestanding -nostdlib -fno-stack-protector -O2 -Wall -Wextra -Werror -march=rv64imac_zicsr_zifencei -mabi=lp64 -frandom-seed=$(SOURCE_DATE_EPOCH) -fdebug-prefix-map=$(CURDIR)=.

arch-userland-aarch64:
	@mkdir -p $(BUILD_DIR)/aarch64
	$(A64_CC) $(A64_CFLAGS) -fPIC -c src/os/lib/ldso/start_aarch64.S -o $(BUILD_DIR)/aarch64/start_ldso.o
	$(A64_CC) $(A64_CFLAGS) -fPIC -c src/os/lib/ldso/ldso.c -o $(BUILD_DIR)/aarch64/ldso.o
	$(A64_CC) $(A64_CFLAGS) -fPIC -shared -Wl,-soname,ld-yamos.so -Wl,-e,_dl_start_asm -Wl,-Bsymbolic -Wl,--build-id=none \
	  $(BUILD_DIR)/aarch64/start_ldso.o $(BUILD_DIR)/aarch64/ldso.o -o $(BUILD_DIR)/aarch64/ld-yamos.so
	$(A64_CC) $(A64_CFLAGS) -fPIC -c src/arch/common/arch_libc.c -o $(BUILD_DIR)/aarch64/arch_libc.o
	$(A64_CC) $(A64_CFLAGS) -fPIC -shared -Wl,-soname,libc.so -Wl,--build-id=none \
	  $(BUILD_DIR)/aarch64/arch_libc.o -o $(BUILD_DIR)/aarch64/libc.so
	$(A64_CC) $(A64_CFLAGS) -fPIC -ftls-model=initial-exec -c src/arch/common/arch_user_lib.c -o $(BUILD_DIR)/aarch64/arch_user_lib.o
	$(A64_CC) $(A64_CFLAGS) -fPIC -shared -Wl,-soname,libyamtest.so -Wl,--build-id=none \
	  $(BUILD_DIR)/aarch64/arch_user_lib.o -o $(BUILD_DIR)/aarch64/libyamtest.so
	$(A64_CC) $(A64_CFLAGS) -fPIE -c src/os/lib/ldso/crt1_aarch64.S -o $(BUILD_DIR)/aarch64/crt1.o
	$(A64_CC) $(A64_CFLAGS) -fPIE -ftls-model=local-exec -c src/arch/common/arch_dyn_test.c -o $(BUILD_DIR)/aarch64/arch_dyn_test.o
	$(A64_CC) $(A64_CFLAGS) -fPIE -pie -Wl,--dynamic-linker=/lib/ld-yamos.so -Wl,-e,_start -Wl,--build-id=none \
	  $(BUILD_DIR)/aarch64/crt1.o $(BUILD_DIR)/aarch64/arch_dyn_test.o \
	  -L$(BUILD_DIR)/aarch64 -lyamtest -lc -o $(BUILD_DIR)/aarch64/dyn-test.elf
	python3 scripts/build/arch_embed_blob.py --out $(BUILD_DIR)/aarch64/initrd_gen.h \
	  --entry /lib/ld-yamos.so=$(BUILD_DIR)/aarch64/ld-yamos.so \
	  --entry /lib/libc.so=$(BUILD_DIR)/aarch64/libc.so \
	  --entry /lib/libyamtest.so=$(BUILD_DIR)/aarch64/libyamtest.so \
	  --entry /bin/dyn-test=$(BUILD_DIR)/aarch64/dyn-test.elf

arch-userland-riscv64:
	@mkdir -p $(BUILD_DIR)/riscv64
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -c src/os/lib/ldso/start_riscv64.S -o $(BUILD_DIR)/riscv64/start_ldso.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -c src/os/lib/ldso/ldso.c -o $(BUILD_DIR)/riscv64/ldso.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -shared -Wl,-soname,ld-yamos.so -Wl,-e,_dl_start_asm -Wl,-Bsymbolic -Wl,--build-id=none \
	  $(BUILD_DIR)/riscv64/start_ldso.o $(BUILD_DIR)/riscv64/ldso.o -o $(BUILD_DIR)/riscv64/ld-yamos.so
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -c src/arch/common/arch_libc.c -o $(BUILD_DIR)/riscv64/arch_libc.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -shared -Wl,-soname,libc.so -Wl,--build-id=none \
	  $(BUILD_DIR)/riscv64/arch_libc.o -o $(BUILD_DIR)/riscv64/libc.so
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -ftls-model=initial-exec -c src/arch/common/arch_user_lib.c -o $(BUILD_DIR)/riscv64/arch_user_lib.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIC -shared -Wl,-soname,libyamtest.so -Wl,--build-id=none \
	  $(BUILD_DIR)/riscv64/arch_user_lib.o -o $(BUILD_DIR)/riscv64/libyamtest.so
	$(RV64_CC) $(RV64_CFLAGS) -fPIE -c src/os/lib/ldso/crt1_riscv64.S -o $(BUILD_DIR)/riscv64/crt1.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIE -ftls-model=local-exec -c src/arch/common/arch_dyn_test.c -o $(BUILD_DIR)/riscv64/arch_dyn_test.o
	$(RV64_CC) $(RV64_CFLAGS) -fPIE -pie -Wl,--dynamic-linker=/lib/ld-yamos.so -Wl,-e,_start -Wl,--build-id=none \
	  $(BUILD_DIR)/riscv64/crt1.o $(BUILD_DIR)/riscv64/arch_dyn_test.o \
	  -L$(BUILD_DIR)/riscv64 -lyamtest -lc -o $(BUILD_DIR)/riscv64/dyn-test.elf
	python3 scripts/build/arch_embed_blob.py --out $(BUILD_DIR)/riscv64/initrd_gen.h \
	  --entry /lib/ld-yamos.so=$(BUILD_DIR)/riscv64/ld-yamos.so \
	  --entry /lib/libc.so=$(BUILD_DIR)/riscv64/libc.so \
	  --entry /lib/libyamtest.so=$(BUILD_DIR)/riscv64/libyamtest.so \
	  --entry /bin/dyn-test=$(BUILD_DIR)/riscv64/dyn-test.elf

arch-aarch64: arch-userland-aarch64
	$(A64_CC) $(A64_CFLAGS) -c src/arch/aarch64/start.S -o $(BUILD_DIR)/aarch64/k_start.o
	$(A64_CC) $(A64_CFLAGS) -c src/arch/aarch64/vectors.S -o $(BUILD_DIR)/aarch64/k_vectors.o
	$(A64_CC) $(A64_CFLAGS) -Isrc/arch -Isrc/arch/common -I$(BUILD_DIR)/aarch64 -c src/arch/aarch64/arch_aarch64.c -o $(BUILD_DIR)/aarch64/k_main.o
	$(A64_CC) $(A64_CFLAGS) -nostartfiles -fno-pie -no-pie \
	  -Wl,--build-id=none -T src/arch/aarch64/linker.ld \
	  $(BUILD_DIR)/aarch64/k_start.o $(BUILD_DIR)/aarch64/k_vectors.o $(BUILD_DIR)/aarch64/k_main.o \
	  -o $(BUILD_DIR)/yamarch-aarch64.elf
	$(A64_OBJCOPY) -O binary $(BUILD_DIR)/yamarch-aarch64.elf $(BUILD_DIR)/yamarch-aarch64.img

arch-riscv64: arch-userland-riscv64
	$(RV64_CC) $(RV64_CFLAGS) -mcmodel=medany -c src/arch/riscv64/start.S -o $(BUILD_DIR)/riscv64/k_start.o
	$(RV64_CC) $(RV64_CFLAGS) -mcmodel=medany -c src/arch/riscv64/trap.S -o $(BUILD_DIR)/riscv64/k_trap.o
	$(RV64_CC) $(RV64_CFLAGS) -mcmodel=medany -Isrc/arch -Isrc/arch/common -I$(BUILD_DIR)/riscv64 -c src/arch/riscv64/arch_riscv64.c -o $(BUILD_DIR)/riscv64/k_main.o
	$(RV64_CC) $(RV64_CFLAGS) -nostartfiles -fno-pie -no-pie -mcmodel=medany \
	  -Wl,--build-id=none -T src/arch/riscv64/linker.ld \
	  $(BUILD_DIR)/riscv64/k_start.o $(BUILD_DIR)/riscv64/k_trap.o $(BUILD_DIR)/riscv64/k_main.o \
	  -o $(BUILD_DIR)/yamarch-riscv64.elf

multiarch-release: arch-aarch64 arch-riscv64
	python3 scripts/release/build_cloud_images.py --arch all --out-dir $(BUILD_DIR)/cloud-multiarch
	python3 scripts/release/generate_sbom.py --out-dir $(BUILD_DIR)/sbom

# Arch HAL boundary + AArch64 / RISC-V 64 QEMU virt parity gate
verify-arch:
	@echo "[VERIFY] Running multi-arch parity gate (x86_64 HAL + AArch64 + RISC-V 64 QEMU virt + reproducibility + signed release)"
	@python3 scripts/probes/boot/multiarch_smoke_probe.py

# Cloud / Installer / Soak / HCL / Multi-Arch composite gate
verify-cloud-gate: verify-installer verify-cloud-publish verify-soak verify-hcl verify-arch
	@echo "[CLOUD-GATE] RESULT: PASS installer + cloud-publish + soak + hcl + arch"

verify-lts: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running LTS Cloud Certification, Cloud Images, NO_HZ/kvm-clock/virtio-rng, Chaos/Fuzz/Soak, Reproducibility & SBOM Gate"
	@python3 scripts/probes/network/lts_certification_probe.py $(KERNEL_ISO) $(DISK_IMG)

verify-posix: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running POSIX & Linux Compatibility Conformance (PTY/job-control, inotify+epoll, pidfd+posix_spawn, dlopen, system/popen, Linux ABI smoke)"
	@python3 scripts/probes/boot/posix_conformance_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-service-dag: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running PID-1 & yamd DAG topological ordering + cycle-rejection probe"
	@python3 scripts/probes/boot/service_dag_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-nts: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running RFC 8915 NTS-KE + RFC 5297 AES-SIV-CMAC-256 authenticated time sync probe"
	@python3 scripts/probes/security/nts_time_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-signing-production:
	@echo "[VERIFY] Verifying fail-closed production signing policy (rejects ephemeral keys, accepts external KMS)"
	@python3 scripts/signing/ensure_signing_keys.py --self-test-production

check-contracts:
	@python3 tools/ci/check_kernel_contracts.py

# Secret scan: fail if any tracked file contains private signing material.
check-secrets:
	@python3 tools/ci/scan_secrets.py --json

# Vendor lock: third_party vendor trees must match the checked-in SHA-256 lockfile.
check-vendor-lock:
	@python3 tools/ci/verify_vendor_lock.py

# Static analysis: GCC -fanalyzer path-sensitive check + inline-asm audit.
# Both tools write structured reports (build/report-analyze.json,
# build/report-inline-asm.json) consumed by tools/ci/run_gates.py.
analyze:
	@python3 tools/ci/check_static_analysis.py
	@python3 tools/ci/check_inline_asm.py

# Multi-cell QEMU hardware matrix (BIOS/UEFI, SMP 1/2/4/8, 384M/2G,
# virtio-blk/virtio-scsi/nvme x virtio-net/e1000).
verify-matrix: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running QEMU Hardware Matrix (BIOS/UEFI, SMP 1/2/4/8, 384M/2G, Block/NIC combinations)"
	@python3 scripts/probes/boot/hardware_matrix_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Corpus-backed in-guest fuzz harnesses (paths/symlinks, YamFS blocks,
# TCP options/SACK, DNS/DHCP packets, YamFilter rules) + syscall/network storm.
verify-fuzz: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Corpus Fuzz Gate (/bin/yam-fuzz)"
	@python3 scripts/probes/security/fuzz_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Strict wrapper over every verify-* / analyze / vendor / SBOM / repro gate.
verify-all:
	@python3 tools/ci/run_gates.py

# Bounded serial-log verification for development/CI. Strict exit propagation
# (zero || true masking) with JSON + JUnit XML output in build/.
verify-log: check-contracts $(KERNEL_ISO) $(DISK_IMG)
	@python3 scripts/probes/boot/boot_log_probe.py --nic $(NIC) --iso $(KERNEL_ISO) --disk $(DISK_IMG) --log build/verify.log

# Web Admin Dashboard (/admin + /api/admin/*) verification gate (SMAP active).
.PHONY: verify-admin verify-orchestrator verify-bindings verify-ui-shell verify-apps-db verify-lifecycle verify-migration
verify-admin: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Web Admin Dashboard Gate (/admin + /api/admin/*)"
	@python3 scripts/probes/platform/admin_dashboard_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Lifecycle orchestrator gate (yamstackd plan/jobs, saga rollback,
# crash-mid-cascade resume, reconciler).
verify-orchestrator: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Lifecycle Orchestrator Gate (plan/jobs, saga rollback, crash resume, reconciler)"
	@python3 scripts/probes/platform/orchestrator_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Bindings policy gate (cert/SNI lifecycle, firewall owner registry,
# network safe-apply auto-revert, exposure publish/unpublish, elevation tokens).
verify-bindings: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Bindings Policy Gate (cert/SNI, fw owners, net safe-apply, exposure, elevation)"
	@python3 scripts/probes/platform/bindings_policy_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

verify-ui-shell: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Unified UI Shell Gate (impact modal, palette/deep links, unified units, plan-gated actions)"
	@python3 scripts/probes/platform/unified_ui_shell_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Apps & YamDB Studio gate (Site Workspace, wizard, YamDB Studio, per-DB
# backups/restore, SQL impact guard, recovery bin, shared/external rules).
verify-apps-db: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Spid3rWeb Apps & YamDB Studio Gate (isolation, per-DB restore, SQL guard, recovery)"
	@python3 scripts/probes/platform/apps_db_studio_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Cross-entity lifecycle gate (Update Center site bindings + DB
# rollback, exposure guards, Docker/PVE linking, unified URN logs, console).
verify-lifecycle: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Cross-Entity Lifecycle Gate (updates, exposure, docker/yampods, pve deps, unified logs, console)"
	@python3 scripts/probes/platform/lifecycle_integrations_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Legacy migration, isolation, orphan center, recovery archive,
# pagination, concurrency and hard-poweroff crash convergence gate.
verify-migration: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running Legacy Migration, Adoption & Drift Self-Healing Gate"
	@python3 scripts/probes/platform/migration_resilience_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# Native YamGit & Outbound YamSSH verification targets (zero Linux compat)
.PHONY: verify-yamgit-unit verify-yamssh-client verify-yamgit
verify-yamgit-unit:
	@echo "[VERIFY] Running native YamGit/YamSSH host C11 unit & upstream git interop tests"
	@python3 scripts/host/yamgit_unit_test.py

verify-yamssh-client: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running live QEMU outbound YamSSH client end-to-end gate"
	@python3 scripts/probes/platform/yamgit_ssh_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --mode ssh

verify-yamgit: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running live QEMU native YamGit (SSH + HTTPS clone/commit/push/pull) gate"
	@python3 scripts/probes/platform/yamgit_ssh_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG) --mode all

# Native OS Developer Tools & Policy Control Verification
.PHONY: verify-devtools-unit verify-devtools
verify-devtools-unit:
	@echo "[VERIFY] Running native devtools host C11 unit & GNU/TLS/SFTP/SCP interop tests"
	@python3 scripts/host/devtools_unit_test.py

verify-devtools: $(KERNEL_ISO) $(DISK_IMG)
	@echo "[VERIFY] Running live QEMU devtools + /admin/features ON/OFF policy gate"
	@python3 scripts/probes/platform/devtools_probe.py --iso $(KERNEL_ISO) --disk $(DISK_IMG)

# ============================================================================
#  Setup (install dependencies on Debian/Ubuntu/WSL)
# ============================================================================

setup:
	@echo "[SETUP] Installing build dependencies..."
	sudo apt update
	sudo apt install -y nasm gcc make xorriso mtools dosfstools qemu-system-x86 ovmf swtpm tpm2-tools openssl python3 python3-cryptography curl git xxd
	@if ! command -v virt-fw-vars >/dev/null 2>&1; then \
		echo "[SETUP] Installing virt-firmware (OVMF Secure Boot vars enrollment)..."; \
		sudo apt install -y virt-firmware || pip3 install --break-system-packages --no-cache-dir virt-firmware || pip3 install --user virt-firmware; \
	fi
	@if [ ! -d "limine-git" ]; then \
		echo "[SETUP] Cloning and building Limine bootloader..."; \
		git clone https://github.com/limine-bootloader/limine.git limine-git --branch=v8.x-binary --depth=1; \
		make -C limine-git; \
	fi
	@if [ ! -f "$(FATFS_SRC_DIR)/ff.c" ]; then \
		echo "[SETUP] Fetching FatFs R0.16 w/patch 2 (pinned)..."; \
		mkdir -p $(FATFS_SRC_DIR); \
		for f in $(FATFS_FILES); do \
			curl -sSL --fail "$(FATFS_BASE)/$$f" -o "$(FATFS_SRC_DIR)/$$f" \
				|| { echo "[SETUP] failed to fetch FatFs $$f"; rm -f "$(FATFS_SRC_DIR)/$$f"; exit 1; }; \
		done; \
		echo "[SETUP] FatFs ready in $(FATFS_SRC_DIR) (vendor ffconf.h/diskio.c intentionally absent)"; \
	fi
	@if [ ! -d "third_party/mbedtls/library" ]; then \
		echo "[SETUP] third_party/mbedtls is missing - see README 'Building' for the mbedTLS v3.6.2 checkout + build commands"; \
	fi
	@echo "[SETUP] Done! Run 'make iso' to build."

clean:
	rm -rf $(BUILD_DIR)
	@echo "[CLEAN] Done."

# ---- Header dependency files (-MMD) ----------------------------------------
# Without these, editing a struct in a header leaves every .o that includes it
# stale, and a layout change surfaces at RUNTIME as a wild indirect call: adding
# a field ahead of `send` in net_interface_t made ip_send() jump to the address
# of the string "e1000" and page-fault in .rodata. Silent, and it reads like a
# driver bug. Keep this include at the END of the file â€” an earlier position
# lets a .d rule become the default goal. -MP stops a deleted header from
# breaking the build.
-include $(C_OBJS:.o=.d)
