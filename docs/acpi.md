# ACPI

ACPI supplies three things this kernel actually uses: the interrupt topology
(which it gets wrong — see [boot-and-cpu.md](boot-and-cpu.md)), the HPET base
address, and the FADT fields needed to power the machine off.

## Table walk

`acpi_init(rsdp, hhdm_offset)` starts at the RSDP from Limine, validates the
checksum, and follows XSDT (64-bit, preferred) or RSDT (32-bit fallback) to
find `FACP` — the FADT — and `APIC` / `HPET`.

`acpi_info_t` (in `src/arch/x86_64/acpi.h`) records what was found:

```c
u32  rsdt_addr;      bool has_fadt;
u32  pm1a_cnt_blk;   /* PM1a_CNT_BLK  */
u32  pm1b_cnt_blk;   /* PM1b_CNT_BLK  */
u8   pm1_cnt_len;    /* PM1a_CNT_LEN  */
u32  lapic_addr;     u32 ioapic_count;   u32 hpet_addr;
u32  cpu_count;
```

## S5 poweroff

`shutdown` in the shell tries ACPI S5 before falling back to a halt:

```c
if (ac->has_fadt && ac->pm1a_cnt_blk) {
    cli();
    acpi_poweroff();
    sti();
    kprintf_color(C_WARN, "  [ACPI] PM1 control did not power off\n");
}
```

`acpi_poweroff()` writes `(SLP_TYPa << 10) | (1 << 13)` to the PM1 control
block, trying `SLP_TYPa` 0 then 5, on PM1a and then PM1b, and waits for the write
to take effect.

### The FADT offsets are load-bearing

The FADT is parsed by **byte offset**, and the wrong offsets do not fail loudly —
they read a plausible-looking garbage block:

| Field | Offset |
| --- | --- |
| `PM1a_EVT_BLK` | 56 |
| `PM1b_EVT_BLK` | 60 |
| `PM1a_CNT_BLK` | **64** |
| `PM1b_CNT_BLK` | **68** |
| `PM1a_EVT_LEN` | 88 |
| `PM1a_CNT_LEN` | **89** |

An earlier version used 56/60/81 and read `PM1a_CNT_BLK = 0x600` with
`len = 175`. Both values look like real hardware. The write went to the wrong
port and S5 silently did nothing, with no error anywhere. The correct read on
QEMU is `PM1a_CNT_BLK = 0x604`, `len = 2`.

## Proving it

`shutdown` under `qemu -no-shutdown` cannot be distinguished from a hang: the
guest stops executing either way and QEMU keeps running. So
`scripts/shutdown_probe.py` boots **without** `-no-shutdown` and asserts that
QEMU's *process* exits:

```
[shutdown_probe] ACPI lines seen:
   [ACPI] FADT PM1a_CNT=0x604 PM1b_CNT=0x0 len=2 (S5 via PM1 control)
   [ACPI] S5 via PM1a_CNT_BLK=0x604 (len=2)
[shutdown_probe] PASS: QEMU exited (rc=0) after S5
```

That is the only honest test of a poweroff.

## Not done

- No ACPICA. The FADT is parsed by hand and that is sufficient for S5; adopting
  ACPICA would bring an interpreter this kernel has no AML consumer for.
- No `_S5` object evaluation — the sleep type is hardcoded to the two values
  QEMU accepts, not read from the DSDT.
- No thermal, battery, or power-button handling.
