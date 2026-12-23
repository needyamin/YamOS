# Boot and CPU

## What Limine hands over

Limine loads the kernel ELF at its link address, enters long mode with paging
already enabled, and passes a set of `limine_*_request` structures declared in
`src/include/limine.h`. The kernel uses four responses:

| Response | Used for |
| --- | --- |
| `limine_base_revision` | Protocol check; a mismatch halts |
| `limine_framebuffer_request` | Linear framebuffer for the console mirror |
| `limine_hhdm_request` | The offset that maps all physical memory into the kernel |
| `limine_memmap_request` | The physical page map the PMM is built from |
| `limine_rsdp_request` | ACPI root pointer (may be absent) |
| `limine_smp_request` | AP bring-up |

The HHDM offset is not optional: `vmm_init()` panics without it, because every
physical address the kernel touches (page tables, MMIO, DMA buffers) is reached
through `phys + hhdm_offset`.

## CPU bring-up

`gdt_init(0)` installs the kernel GDT and reloads segment registers;
`idt_init()` installs the 256-entry IDT; `cpuid_init()` records feature flags;
`tsc_init()` calibrates the TSC against the PIT reference; `security_init()`
sets up what little hardening exists.

### Interrupts: IO-APIC routing and the override table

`main()` routes the legacy IRQs with `ioapic_set_isa_irq(1, 33, 0)` (keyboard)
and `ioapic_set_isa_irq(12, 44, 0)` (mouse). **Use the `_isa_` form.** The plain
`ioapic_set_irq()` takes a *pin number*, and on a PC the pin is not the IRQ
number: the MADT's Interrupt Source Override entries say ISA IRQ0 lives on
**GSI 2**, because the 8259 cascade occupies the low pins. Programming the
literal pin produces an entry that reads back perfectly and never fires — that
mistake is what `docs/known-issues.md` used to record as "IO-APIC delivery does
not work".

`ioapic_set_isa_irq()` resolves the override, takes polarity and trigger from
the same entry, and logs when the mapping is not the identity:

```
[IOAPIC] ISA IRQ0 -> GSI 2 vec 0x22 edge active-high
```

`irq` in the shell dumps the whole table, the LAPIC's TPR/SVR/ISR/IRR and the
override list. `irq test` arms the PIT, waits 100 ms and reports deliveries —
measured on the resolved GSI, so it cannot repeat the old mistake.

Two things that remain true:

- **Timekeeping is the LAPIC timer on vector `0x20`**, not the PIT. IRQ0 is
  routable now but nothing arms it; one tick source is easier to reason about.
- **`pit_uptime_ms()` advances in 10 ms steps**, so `ping` always reports
  `<1ms`. That is a property of the clock source, not of the network: use it for
  reachability, not latency.

## Syscall entry

`syscall_init()` programs the `IA32_STAR`, `IA32_LSTAR` and `IA32_FMASK` MSRs so
`SYSCALL` lands in `syscall_entry` (`src/arch/x86_64/syscall.asm`), which switches to
the kernel stack from the per-CPU area and calls the dispatcher in
`src/cpu/syscall.c`.

The dispatcher is a single `switch` with **77** `SYS_*` cases. User pointers are
copied in and out through `SYSCALL_RETURN` helpers rather than dereferenced
directly, because the kernel cannot safely fault on a bad user address.

## Per-CPU state

`percpu_init(cpu_id, lapic_id)` sets up a per-CPU block reachable through GS.
It holds the current task pointer, the tick counter, the idle state and the
syscall kernel stack pointer. `this_cpu()` is the accessor — most kernel code
that looks like it touches a global actually touches this.

## Files

| File | Role |
| --- | --- |
| `src/arch/x86_64/gdt.c` | Segment descriptors, TSS |
| `src/arch/x86_64/idt.c` | IDT, exception handlers, `isr_dispatch()` |
| `src/arch/x86_64/isr.asm` | Stub table for vectors 0–255 |
| `src/arch/x86_64/apic.c` | LAPIC (timer, IPI, EOI) and IO-APIC programming |
| `src/arch/x86_64/smp.c` | AP trampoline and bring-up |
| `src/cpu/syscall.c` / `.asm` | Syscall entry and dispatch |
| `src/arch/x86_64/tsc.c` | TSC calibration and reads |
| `src/arch/x86_64/cpuid.c` | Feature detection (RDRAND, etc.) |

**RDRAND is absent on QEMU's default `qemu64` CPU model.** Anything using it must
guard on `cfg_cpu_has_rdrand` or take an Invalid Opcode (#6) panic.
