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

### Interrupts: the one thing that is broken

The kernel programs the IO-APIC redirection table — `ioapic_set_irq(1, 33, 0)`
for the keyboard, `ioapic_set_irq(12, 44, 0)` for the mouse — and the entries
read back correctly (unmasked, vector 33, destination LAPIC 0). **Neither IRQ0
nor IRQ1 is ever delivered.** The PIT counter advances, so the hardware is
running; the interrupt simply never arrives.

Two consequences, both load-bearing:

- **Timekeeping is the LAPIC timer on vector `0x20`**, not the PIT. IRQ0 is
  decorative. `PIT_IRQ_VECTOR` no longer exists; do not re-add an IRQ0 route
  and assume it ticks.
- **Console input is COM1 only.** `keyboard_init()` still registers for IRQ1 and
  is decorative. QEMU's `sendkey` does nothing. Automated tests drive the
  console over the serial port for this reason.

Because `pit_uptime_ms()` advances in 10 ms steps, a slirp round trip is below
the resolution of the clock: `ping` always reports `<1ms`. Use it for
reachability, not latency.

### SMP

`smp_init()` starts the application processors from the Limine SMP response.
Scheduling decisions are per-CPU; there is no cross-CPU load balancing.

## Syscall entry

`syscall_init()` programs the `IA32_STAR`, `IA32_LSTAR` and `IA32_FMASK` MSRs so
`SYSCALL` lands in `syscall_entry` (`src/cpu/syscall.asm`), which switches to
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
| `src/cpu/gdt.c` | Segment descriptors, TSS |
| `src/cpu/idt.c` | IDT, exception handlers, `isr_dispatch()` |
| `src/cpu/isr.asm` | Stub table for vectors 0–255 |
| `src/cpu/apic.c` | LAPIC (timer, IPI, EOI) and IO-APIC programming |
| `src/cpu/smp.c` | AP trampoline and bring-up |
| `src/cpu/syscall.c` / `.asm` | Syscall entry and dispatch |
| `src/cpu/tsc.c` | TSC calibration and reads |
| `src/cpu/cpuid.c` | Feature detection (RDRAND, etc.) |

**RDRAND is absent on QEMU's default `qemu64` CPU model.** Anything using it must
guard on `cfg_cpu_has_rdrand` or take an Invalid Opcode (#6) panic.
