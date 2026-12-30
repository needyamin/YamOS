# Shell and Console

The kernel REPL is the primary interface. PID 1 writes the banner on VTTY 0 and
then enters `shell_start()`, which never returns.

## Two consoles, one session

- **VTTY 0** — the framebuffer text console, what you see in a QEMU window.
- **COM1** — the serial mirror. `kprintf`/`kprintf_color` write to **both**, so
  the serial log is a complete record of what the screen showed.

Input is multiplexed by `console_get_char()` over PS/2 and COM1. It must stay
**non-blocking**: `keyboard_get_char()` blocks in `sti; hlt`, which hides serial
input and starves every other task. The idle path is
`sched_yield(); sti; hlt`.

COM1 and PS/2 both work. IRQ1 is routed correctly (see
[boot-and-cpu.md](boot-and-cpu.md#interrupts-io-apic-routing-and-the-override-table)),
and `make verify-irq` proves it by typing through QEMU's monitor.

Automated tests still drive the console over the serial port, because that is
what they can read back deterministically. `scripts/probes/boot/keyboard_irq_probe.py` is the one
exception: it exists precisely to exercise the keyboard path, so it uses
`sendkey` and checks the serial transcript for the echoed command.

## Session state

The shell holds `g_sh_user`, `g_sh_hostname`, `g_sh_logged_in`, `g_sh_admin`,
`g_sh_uid`, `g_sh_gid`. Identity comes from `/etc/yamos/passwd` through
`yam_account_lookup()`; `sh_set_identity()` also `chdir`s into the account's
home directory. See [services.md](services.md) for the account store.

`~` and `~/x` expand through `sh_expand_home()`.

## Command reference

### Subsystems
| Command | Does |
| --- | --- |
| `ipc` | IPC status |
| `fs` | VFS mount overview |
| `mem` | Memory zones and counters |
| `cpu` | CPU features and topology |
| `pci`, `lspci` | PCI inventory |
| `graph` | Dump the YamGraph topology |
| `sched` | Task lifetime and cleanup counters |
| `top` | Task list |
| `dmesg`, `dmesg -c` | Kernel log ring, optionally cleared |
| `mounts` | Mounted filesystems and backing devices |

### Network
| Command | Does |
| --- | --- |
| `ip link` | Link state, MAC, carrier |
| `ip addr` | Addresses (aliases: `ifconfig`, `net`) |
| `ip addr set 10.0.2.15/24` | Static address, persisted to `/etc/yamos/net.conf` |
| `ip addr dhcp` | Switch back to DHCP, then `service restart dhcpd` |
| `ip route`, `ip route set default via <gw>` | Routing table |
| `ping <host\|ip> [count]` | ICMP echo |
| `netstat` | Live TCP/UDP sockets, listeners marked |

### Files
| Command | Does |
| --- | --- |
| `ls [path]` | List a directory |
| `cat FILE` | Print a file |
| `cd [path]`, `pwd` | Change / print directory |
| `mkdir DIR` | Create a directory |
| `touch FILE` | Create an empty file |
| `write FILE TEXT` | Write text into a file |
| `rm FILE` | Delete a file |

### Session, users, host
| Command | Does |
| --- | --- |
| `login [user]` | Log in (prompts for password) |
| `logout`, `exit` | End the session |
| `setup <computer> <user> <password>` | First-boot configuration, exactly 3 fields |
| `whoami` | Current console user |
| `useradd <name> [password]` | Create a user and its home |
| `passwd [user]` | Change a password |
| `userdel <name>` | Delete a user |
| `su [user]` | Switch user |
| `hostname [name]` | Show or set the machine name |

### Services, processes, packages
| Command | Does |
| --- | --- |
| `service list` | Name / state / autostart / policy |
| `service status\|start\|stop\|restart <name>` | Control one service |
| `run PROG` | Spawn an ELF, e.g. `run /bin/hello` |
| `ypkg ...` | See [ypkg.md](ypkg.md) |

### Control
| Command | Does |
| --- | --- |
| `reboot` | Restart |
| `shutdown` | ACPI S5 poweroff — see [acpi.md](acpi.md) |
| `echo TEXT` | Print text |
| `clear` | Clear the screen |
| `debug on\|off\|status` | Debug logging |
| `help` | The full index |
| `uname`, `version`, `uptime`, `date` | System identity and time |

Anything that is not a builtin is resolved as an ELF against
`/bin`, `/usr/local/bin`, `/opt/yamos/apps`, `/opt/yamos/packages`,
`/home/root/bin` and run in the foreground.

## Implementation notes

- Command dispatch is a chain of `strcmp`/`strncmp` in `shell_start()`. Commands
  taking arguments match on a **prefix with a trailing space** (`strncmp(cmd,
  "cat ", 4)`), which is why a bare `cat` with no argument is not the same code
  path as `cat file`.
- **`kprintf` has no precision specifier.** `%.8s` prints the literal `%.8s`.
  Supported: `%d %u %x %X %s %c %p`, width (`%6lu`, `%06x`) and `-` for left
  alignment. No float.
- Column padding is done by hand with `sh_pad(len, width)`. Derive the pad length
  from `strlen()`, never from a hardcoded header width — a hardcoded width is
  what misaligned `netstat` once.
- A non-builtin command is exec'd via `elf_spawn_resolved_argv_envp()` and then
  `sched_waitpid()`, so it runs synchronously and its output lands before the
  next prompt.

## Files

| File | Role |
| --- | --- |
| `src/kernel/shell.c` | REPL, dispatch, every command |
| `src/kernel/shell.h` | Session state accessors |
| `src/os/dev/vtty.c` | Virtual terminals |
| `src/drivers/serial/serial.c` | COM1 |
| `src/drivers/input/keyboard.c` | PS/2 (decorative — IRQ1 never arrives) |

## Web Console API & yamstackctl (Phase N6)

`POST /api/admin/exec` keeps the legacy synchronous `{cmd}` contract and adds:

- `cwd`: per-session working directory (also `pwd` / `cd <path>` built-ins, relative
  `ls`/`cat`).
- `context_site`: host or URN; switches cwd to the site doc root and passes the site env
  file to the child process without printing secrets.
- `read_only:true`: rejects mutating commands with `403 read_only_denied`.
- `async:true`: spawns the child into a per-job output file and returns `{job_id}`;
  `GET /api/admin/jobs?job_id=job-exec-…&offset=N` streams incremental output (`chunk`,
  `next_offset`, `eof`, `state`, `exit_code`). `sleep N` runs as a timer-backed async job.

`GET /api/admin/fs/complete?path=<prefix>` returns path completions for Tab.

`/bin/yamstackctl` provides CLI parity with the admin UI and Impact Modal by speaking the
same AF_UNIX JSON protocol to `/run/yamos/stackd.sock`:

```
yamstackctl graph status [--json]
yamstackctl graph orphans [--json]
yamstackctl plan <action> <target> [--json] [--option k=v]
yamstackctl job run <action> <target> --yes [--option k=v] [--json]
yamstackctl job list [--json]
yamstackctl job status <job-id> [--json]
yamstackctl reconcile now [--json]
yamstackctl recovery list|restore <urn> --yes [--json]
```

`plan` calls the same `build_plan` in `yamstackd` so `plan_hash` is byte-identical for the
same `graph_rev`; `job run` uses the durable job queue and audits `actor=cli:<uid>`.
See `docs/linked-lifecycle.md` for the full N6 surface.
