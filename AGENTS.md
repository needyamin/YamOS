# YamOS — Strict Agent Rules & Spid3r Synchronization Policy

This repository (`YamOS`, `c:\Users\needyamin\OneDrive\Desktop\YamOS`) tightly integrates with the **Spid3r** programming language toolchain (`C:\Users\needyamin\OneDrive\Desktop\spid3r`).

## 0. Spid3r Independence Boundary (STRICT — Permanent Owner Rule)

**Spid3r (`C:\Users\needyamin\OneDrive\Desktop\spid3r`) is an independent, general-purpose programming language** (Python / Java / Go / PHP model).

- **Do NOT add new YamOS-only `yam_pal_*` bindings, syscall shims, or OS-specific builtins to `spid3r` core.** `YamOS/stdlib/yamos.matrix` is the single canonical home of `import "yamos";` and all `yam_pal_*` declarations (resolved automatically from `./stdlib/yamos.matrix` by Stage 0 and Stage 1; see `spid3r/.agents/rules/core-language-independence.md`).
- Only edit `spid3r` for genuine compiler/target bugs (`x86_64-unknown-yamos`, `--profile=kernel`, `SEC-B`, `jit-x86`) or general-purpose language/stdlib features that pass the test: *"Would Python, Java, Go, or PHP put this in the core language for all platforms?"* Otherwise STOP and ask the owner first.

## 1. Mandatory Spid3r Synchronization Rule (NON-NEGOTIABLE)

Whenever you create, edit, move, or depend on any file inside `C:\Users\needyamin\OneDrive\Desktop\spid3r` from a YamOS task (for example compiler targets, runtime PAL hooks, stdlib bindings, diagnostics, JIT backends, selfhost modules, or `Cargo.toml` features), you MUST complete all four synchronization steps in the **same task**:

1. **Update Spid3r's bug ledger (`C:\Users\needyamin\OneDrive\Desktop\spid3r\bug.html`)**:
   - **STANDING USER RULE:** Whenever any issue, bug, crash, miscompilation, stdlib defect, or unexpected behavior in the **Spid3r** programming language is found during YamOS or Spid3r tests, ALWAYS create/update `C:\Users\needyamin\OneDrive\Desktop\spid3r\bug.html` with reproduction steps, root cause, affected files/symbols, and verification status (even if the user does not explicitly mention `bug.html` in future prompts).
2. **Update Spid3r's protection ledger (`ALWAYS`)**:
   - Update `C:\Users\needyamin\OneDrive\Desktop\spid3r\AGENTS.md` (§0.3 counts, §0.4 YamOS protected integration surface, §3 unsafe allowlist if touched).
   - Update `C:\Users\needyamin\OneDrive\Desktop\spid3r\.agents\rules\yamos-protected-surface.md` so every added/modified file, symbol, Cargo feature, CLI flag, env var, and exit code is explicitly marked **NEVER REMOVE OR BREAK**.
2. **Keep Spid3r CI invariants green**:
   - Keep every `unsafe` block inside `tools/ci/check_unsafe_safety.py`'s allowlist with a valid `// SAFETY:` comment, and keep `node tools/docs/verify_doc_claims.js` and `cargo check --no-default-features --all-targets` passing.
3. **No extra root HTML trackers (`spid3r/AGENTS.md §1`)**:
   - Do **NOT** create or reference `spid3r/master_plan.html` — keep all YamOS compatibility contracts in `C:\Users\needyamin\OneDrive\Desktop\spid3r\AGENTS.md` (§0.4) and `C:\Users\needyamin\OneDrive\Desktop\spid3r\.agents\rules\yamos-protected-surface.md` only.
4. **Verify before finishing**:
   - Run `python tools/ci/check_unsafe_safety.py`, `cargo check --no-default-features --all-targets`, `cargo test --no-default-features --features jit-x86 --lib vm::jit_x86_64`, `cargo test --features native --test freestanding_cross`, and `cargo test --features native --test ffi` in `C:\Users\needyamin\OneDrive\Desktop\spid3r`.

## 2. YamOS Engineering & Verification Invariants

- **Strict no-fake-banners rule:** Never mask failing commands (`|| true`) or claim a test/gate passed without actually running it after the final code edit.
- **Ring-0 purity:** Keep kernel code pure integer (`-mno-sse -mno-sse2 -mno-80387 -mno-mmx -mno-red-zone -mcmodel=kernel`) and warning-free under `-Wall -Wextra -Werror -DYAM_LOCKDEP`.
- **Single-purpose edits:** Do not auto-commit or push unless the user explicitly asks.

## 3. Local Docker / QEMU Testing Defaults (Permanent Owner Rule)

- Whenever launching a local Docker/QEMU test instance (`yamos-live`) for YamOS, always pre-seed `/etc/yamos/test-seed` on the local runtime FAT32 disk (`build/yamos-live.disk`) with `root=root` so `http://localhost:8080/admin/` and `ssh -p 2222 root@127.0.0.1` immediately accept username `root` and password `root`.
- Keep default passwords disabled in the production ISO / `src/os/apps/authd.matrix` and never commit `build/yamos-live.disk` or any seed file to git.
- Standard host port mapping for `yamos-live`: `8080->80` (Admin Dashboard), `8081->8080` (YamWeb), `2222->22` (YamSSH), `5432->5432`, `6379->6379`.

## 4. Professional Evergreen Naming Policy (Permanent)

- **No roadmap or phase labels in the codebase:** Never name files, directories, binaries, `Makefile` targets, CI gates, or source comments after temporary plan numbering (e.g., `phase0`, `p1_`, `p9-`, `Phase 4`, `N2`, `t1`). Use durable, domain-based names (`test_smp.c`, `yam_pal_web.c`, `verify-smp`, `verify-ui-shell`).
- **No imaginary deployment/scenario branding:** Do not embed fictional or scenario-specific wording (e.g., `national`, `nationwide`, `country-wide`, `ministry`, `citizen`, `sovereign`, mock city names like `dhaka`/`ctg`/`khulna`, or `gov.local`) in code, configs, templates, UI copy, or documentation. Use neutral, timeless engineering terminology (`org`, `tenant`, `region-a`/`region-b`, `node-{i}`, `corp.local`, `enterprise`, `production`, `soc`/`noc`).
- Keep standard IANA timezone database entries (e.g., `Asia/Dhaka` alongside `Europe/London`, `America/New_York`) intact.

