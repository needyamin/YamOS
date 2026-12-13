---
description: Standing rule requiring any YamOS edits touching C:\Users\needyamin\OneDrive\Desktop\spid3r to update Spid3r protection rules, master_plan.html, and verification gates in the same task.
---

# YamOS -> Spid3r Cross-Repo Protection & Sync Rule

Whenever a YamOS change adds, modifies, or relies on files in `C:\Users\needyamin\OneDrive\Desktop\spid3r`:

1. Record all added/modified `spid3r` files, public symbols, Cargo features, CLI flags, environment variables, and exit codes in:
   - `C:\Users\needyamin\OneDrive\Desktop\spid3r\AGENTS.md` (§0.4 & §3)
   - `C:\Users\needyamin\OneDrive\Desktop\spid3r\.agents\rules\yamos-protected-surface.md`
2. Ensure `C:\Users\needyamin\OneDrive\Desktop\spid3r\tools\ci\check_unsafe_safety.py` (with `// SAFETY:` comments on every `unsafe` block) and `node tools/docs/verify_doc_claims.js` pass with exit code `0`.
3. Update `C:\Users\needyamin\OneDrive\Desktop\spid3r\master_plan.html` so future Spid3r optimization/JIT/AOT phases explicitly preserve the updated YamOS contract.
4. Run `cargo check --no-default-features --all-targets`, `cargo test --no-default-features --features jit-x86 --lib vm::jit_x86_64`, `cargo test --features native --test freestanding_cross`, and `cargo test --features native --test ffi` inside `C:\Users\needyamin\OneDrive\Desktop\spid3r` before completing the task.
