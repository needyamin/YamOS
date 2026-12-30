# YamOS branding & accessibility assets

`assets/branding/` is the shared source of truth for first-run surfaces:

| File | Purpose |
| --- | --- |
| `tokens.css` | Colour, spacing, typography, focus-ring and design-system (`--ds-*`) tokens shared by the `/admin` dashboard and docs. `admin_ui.html` is self-contained and embeds the same declarations; `scripts/probes/platform/admin_dashboard_probe.py` checks parity. |

## Accessibility contract (Phase 3, first-run UX)

- **Focus states:** every interactive control shows a visible `:focus-visible`
  ring (`--focus-ring`). The ring is never removed for keyboard users.
- **Keyboard-only:** the installer TUI (`yaminstall --tui`) and the `/admin`
  onboarding wizard are fully operable from the keyboard — arrow keys, Tab,
  Enter, Esc, Backspace and Space. No pointer input is required.
- **Reduced motion:** `@media (prefers-reduced-motion: reduce)` disables
  animations and transitions in the admin dashboard.
- **80×24 legibility:** the installer TUI renders every screen within 80
  columns and 24 rows using ASCII only, and states are never colour-only
  (labels/badges accompany colour).
- **Default-off safety:** first-run opt-ins (Spid3rWeb, remote tunnel,
  Docker/Proxmox walkthrough) write configuration only. No new listener or
  service is started until the corresponding Phase 4/5 daemon is explicitly
  enabled by an administrator.

## Design system (Phase 6)

The dashboard uses shared `--ds-*` tokens (`--ds-card-bg`, `--ds-card-border`,
`--ds-table-head`, `--ds-table-hover`, `--ds-form-bg`, `--ds-form-border`,
`--ds-radius`, `--ds-qr-bg`, …) and shared component classes (`.ds-card`,
`.ds-table`, `.ds-form`, `.ds-grid`, `.ds-kv`, `.ds-toolbar`, `.ds-log`) across
the Update Center, Remote Access, Docker and Proxmox pages. Both themes
(`data-theme="dark"` / `"light"`) derive contrast from the same tokens; grids
collapse to a single column at `max-width:1023px` (tablet); the page loads no
external CDN scripts, fonts or stylesheets.
