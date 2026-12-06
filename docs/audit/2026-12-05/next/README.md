# The work that has not been done

Everything here was written on 2026-12-05/06 for agents that never ran, because the work moved to
another build machine. `docs/notes/CONTINUATION.md` gives the order; this file says what each
piece is and what to adapt.

| File | What it is |
|---|---|
| `review-round1-followups.md` | Brief: what the security review of the first round asks for: three medium findings that are side effects of its fixes (the pairing budget drained unseen, an unattended attempt without its outcome line, a log file without a byte cap), and seven lows. **Take this first.** |
| `round2-r2-windows.md` | Brief: the Windows start-up message box, Remote Desktop detection, the panic key's second path, the indicator's corners. |
| `round2-r2-host-cli.md` | Brief: the STUN-name cache, the punch window, a vanished viewer's reconnect, "nobody was asked" versus "refused", the ban's wording and a way to lift it, the terminal host's robustness, the remaining signaling-slot exhaustion, and three small items. |
| `round2-r2-ui.md` | Brief: the escape chord on non-Latin layouts, host-declared names on the viewer's side, padded file extensions, the window's "republishing" state. |
| `round2-linux-host.md` | Brief: a locked GNOME host, the polkit revocation's session, the panic key's bind, a cut error message, a test that fails under load. |
| `main-tree-groups.workflow.js` | A workflow script for three groups whose briefs are inside it: `tor` (a rendezvous slot held for ever; a bridge made sticky by one failure), `portal-token` (the desktop grant deleted by a session that ends during a restored start), `release-tooling` (dist refuses an unchecked lyrebird signature and release-profile overrides in any cargo configuration; a scheduled advisory check), followed by a security review of the range and its follow-ups. |
| `side-tree-groups.workflow.js` | The workflow script that ran the first round (its three groups are done) and would have run `r2-windows`, `r2-host-cli` and `r2-ui` from the briefs, then one security review over the whole range. Kept as the template: its rules for an agent that writes code (the build lock, one writer per tree, commits, tests first) are the ones that worked. |

What to adapt before running anything:

- **Paths.** The scripts name the old build machine's checkout (`/home/mx/Tornect`), its side
  worktree (`target/fix-wt`) and `target/audit/` for the audit files and the briefs. The audit is
  now `docs/audit/2026-12-05/audit1.json` and `audit2.json`, and the briefs are in this folder.
- **One branch now.** The briefs and the rules speak of two trees (a dependency update in the
  main checkout, the fixes in a side worktree) and of places one tree had to leave alone. Both
  were merged on 2026-12-06: read those sentences as history. The restriction that still matters
  is the general one: one writer per tree at a time, small local changes, no drive-by reformatting.
- **The build lock.** Every heavy cargo command ran as
  `flock <repo>/target/.build.lock systemd-run --user --scope --quiet -- env CARGO_BUILD_JOBS=3 TMPDIR=<repo>/target/tmp cargo ...`
  on a 4-core, 15 GiB machine that could afford one build at a time. Size this to the new machine.
- **The security review.** The first round was reviewed on 2026-12-06 and its findings are not
  fixed (`review-round1-followups.md`). The remaining groups need their own review afterwards, with
  the portal update, the dependency refresh and its hand-set lock edges, which no reviewer has read.
