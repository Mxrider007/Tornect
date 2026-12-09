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
  (Both no longer true on 2026-12-07: the review's three medium findings and most of its notes were
  taken by the groups followups-a, -b1 and -b2, merged into `main` that day, with note 2 still
  untaken and note 10 not checked again, `../README.md`; and the portal update, the refresh and
  the compiler pin were read on 2026-12-07, statically, with no blocking finding in three tracks and
  one finding about the compiler pin, `../results/dependency-review.json`.)

## What the second build machine did with it (`second-machine/`)

The work went on from 2026-12-06 on a second build machine (16 cores), where the groups ran in
parallel "lanes": one git worktree and one branch per lane (`fix/slice3-a` to `-f`), each with
its own target directory, and a build lock with three slots. `second-machine/` holds what the
agents there were really given, as it was given to them:

| File | What it is |
|---|---|
| `followups-a.md`, `followups-b1.md`, `followups-b2.md` | The security review's follow-ups, split by the files they touch (the signaling state machine and the host application; the unattended store; the log file, the Tor listener's warnings and the keystore). `followups-b1-review-notes.md` holds the notes the reviews of the second group left for the third. |
| `release-tooling.md`, `portal-token.md`, `tor.md` | The three groups whose briefs were inside `main-tree-groups.workflow.js`, written out and brought up to date. |
| `r2-windows.md`, `r2-host-cli-1.md`, `r2-host-cli-2.md`, `r2-ui.md`, `linux-host.md` (with `linux-host-1.md` and `linux-host-2.md`) | What changed since the briefs above were written; each names the older brief it builds on and wins where the two differ. `r2-windows.md` corrects the older brief from `docs/research/windows-beta-fixes.md` (a disconnected session does not make `OpenInputDesktop` fail). |
| `release-tooling-2.md` | A group that came out of the review of the dependency work: the compiler pin enforced by dist and the gate. |
| `followups-b3.md`, `followups-b4.md` | Two more small groups from the notes that the reviews of `followups-b2`, and then of `followups-b3`, left open (the keystore's lock on Windows first). `followups-b2-review-notes.md` and `followups-b3-review-notes.md` hold those notes word for word. |
| `r2-host-cli-3.md` | Items 8 to 10 of the command-line group, run in a lane of their own. |
| `integration-1.md`, `integration-2.md`, `integration-3.md` | The three fix groups that answer the integration review's findings of medium severity (a host without its store wrote untagged lines into a keyed `sessions.log`; a viewer with control could hold the Windows panic key's hot key off; three sentences of the program said more than it does). `integration-1-review-notes.md`, `integration-2-review-notes.md` and `integration-3-review-notes.md` hold the findings and the second readers' reasoning word for word. |
| `after-beta-additions.md` | What was found after the briefs of the two groups held back until after the beta (`r2-host-cli-2.md`, `linux-host-2.md`) were written: by the integration review, by the trial runs, by the last groups' reviews and by the release run of `v0.1.0-slice.3`. Each item names the group it belongs to. |
| `fix-group.workflow.js` | The workflow that ran each group: an author in the lane, then a security reviewer reading a snapshot and a second check that takes each fix away to see its test fail, both at once, then follow-up fixes for what they block and a second reading. |
| `dependency-review.workflow.js` | The review of the dependency work nobody had read (the portal update, the refresh's code and lock file, the compiler pin), with a second reader for each blocking finding. |
| `advisory-update.workflow.js` | The workflow that answered the three advisories of 2026-12-06/07 against serde_json: the advisories and the releases verified against their sources, the update, a supply-chain review and a second reader. |
| `integration-review.workflow.js` | The integration security review of 2026-12-08: one reviewer per theme where separately reviewed groups meet, and a second reader for every finding of medium severity or higher. It ran in four parts, on snapshots of `main`. |
| `docs-pass.workflow.js`, `docs-pass-b.workflow.js`, `release-docs.workflow.js`, `notes-page-limit.workflow.js` | The workflows that brought the documents up to date after each batch of merges (one writer, two readers who try to refute what was written, corrections), that wrote the release documents of `v0.1.0-slice.3` (three readers, one of them following the instructions as the tester would), and that moved the full list of what is new into a second notes file when the release page proved too long for GitHub. |
| `release-checks.workflow.js` | The checks between `cargo xtask dist` and the tag (the zips and their smoke tests, the live checks with the release's own binary, the upgrade check), with a reader who compares every reported line with the transcripts; as it ran for `v0.1.0-slice.3` on 2026-12-08, its five checks at the same time (run the live ones one at a time next time: `after-beta-additions.md`). |
| `tools/` | The wrappers the work used on the build VM, where they live outside git in `target/tools/`: `locked` and `cg` (a heavy cargo command under a build lock with three slots, in its own systemd scope), `winlint` (the Windows cross-lint as CI runs it), `gate` (the advisory fetch and the exclusive `cargo xtask verify`), `dist-run` (the exclusive `cargo xtask dist` into an empty `target/dist`), `mainlint`, `ci-watch` (waits for a CI run and prints each job's result and test counts), `prepush-check` (authors, messages and privacy of a range of commits before a push), `fill-notes` (fills a notes template's markers and refuses a page too long for GitHub), `sumtests`, `extract-results`, `doc-changes` and `add-results` (a workflow's results into the records). |

These files name the build machine's paths (`/home/mx/Tornect/target/tmp/briefs/`, the lane
worktrees under `target/wt/`, the wrappers in `target/tools/`): none of that exists in a clone.
What the agents returned is in `../results/second-round.json`, `../results/dependency-review.json` and `../results/integration-review.json`.
