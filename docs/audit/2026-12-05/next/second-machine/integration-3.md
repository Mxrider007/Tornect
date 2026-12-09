# Group integration-3 (lane A): three sentences of the program that tell the owner something false about ending sessions and unattended access

On 2026-12-08 the last part of the integration security review read main with every fix group
merged (snapshot `a9d37af9`). It found no defect in what the code does, and three places where the
program's own words tell the person at the host something false about the panic paths and
unattended access. Each is of medium severity by the review's rule (a consent or indicator
sentence that misleads), and each was confirmed by a second reader who tried to refute it. The
file `/home/mx/Tornect/target/tmp/briefs/integration-3-review-notes.md` (outside your tree;
reading that one file is allowed) holds the three findings, the second readers' reasoning and
their comments on the proposed fixes, and four low findings beside them, all word for word: read
it first, all of it. Then read the plan's §B.8.7.1 (the wizard's step ⑥), §B.8.7.4 (the panic key)
and §B.8.14 (which readiness rows refuse a session) in `docs/PLAN.md`, and decisions M1-119 and
M1-138 in `docs/notes/decisions.md`.

**THE BETA WAITS FOR THIS GROUP.** It is small on purpose: words, and the tests that hold them.
What the code DOES stays exactly as it is: no new behaviour, no new state, nothing on the wire,
nothing on disk. Do not widen it.

## Yours, in this order

1. **`tornect panic`'s help says what the command does** (finding
   `panic-help-claims-twice-turns-off`). `apps/tornect/src/main.rs`, the doc comment of
   `Command::Panic` (shown by `tornect --help` and `tornect panic --help`), says "End every
   session now and, on a second press within 2 s, turn unattended access off host-wide
   (§B.8.7.4)". Running `tornect panic` twice never turns unattended access off (`IpcOp::Panic`
   in `apps/tornect/src/unattended.rs` only fires the kill switch; the double press exists only
   in `PanicPresses`, fed by the key watcher). Write the help so that its first line (the short
   text in `tornect --help`) is short and true, and the long help says: it ends every handshake
   and session; a device whose unattended session it ended is suspended until it is resumed;
   unattended access stays on, and `tornect unattended off` turns it off. Take the second
   reader's caution: do not promise in the help what the panic KEY does (on Windows a press only
   the system hot key sees never counts); name `tornect unattended off` and leave the key out, or
   qualify it exactly. A unit test on the command's definition (`Cli::command()`, the `panic`
   subcommand's about and long about) that fails on the old text. Look also at `PANIC_DONE`
   (the command's answer: "… a device whose unattended session was ended is suspended until you
   resume it."): it reads as a confirmation even when no unattended session was live. If the host
   cannot know whether it suspended anything (read `KillSwitch::kill`; the earlier group found
   that it does not report it), make the sentence conditional in its words ("a device whose
   unattended session this ended, if any, …; unattended access stays on") rather than add state.
2. **The hot key's note names a remedy that works** (finding
   `hot-key-note-points-to-a-suspend-that-no-longer-applies`, and the low finding
   `hot-key-note-contradicts-the-helpers-panic`). `apps/tornect/src/panic_hot_key.rs`,
   `HOT_KEY_END_NOTE`, ends "`tornect panic`, or the panic key alone with no such window in
   front, also suspends it." Once the hot key's end has happened no session is armed, so neither
   suspends anything, and `tornect panic` then answers as if it had. Replace the last sentence by
   what still works after the end: suspending that device or turning unattended access off
   (check the exact names in the code before you write them: the command line's
   `tornect unattended …` subcommands in `apps/tornect/src/unattended.rs` and
   `apps/tornect/src/main.rs`, and the words of the window's Settings › Security page), and say
   that `tornect panic` and the panic key suspend only a session that is still live. Word the
   first part as a statement about the shortcut, not about the outcome ("this shortcut suspends
   no unattended access", not "no unattended access was suspended"): in an administrator-level
   session the elevated helper's own hook may have made a real panic on the same press. On a host
   without its unattended store (`PanicPresses` with no guard: read `hot_key_end` in
   `apps/tornect/src/host.rs`) the note must not talk about unattended access that does not exist
   there: a second text, or a parameter. Keep what the earlier tests pin and are right to pin
   (the once-a-minute limit; that the note names a viewer with control among the causes; that it
   claims no end it cannot know); change the tests whose assertions quote the replaced sentence,
   and add one that fails if the note offers `tornect panic` or the panic key as a remedy after
   the end. The note is written on the panic key's acting thread (the low finding
   `hot-key-note-blocks-panic-acting-thread`): leave that as it is, it is recorded for a later
   group; do not move threads here.
3. **The wizard's "Enable anyway" says what each red row does** (finding
   `enable-anyway-says-wont-work-for-non-gating-rows`). `apps/tornect/src/ui/pages/settings/wizard.rs`,
   `ENABLE_ANYWAY = "Enable anyway — it will not work until fixed"`, is shown under step ⑥ for
   ANY red readiness row. Only four rows refuse unattended sessions while red (capture, input,
   lock state, console owner: `crates/tornect-signal/src/unattended.rs` `readiness_reject`, the
   plan's §B.8.14); every other red row raises the badge only, and sessions start at once,
   including with "Panic key: unavailable", which is the usual state on GNOME (decision M1-138;
   the release README records it) and the state on Windows once the key's watch has stopped. So
   the box tells the owner that nothing can connect while the opposite is true. Make the tick's
   words depend on which rows are red: where a red row is one that refuses, say that unattended
   sessions are refused until it is fixed; where the red rows are only others, say that
   unattended sessions WILL start and what is missing, and for the panic key that it will not end
   them and that Stop, the sharing indicator's End and `tornect panic` still do (check each of
   those three against the code before you promise it); where both kinds are red, say both.
   Take the set of refusing rows from the same place the host's gate takes it, or assert in a
   test that the wizard's set equals the gate's, so that the two cannot drift apart. The existing
   test `wizard::tests::a_red_row_needs_enable_anyway` finds the control by its text: rewrite it,
   and add cases (a red panic-key row alone never shows "will not work"; a red capture row says
   refused; both). Read how the window's tests drive egui before you write one. The rows are
   probed again every ten minutes and the tick describes the moment the wizard ran: say nothing
   that claims more.

## Not yours

- Documents. `docs/PLAN.md` §B.8.7.1 ⑥ quotes the old tick, `packaging/release/README-release.md`
  step 12 tells the tester to press it, `docs/VERIFICATION.md` quotes it, and the decision that
  records group integration-2's note quotes the old note: you change none of them. Put the exact
  new texts, and each sentence of those documents that must change with them, into
  `doc_changes_needed`, word for word and with the file and the place; a documentation pass
  applies them before the tag, and its readers check them against your code.
- What the panic paths do. The larger alternatives the reviewers name (the hot key's end
  recording the devices it ended so that a later `tornect panic` suspends them; `IpcOp::Panic`
  counting as a press; the Linux portal's activations treated as end-only) each need a decision
  and are not for this group.
- The other low findings of that review part (NumLock and the keypad's End, the sweep's age rule
  and a slow sync, the store's and the host's locks left to the close on Windows, lines the store
  held back lost at Rotate ID, step 12's two password prompts): recorded for later groups and for
  the documents.

## What the reviewers will weigh

Every new sentence is read against the code by a hostile reviewer: does the program do exactly
what the sentence says, in every state the sentence can appear in (a host with and without its
store, Linux and Windows, the window and the terminal, one red row or several)? A sentence that
is true in the common case and false in a corner is a finding again. Each test must fail when its
sentence is put back as it was. Nothing but words and their tests may change: a diff that touches
what a panic path, the gate or the wizard's Continue rule does is out of scope and will be sent
back.
