# Group linux-host-2 (lane E): the tests that fail under load, and a bus test that never runs

Your brief is the file `/home/mx/Tornect/target/tmp/briefs/linux-host.md` (outside your tree;
reading that one file is allowed): read it first, all of it, and through it the older brief it
names. It was written for one group and has been split in two, because it grew:

- **Yours: item 5** (the three tests that fail under load: `wayland::clip::tests::
  text_of_exactly_the_cap_crosses`, `ui::recognize::tests::
  the_default_log_names_nobody_over_a_first_connection`, `demo_cmd::tests::
  a_short_run_prints_its_lines_and_loses_nothing`) **and note b** of its last section (the logind
  fake through a real bus, which is `#[ignore]`d and so never runs in the gate).
- **Not yours: items 1 to 4 and the notes a, c, d and e.** Lane C (the group `linux-host-1`) takes
  them at the same time as you, in `crates/tornect-capture/src/wayland/portal.rs` and
  `fake_bus.rs`, `crates/tornect-platform/src/logind.rs` (the code, not its tests), `polkit.rs`,
  `reauth.rs` and `hotkey.rs`: stay out of those. Where the file says "the group `portal-token`
  is done and is in your tree", that is true of lane C's tree and not of yours; you do not need
  it.

What that file says about item 5 holds as written, with two additions. First, this machine now
runs three heavy commands at once, not two, so "under load" is easy to have: say what was
running. Second, the measurements are the point of this group, so budget for them: the failure
rate of each of the three tests over 20 runs before and after your change, and one whole run of
the app's test binary with 16 test threads before and after
(`RUST_TEST_THREADS=16 cg test --workspace -- <filter>` overrides the wrapper's 4). A test whose
"before" rate you cannot get above zero is still worth making independent of wall-clock time if
reading it shows what it waits for; say plainly which failures you reproduced and which you did
not.

For note b: the fake portal's tests show the pattern (skip when no `dbus-daemon` is on the `PATH`
unless `TORNECT_FAKE_BUS` is set). The group before yours in this lane set that switch for the
gate job in CI and installed `dbus-daemon` there (`git log --oneline -3 -- .github`): read what
it did, and make the logind fake run the same way.

Files the other lanes are changing, besides lane C's above: lane A (the terminal host and the
command line: `apps/tornect/src/host.rs`, `tor_cmd.rs`, `direct.rs`, `prompt.rs`,
`crates/tornect-net/`, `crates/tornect-session/`, `crates/tornect-signal/src/fsm/`), lane B
(`crates/tornect-core/src/telemetry.rs`, `crates/tornect-core/src/unattended/`,
`crates/tornect-signal/src/tor/`), lane D (the Windows modules of `crates/tornect-platform/src/`,
`apps/tornect/src/main.rs`, and `apps/tornect/src/ui/` apart from the one test and its helper in
`recognize.rs` that are yours).
