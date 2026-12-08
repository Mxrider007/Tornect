# Group linux-host-1 (lane C): the Linux host in the first real two-machine test, first part

Your brief is the file `/home/mx/Tornect/target/tmp/briefs/linux-host.md` (outside your tree;
reading that one file is allowed): read it first, all of it, and through it the older brief it
names. It was written for one group and has been split in two, because it grew:

- **Yours: items 1, 2, 3 and 4** (capture-input-ffi-2, platform-linux-ipc-1, platform-linux-ipc-3
  and the re-authentication error that is cut in mid-word), **and the notes a, c, d, e, f and g** of its
  last section ("notes of the security review of the portal update").
- **Not yours: item 5** (the three tests that fail under load) **and note b** (the logind fake
  that is `#[ignore]`d). Another lane (lane E, the group `linux-host-2`) takes them at the same
  time as you: do not touch `apps/tornect/src/ui/recognize.rs`, `apps/tornect/src/demo_cmd.rs`,
  the test `text_of_exactly_the_cap_crosses` in `crates/tornect-capture/src/wayland/clip.rs`, or
  the tests of `crates/tornect-platform/src/logind.rs`.

Everything else in that file holds as written: what has changed since the old brief, the files
the other lanes are changing (lane E is one more: `xtask/`, `.github/workflows/`, and the tests
named above), and what the reviewers will weigh.
