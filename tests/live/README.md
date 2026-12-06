# Live checks over real Tor

Scripts that drive real `tornect` processes on pseudo-terminals. They build nothing and touch no
tracked file; homes go under `target/tornect-test/`, logs under `target/tmp/logs/`. They need
`python3`, outbound Tor and a Linux machine; a run takes minutes, because every host has to
publish its onion service first.

| File | What it does |
|---|---|
| `ptydrive.py` | Runs one command on a pseudo-terminal, logs everything it prints, types lines written to a FIFO (`^C` sends Ctrl-C) and can answer questions by rule. `tornect host` and `tornect connect` ask on a terminal and ignore an answer typed less than a second after the question, hence its `--delay`. |
| `upgrade-check.sh OLD_BIN NEW_BIN` | The upgrade and mixed-version check: a home created and paired by the published release must keep its Tornect ID and its pairings under the candidate build, old and new builds must hold sessions with each other in both directions, a first pairing must work across versions, and a viewer must end by itself when the host stops. It compares the pairing codes the two sides print before it answers. One `PASS`, `FAIL` or `SKIPPED` line per step; exit status 1 if a step failed. |
| `upgrade-check.py` | The steps behind `upgrade-check.sh`. |

Examples, from the repository root:

```bash
# a host that accepts the first pairing and the first session by itself (test homes only)
python3 -I tests/live/ptydrive.py --log target/tmp/logs/h.log --ctl target/tmp/logs/h.ctl \
  --rule 'Pair\? Type `yes`=>yes' --rule 'Anything else refuses \(60 s\):=>a' -- \
  target/debug/tornect --home target/tornect-test/h1 --evidence host --capture test-card

# the published release against a candidate
tests/live/upgrade-check.sh <unpacked published zip>/tornect <candidate>/tornect
```

What the check does not cover is listed at the end of its output's summary and in
`docs/audit/2026-12-05/results/upgrade-check-2026-12-05.md`: unattended access (granting needs
the polkit policy and a person), the services stream (clipboard, chat and files open only from
the window), Tor-relayed media, bridges, desktop capture and Windows.

The answering rules above type `yes` without comparing anything: use them only between two test
homes on one machine. `upgrade-check.py` shows how to compare the two codes first.
