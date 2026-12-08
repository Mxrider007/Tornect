export const meta = {
  name: 'tornect-integration-review',
  description: 'One hostile security review over the merged whole before the beta: five reviewers, each with a theme where separately reviewed fix groups meet, then an independent check of every finding of medium severity or higher',
  phases: [
    { title: 'Review', detail: 'five themes, read in the merged tree', model: 'opus' },
    { title: 'Verify', detail: 'each finding of medium severity or higher is checked by a second reader who tries to refute it', model: 'opus' },
  ],
}

const A = args
const MAIN = '/home/mx/Tornect'
const T = `${MAIN}/target/tools`
const HEAD = A.head
const TREE = A.tree
const TODAY = A.today

const HOUSE = `WHERE AND HOW YOU WORK (binding; this overrides your charter where they differ):
- You read the snapshot ${TREE}: a git worktree checked out at commit ${HEAD} of main for this review ("git -C ${TREE} rev-parse --short HEAD" must print ${HEAD}: if it does not, stop and say so). Every file you read is under that directory. You change NOTHING in it: no file, no git state, no configuration. No commit, stash, checkout, reset, branch or push. Scratch files go under ${MAIN}/target/tmp/integration-review/<your theme>/ only.
- Never read the main checkout (${MAIN} outside target/), the lane worktrees (${MAIN}/target/wt/lane-*) or any other worktree: other states of the code and documents live there, and writers are changing them.
- You may run existing tests to prove or disprove something, only through the wrapper: "cd ${TREE} && ${T}/cg test -p <crate> <filter> -- --nocapture". The snapshot has its own target directory, which is empty at first, so the first test of a crate builds it (many minutes), and three build slots are shared with other work: a command that prints nothing for minutes is building or waiting for a slot; never kill it. Run a test only where reading cannot settle the question. Never a bare cargo command, never "cargo xtask", never the whole workspace's tests, nothing that talks to the network, no program started against real Tor.
- The history you need: "git -C ${TREE} log --oneline --first-parent ${A.since}..${HEAD}" lists the merges; each fix group was written by one author, read by a hostile security reviewer and by a second reviewer who took every fix away to see its test fail, and corrected. Their full results are in ${TREE}/docs/audit/2026-12-05/results/*.json (second-round.json: "fix:<group>", "review:<group>", "refute:<group>", "fixup:<group>", "recheck:<group>"; large: print the entries you need with python3 or jq) and, for the groups merged last, in ${MAIN}/target/tmp/results/<group>.json (outside the snapshot; reading that folder is allowed). The briefs each group worked from: ${MAIN}/target/tmp/briefs/<group>.md (reading that folder is allowed). The audit they answer: ${TREE}/docs/audit/2026-12-05/README.md. The security invariants: ${TREE}/CLAUDE.md, section "Security invariants", and ${TREE}/docs/PLAN.md §B.6 and §B.8. The decisions: ${TREE}/docs/notes/decisions.md (M1-97 onward are this work's).
- What those reviews could not see is YOUR subject: each read one group's diff on its own branch. Nobody has read the groups together. A defect that only exists because two of them met (two locks taken in opposite orders, a limit one group added that another group's new path does not pass through, a sentence one group prints from a value another group now lets a remote peer choose, a file one group locks and another renames, a state one group clears that another relies on) is what you are here to find. Do not re-review what a group's own reviewers settled, unless the merged tree changes the answer.
- Severity: critical (a remote peer gets a session, input, files or the screen without the consent rules), high (a stranger or a paired device defeats a limit, a ban, a lockout or the panic paths, or reads or destroys secrets or the log), medium (denial of service that persists or needs a restart, a consent or indicator sentence that misleads, loss of evidence in sessions.log, a privacy rule broken such as an address shown where the plan says none), low (everything else worth a line). Give for each finding: the scenario step by step (who does what, in which order), the files and lines, which two groups or commits meet in it, why the groups' own tests do not catch it, and the smallest change that would close it. If you ran something, give the command and its real output.
- Say honestly what you read and what you did not. A theme you could not finish is reported as unfinished, not as clean.
- Never write this machine's host name, the owner's name or an e-mail address anywhere.`

const FINDING = {
  type: 'object',
  properties: {
    id: { type: 'string', description: 'short kebab-case id, unique within your theme' },
    severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low'] },
    title: { type: 'string' },
    scenario: { type: 'string' },
    where: { type: 'string', description: 'files and lines' },
    groups: { type: 'string', description: 'the groups or commits that meet in it' },
    evidence: { type: 'string', description: 'what you read or ran, with real output where you ran something' },
    fix: { type: 'string' },
  },
  required: ['id', 'severity', 'title', 'scenario', 'where', 'groups', 'evidence', 'fix'],
}
const REVIEW = {
  type: 'object',
  properties: {
    verdict: { type: 'string' },
    findings: { type: 'array', items: FINDING },
    checked_clean: { type: 'array', items: { type: 'string' }, description: 'interactions you examined and found sound, one line each with the reason' },
    unreviewed_commits: { type: 'array', items: { type: 'string' }, description: 'only for the theme that asks for it: commits no reviewer read, with what each changes' },
    read: { type: 'string' },
    not_read: { type: 'string' },
  },
  required: ['verdict', 'findings', 'checked_clean', 'unreviewed_commits', 'read', 'not_read'],
}
const VERDICT = {
  type: 'object',
  properties: {
    holds: { type: 'boolean', description: 'true only if the finding is real at this commit, at this or a higher severity' },
    severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'none'] },
    reasoning: { type: 'string' },
    evidence: { type: 'string' },
    fix_comment: { type: 'string', description: 'whether the proposed fix closes it, and what it would break' },
  },
  required: ['holds', 'severity', 'reasoning', 'evidence', 'fix_comment'],
}

const THEMES = A.themes

function reviewPrompt(t) {
  return `You are a hostile security reviewer of Tornect, a remote-desktop program in Rust (Tor onion services for finding and checking the other computer, direct QUIC or Tor for the session; read ${TREE}/CLAUDE.md first). Today is ${TODAY}. The beta v0.1.0-slice.3 is about to be built from main, which stands at ${HEAD} for this review, and tested by its owner between a Linux computer and a remote Windows computer. Since the published pre-release ${A.since}, ${A.groupCount} fix groups were merged, each reviewed on its own. Your task is the one review that reads them TOGETHER, in one theme.

YOUR THEME: ${t.title}
${t.what}

${A.note ? 'FROM THE ORCHESTRATOR:\n' + A.note + '\n\n' : ''}${HOUSE}

Return the structured result. "unreviewed_commits" stays empty unless your theme asks for it.`
}

function verifyPrompt(t, f) {
  return `You are an independent second reader for Tornect, a remote-desktop program in Rust (read ${TREE}/CLAUDE.md first). Today is ${TODAY}. A security reviewer who read the merged tree at ${HEAD} in the theme "${t.title}" reports the finding below. Your task is to REFUTE it: read the code yourself, follow the scenario step by step, and decide whether it can really happen at this commit. Look for the check the reviewer missed (a guard earlier in the path, a lock that is in fact held, a limit applied one layer up, a platform condition that makes the path dead), and for a test that already covers it. If uncertain after honest effort, say that it holds only if you can name the exact path; otherwise it does not hold.

THE FINDING:
${JSON.stringify(f, null, 1)}

${HOUSE}

Return the structured result: "holds", the severity you would give it, your reasoning with files and lines, what you ran (real output), and whether the proposed fix closes it and what it would break.`
}

async function run(prompt, opts) {
  try { return await agent(prompt, opts) } catch (e) { log(`${opts.label}: ${String(e).slice(0, 300)}`); return null }
}

const rank = { critical: 3, high: 2, medium: 1, low: 0 }
const results = await pipeline(
  THEMES,
  t => run(reviewPrompt(t), { label: `review:${t.key}`, phase: 'Review', schema: REVIEW, agentType: 'security-reviewer', model: 'opus', effort: t.effort || 'high' }),
  async (r, t) => {
    if (!r) return { theme: t.key, missing: true }
    const serious = r.findings.filter(f => rank[f.severity] >= 1)
    log(`${t.key}: ${r.findings.length} finding(s), ${serious.length} of medium severity or higher`)
    const checked = await parallel(serious.map(f => () =>
      run(verifyPrompt(t, f), { label: `verify:${t.key}:${f.id}`, phase: 'Verify', schema: VERDICT, agentType: 'qa-engineer', model: 'opus', effort: 'high' })
        .then(v => ({ ...f, check: v || 'MISSING' }))))
    return { theme: t.key, review: r, serious: checked }
  },
)

const out = { head: HEAD, themes: {}, confirmed: [], refuted: [], unchecked: [], low: [], unreviewed_commits: [], missing: [] }
for (const x of results) {
  if (!x) continue
  if (x.missing) { out.missing.push(x.theme); continue }
  out.themes[x.theme] = { verdict: x.review.verdict, checked_clean: x.review.checked_clean, read: x.review.read, not_read: x.review.not_read }
  for (const c of x.review.unreviewed_commits) out.unreviewed_commits.push(c)
  for (const f of x.review.findings.filter(f => rank[f.severity] < 1)) out.low.push({ theme: x.theme, ...f })
  for (const f of x.serious) {
    if (f.check === 'MISSING') out.unchecked.push({ theme: x.theme, ...f })
    else if (f.check.holds) out.confirmed.push({ theme: x.theme, ...f })
    else out.refuted.push({ theme: x.theme, ...f })
  }
}
log(`integration review at ${HEAD}: ${out.confirmed.length} confirmed, ${out.refuted.length} refuted, ${out.unchecked.length} unchecked, ${out.low.length} low, ${out.missing.length} theme(s) missing`)
return out
