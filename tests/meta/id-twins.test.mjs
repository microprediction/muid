// The id page suite must fail against every broken twin of id/, and pass against the real page run through the same
// harness. Each twin is a copy of id/ with one targeted change, beside links to src/ and node_modules/, so its
// relative imports resolve the same in Node and in the browser.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, readdirSync, symlinkSync } from 'node:fs'
import { tmpdir, availableParallelism } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { part } from './shard.mjs'
import { start, end } from './suite.mjs'

// A test that never ends under a twin fails (the twin is caught) instead of holding the harness open.
const TEST_TIMEOUT = 300_000

const ROOT = fileURLToPath(new URL('../../', import.meta.url))
const FILES = ['records.js', 'notice.js', 'page.js', 'store.js', 'index.html', 'page.css']
// The page's tests and its storage adapter's: both run against id/, or a twin of it.
const SUITE = ['tests/id/', 'tests/store/'].flatMap((d) => readdirSync(join(ROOT, d)).filter((f) => f.endsWith('.test.mjs')).map((f) => join(ROOT, d, f)))

// [name, bug class, [find, replace] pairs, file]
const TWINS = [
  ['challenge-domain', 'the challenge is not in the W1 domain', [["const ASSERT_PREFIX = 'muid/v1/assert\\n'", "const ASSERT_PREFIX = 'muid/v1\\n'"]], 'records.js'],
  ['any-algorithm', 'a passkey of another algorithm becomes a root', [["  if (alg !== -7) throw new Error('the passkey must use ES256 (P-256)')\n", '']], 'records.js'],
  ['scopes-unsorted', 'scopes are signed in the order typed', [['const list = [...new Set(scopes)].sort()', 'const list = [...new Set(scopes)]']], 'records.js'],
  ['lifetime-unbounded', 'a delegation may outlive 30 days', [['lifetime > MAX_LIFETIME', 'lifetime > 10 * MAX_LIFETIME']], 'records.js'],
  ['attest-granted', 'a worker may be granted attest', [["  if (list.includes('attest')) throw refused('scopes', 'the attest scope is not granted to a worker') // SPEC §8\n", '']], 'records.js'],
  ['audience-unchecked', 'any audience text is signed', [["  if (!isCanonicalOrigin(aud)) throw refused('aud', 'the audience must be an origin, such as https://app.example')\n", '']], 'records.js'],
  ['rename-keeps-review', 'renaming the agent leaves the reviewed delegation signable', [["for (const id of ['agent', 'subject',", "for (const id of ['subject',"]], 'page.js'],
  ['agent-not-shown', 'the agent is signed but not shown in the review (I4)', [["    $('show-agent').textContent = d.body.agent\n", '']], 'page.js'],
  ['edit-keeps-review', 'an edit leaves the reviewed delegation signable', [["for (const id of ['agent', 'subject', 'aud', 'scopes', 'days', 'new-root', 'cosign-payload',", "for (const id of ['new-root', 'cosign-payload',"]], 'page.js'],
  ['late-signature-kept', 'a signature that returns after an edit is handed over', [["    if (pending.delegation !== r || lapsed(r.delegations)) return // withdrawn while the passkey was asked\n", "    if (lapsed(r.delegations)) return // withdrawn while the passkey was asked\n"], ["    if (pending.delegation !== r || lapsed(r.delegations)) return // withdrawn, or expired, while it was saved\n", "    if (lapsed(r.delegations)) return // withdrawn, or expired, while it was saved\n"]], 'page.js'],
  ['uv-preferred', 'the assertion does not require user verification', [["rpId, challenge: challenge(covers), userVerification: 'required',", "rpId, challenge: challenge(covers), userVerification: 'preferred',"]], 'page.js'],
  ['any-passkey', 'any passkey for the site may sign', [["    allowCredentials: [{ type: 'public-key', id: fromB64u(root.credential) }],\n", '']], 'page.js'],
  ['not-discoverable', 'the passkey is not a resident credential', [["residentKey: 'required', userVerification: 'required'", "userVerification: 'required'"]], 'page.js'],
  ['cosign-anything', 'a change that does not add this passkey is co-signed', [["    if (!c.body.roots.includes(root.id)) throw new Error('that change does not add this passkey')\n", '']], 'page.js'],
  ['add-edit-keeps-review', 'an edit of the new root leaves the change signable', [["for (const id of ['agent', 'subject', 'aud', 'scopes', 'days', 'new-root', 'cosign-payload',", "for (const id of ['agent', 'subject', 'aud', 'scopes', 'days', 'cosign-payload',"]], 'page.js'],
  ['authority-unchecked', 'a passkey without authority yet signs delegations', [["  if (!s.authority.includes(root.id)) throw new Error('this passkey has no authority yet: wait for the change to settle')\n", '']], 'page.js'],
  ['membership-of-epoch-1', 'delegations name the first membership whatever the current one', [['  return s.membership\n', '  return root.identity\n']], 'page.js'],
  // R11 at the page.
  ['add-root-drops-designation', 'adding a passkey ends the recovery designation in force', [[", ...(state.recovery ? { recovery: state.recovery } : {}) }", ' }']], 'records.js'],
  ['cosign-hides-designation', 'a change shown to co-sign does not show the designation it states (I4)', [["  if (recovery !== undefined) body.recovery = { parties: Array.from(recovery.parties), threshold: recovery.threshold, window: recovery.window }\n", '']], 'records.js'],
  ['designate-own-root', "one of the identity's own passkeys is designated a recovery party", [["  if (parties.some((p) => state.roots.includes(p.root))) throw new Error(\"a recovery party must not be one of this identity's own passkeys\")\n", '']], 'records.js'],
  ['designate-minority', 'a designation is built that fewer than half its parties could use', [['2 * threshold <= parties.length', 'threshold < 1']], 'records.js'],
  ['possession-unchecked', "a party's possession check passes whatever it signed", [["  if (!a.ok) throw new Error(`the party's passkey did not sign this: ${a.reason}`)\n", '']], 'records.js'],
  ['cancel-other-record', 'the cancel names another record than the recovery under notice', [['const body = { identity, record: state.recovering.record }', 'const body = { identity, record: state.membership }']], 'records.js'],
  ['matures-at-notice', 'a recovery is shown as taking effect when its notice was given', [['state.recovering.at + state.recovery.window', 'state.recovering.at']], 'records.js'],
  ['notice-when-at-notice', 'the notice of a recovery says it takes effect when its notice was given', [["inTime(state.recovering.at + state.recovery.window, now, ['Unless", "inTime(state.recovering.at, now, ['Unless"]], 'notice.js'],
  ['incoming-when-at-notice', 'the passkey a recovery adds is told it is ready when the notice was given', [["inTime(state.recovering.at + state.recovery.window, now, ['Ready", "inTime(state.recovering.at, now, ['Ready"]], 'notice.js'],
  ['incoming-told-stop', 'the passkey a recovery adds is told, as the account is, that it can stop it', [["const said = own ? recoveryNoticeOf(under, Date.now()) : recoveryIncomingOf(under, Date.now())", "const said = recoveryNoticeOf(under, Date.now())"]], 'page.js'],
  ['incoming-proceed-told-stop', 'the passkey a recovery adds, told of it at the press, is told to choose Not you?', [["const incoming = now !== 'unchecked' && ", "const incoming = false && "]], 'page.js'],
  ['one-press-any-cancel', "a cancel of a press's only passkey call is offered one more press, not said as a cancel", [["if (spent && e.name === 'NotAllowedError')", "if (e.name === 'NotAllowedError')"]], 'page.js'],
  ['one-press-any-error', "any refusal after a passkey was made or found is offered one more press", [["if (spent && e.name === 'NotAllowedError')", "if (spent)"]], 'page.js'],
  ['one-press-retried', "a signing refused after a passkey was made or found is asked again unpressed", [["    if (spent && e.name === 'NotAllowedError') awaitPress()\n", "    if (spent && e.name === 'NotAllowedError') { awaitPress(); signDelegation() }\n"]], 'page.js'],
  ['one-press-reviews-again', "the one more press reviews again, signing other bytes than those refused", [["  if (!unsaid(waited)) signDelegation()\n})", "  if (!unsaid(waited)) proceed(told())\n})"]], 'page.js'],
  ['one-press-create-unspent', "the press that made a passkey is not counted as having had its call", [["await proceed(null, made)", "await proceed(null, false)"]], 'page.js'],
  ['one-press-discover-unspent', "the press that found a passkey is not counted as having had its call", [["const spent = root === null", "const spent = false"]], 'page.js'],
  ['one-press-button-shown', "while one more press is waited for, the sign-in button is offered too", [[" || !$('signin-again').hidden", ""]], 'page.js'],
  ['one-press-notice-passed', "a recovery notice that arrives while one more press is waited for is passed over at that press", [["  if (!unsaid(waited)) signDelegation()", "  signDelegation()"]], 'page.js'],
  ['one-press-not-asked', "the witness is not asked again while one more press is waited for", [["  waited = told()\n  notice()\n", "  waited = told()\n"]], 'page.js'],
  ['signin-words-stored', "with a passkey here the button says Continue with a passkey; without one, Allow", [["root === null ? 'Continue with a passkey'", "root !== null ? 'Continue with a passkey'"]], 'page.js'],
  ['signin-next-always', "the line that one is made next is shown with a passkey here too", [["  $('signin-next').hidden = own || root !== null || old\n", "  $('signin-next').hidden = own || old\n"]], 'page.js'],
  ['notice-not-shown', 'a recovery under notice is not shown', [["  $('recovery-notice').hidden = under === null\n", "  $('recovery-notice').hidden = true\n"]], 'page.js'],
  ['possession-over-record', "a party shows its passkey is held by signing the record's own id, which its card's salt makes a recovery signature", [["{ record: possessionId(record), rpId, origin, key: p.key }", "{ record, rpId, origin, key: p.key }"]], "records.js"],
  ['proof-signs-record', "the party's page signs the code itself, not its possession value", [["    pending.proof = { id: possessionId(record) }\n", "    pending.proof = { id: record }\n"]], "page.js"],
  ['salts-any-form', "whatever storage holds is taken as the kept salts", [["  if (x.salts !== undefined && !(Array.isArray(x.salts) && x.salts.length <= MAX_SALTS && x.salts.every((t) => typeof t === 'string' && ID.test(t)))) return null\n", ""]], "records.js"],
  ['salts-unbounded', "a passkey keeps salts without limit", [["salts.length >= MAX_SALTS ? salts : [...salts, salt]", "[...salts, salt]"]], "records.js"],
  ['card-shown-unkept', "a recovery card is shown though its salt was not kept", [["    if (!root.salts.includes(salt)) throw new Error(`this passkey has given out ${MAX_SALTS} recovery cards, the most it keeps`)\n", ""]], "page.js"],
  ['majority-of-one', "one party of several is enough to recover", [["Math.floor(n / 2) + 1", "1"]], "records.js"],
  ['cosign-changes-roots', "a change that replaces the roots is co-signed as a change of the parties", [[" ||\n    JSON.stringify(c.body.roots) !== JSON.stringify(state.roots)) throw", ") throw"]], "records.js"],
  ['recovery-cosign-anything', "any membership change is co-signed as a change of the parties", [["const c = recoveryChange(payload, { identity: root.identity, state: current })", "const c = changeToSign(payload)"]], "page.js"],
  ['proofs-unchecked', "a designation is signed though a party has not shown that its passkey is held", [["    if (unshown > 0) throw new Error(`${unshown} of the parties have not shown that they hold their passkey`)\n", ""]], "page.js"],
  ['designate-edit-keeps-review', "an edit of the cards leaves the reviewed designation signable", [["'cosign-payload', 'party-cards', 'recovery-days',", "'cosign-payload', 'recovery-days',"]], "page.js"],
  ['designation-review-hides-it', "a designation is reviewed without the designation it states (I4)", [["    $('designate-recovery').textContent = designation(c.body.recovery)\n", ""]], "page.js"],
  ['workers-raw', "workers stored as what JSON cannot write are taken for a browser that gave the page no storage", [["const text = (held) => JSON.stringify({ rev: revOf(held), workers: workersOf(held) })", "const text = (held) => JSON.stringify(held)"]], "page.js"],
  ["late-refusal-delegation", "a passkey's refusal that comes after its worker's review was withdrawn is said", [["if (pending.delegation !== r) return // nor is a late refusal of what was withdrawn", ""]], "page.js"],
  ["late-refusal-renewal", "a passkey's refusal that comes after its renewal was withdrawn is said", [["if (pending.renewal === r) fail(e) }", "fail(e) }"]], "page.js"],
  ["late-refusal-cosign", "a passkey's refusal that comes after its co-signing was withdrawn is said", [["if (pending.cosign === c) fail(e); return }", "fail(e); return }"]], "page.js"],
  ["late-refusal-recover", "a passkey's refusal that comes after its recovery request was withdrawn is said", [["if (pending.recover === c) fail(e); return }", "fail(e); return }"]], "page.js"],
  ["late-refusal-proof", "a passkey's refusal that comes after its possession check was withdrawn is said", [["if (pending.proof === p) fail(e) }", "fail(e) }"]], "page.js"],
  ["root-changed-unsaid", "a review withdrawn because another tab replaced the root says nothing of why", [["  fail(e)\n  throw e\n", "  throw e\n"]], "page.js"],
  ['signed-unrechecked', "what a passkey signed while another tab replaced the root is handed over, kept or sent", [["const sign = async (covers) => { const a = (await signed(covers)).assertion; await stillHeld(); return a }", "const sign = async (covers) => (await signed(covers)).assertion"]], "page.js"],
  ['held-identity-blind', 'a root read again counts as held when it is now held for another identity', [["  if (same(rootOf(await store.get(KEY)), root)) return\n", "  if (rootOf(await store.get(KEY))?.id === root.id) return\n"]], 'page.js'],
  ['cancel-identity-blind', "a cancel is sent, and said sent, while its root is held for another identity", [["  const r = root\n  const mine = () => same(root, r)\n", "  const r = root\n  const mine = () => root?.id === r.id\n"]], 'page.js'],
  ['recheck-twice-counted', "one recovery party's card pasted twice is counted as two parties that showed they hold their passkey", [["    if (new Set(parties.map((p) => p.root)).size !== parties.length) throw new Error('a recovery party is named twice')\n", ""]], "page.js"],
  ['recheck-undesignated', "a card that is not one of the parties designated is checked as if it were", [["    if (!parties.every((p) => designated(current.recovery, p))) throw new Error(\"a card here is not one of this identity's recovery parties\")\n", ""]], "page.js"],
  ['designate-handoff-withheld', "a designation that needs another passkey is not handed over to it", [["    $('designate-handoff').hidden = c.alone\n", "    $('designate-handoff').hidden = true\n"]], "page.js"],
  ['joining-is-a-party', "a passkey still joining offers recovery cards", [["  $('party').hidden = root === null || joining\n", "  $('party').hidden = root === null\n"]], "page.js"],
  ['registered-unasked', "a new identity is not asked about at the witness until the page is loaded again", [["  } catch (e) { fail(e); return }\n  // Now the witness knows the identity: what it holds for it (its designation, a recovery under notice) is asked.\n  notice()", "  } catch (e) { fail(e); return }"]], "page.js"],
  ['designate-status-stale', "what was said of an earlier signing stands while a designation is refused", [["  const c = pending.designation\n  if (c === null) return\n  $('error').textContent = ''\n  $('status').textContent = '' // what is said next is said of this signing\n", "  const c = pending.designation\n  if (c === null) return\n  $('error').textContent = ''\n"]], "page.js"],
  ['cosign-status-stale', "what was said of an earlier signing stands while a co-signature is refused", [["  const c = pending.recoveryCosign\n  if (c === null) return\n  $('error').textContent = ''\n  $('status').textContent = '' // what is said next is said of this signing\n", "  const c = pending.recoveryCosign\n  if (c === null) return\n  $('error').textContent = ''\n"]], "page.js"],
  ['recovery-drops-designation', "a recovery asked for at the page leaves the restored identity without its recovery parties", [["roots: [r.id], recovery: state.recovery }", "roots: [r.id] }"]], 'records.js'],
  ['recovery-over-recovery', "a recovery is asked for while another is under notice", [["  if (state.recovering !== null) throw new Error('a recovery of that identity is already under notice')\n", ""]], 'records.js'],
  ['rescue-any-request', "a party is shown a request that is not for the identity as it stands", [["  if (c.body.prev !== state.membership || c.body.epoch !== state.epoch + 1) throw new Error('that request is not for the identity as it now stands')\n", ""]], 'records.js'],
  ['rescue-not-a-party', "a passkey that is no party of the identity is offered a recovery to sign", [["  if (salt === undefined) throw new Error(\"this passkey is not one of that identity's recovery parties\")\n", ""]], 'records.js'],
  ['rescue-fingerprint-hidden', "a party signs a recovery without the fingerprints of the passkeys it installs", [["    $('rescue-fingerprints').textContent = c.body.roots.map(fingerprint).join(', ')\n", ""]], 'page.js'],
  ['rescue-roots-hidden', "a party signs a recovery without the roots it installs (I4)", [["    $('rescue-roots').textContent = c.body.roots.join(' ')\n", ""]], 'page.js'],
  ['rescue-foreign-card', "a card of another passkey is taken as this one's", [["    if (back.some((p) => p.root !== mine.id)) throw new Error(\"that recovery card is not this passkey's\")\n", ""]], 'page.js'],
  ['rescue-status-stale', "what was said of an earlier signing stands while a party's signature is refused", [["  const c = pending.rescue\n  if (c === null) return\n  $('error').textContent = ''\n  $('status').textContent = '' // what is said next is said of this signing\n", "  const c = pending.rescue\n  if (c === null) return\n  $('error').textContent = ''\n"]], 'page.js'],
  ['party-root-withheld', "a party's signature is sent without its root record, which the witness has never seen", [["partySigned(c.payload, { root: root.id, salt: c.salt }, a), root.text)", "partySigned(c.payload, { root: root.id, salt: c.salt }, a))"]], 'page.js'],
  ['recover-edit-keeps-review', "an edit of the identity leaves the reviewed recovery signable", [["'proof-code', 'recover-identity',", "'proof-code',"]], 'page.js'],
  ['new-root-record-not-given', "the new passkey's root record is never given to the witness, so its signature is never taken", [["      if (e.message !== 'the witness refused the membership: root-missing') throw e\n", "      throw e\n"]], 'page.js'],
  ['incoming-offered-cancel', "the passkey a recovery would install is offered a cancel it cannot make", [["    $('notice-own').hidden = !own\n", "    $('notice-own').hidden = false\n"]], 'page.js'],
  ['broken-answer-silent', 'an answer about recoveries that cannot be read is taken for no recovery', [["    failed = (e.unknown !== true || answered.has(askedOf(r))) && e.message !== 'this identity has ended'\n", "    failed = e.message === 'the witness did not answer' || e instanceof TypeError\n"]], 'page.js'],
  ['unverified-answer-silent', 'records served that do not verify are taken for an identity the witness does not know', [["    failed = (e.unknown !== true || answered.has(askedOf(r))) && e.message !== 'this identity has ended'\n", "    failed = e.message !== 'the witness holds no record of this identity' && e.message !== 'this identity has ended'\n"]], 'page.js'],
  ['unchecked-of-another-root', "that the witness gave no answer about one root is said of another held after it", [["  $('notice-unchecked').hidden = !isFor(unchecked) || joining\n", "  $('notice-unchecked').hidden = unchecked === null || joining\n"]], 'page.js'],
  ['notice-of-another-identity', "what the witness said of a root in one identity is shown for the same root stored in another", [["x.root === r?.id && x.identity === r.identity", "x.root === r?.id"]], 'page.js'],
  ['unacknowledged-not-asked', "a root whose registration answer was lost is not asked about, so a recovery of it is not shown", [["  if (r === null || r.joining === true) return latest\n", "  if (r === null || r.joining === true || r.registered !== true) return latest\n"]], 'page.js'],
  ['load-registers-only', "on load, a root whose registration is sent again is not asked about meanwhile", [["if (unregistered()) register()\nnotice()\n", "if (unregistered()) register()\nelse notice()\n"]], 'page.js'],
  ['no-answer-silent', 'a witness that gives no answer about recoveries is not said', [['  unchecked = failed ? { root: r.id, identity: r.identity } : null\n', '  unchecked = null\n']], 'page.js'],
  ['add-designation-not-shown', 'an added passkey is reviewed without the designation the change states (I4)', [["    $('add-recovery').textContent = designation(c.body.recovery)\n", '']], 'page.js'],
  ['cancel-record-not-shown', 'the record a cancel signs is not shown (I4)', [["    $('notice-record').textContent = under.recovering.record\n", '']], 'page.js'],
  ['root-unregistered', 'a new identity is not registered with the witness', [["    await submit(r.identity, 'root', r.text)\n", '']], 'page.js'],
  ['added-root-unsubmitted', "the added root's record is not given to the witness", [["    await submit(root.identity, 'root', c.rootText)\n", '']], 'page.js'],
  ['change-while-pending', 'a change is proposed while another is pending', [["  if (state.pending) throw new Error('a change is already pending: wait for it to settle')\n  const r = checkRoot(root, { rpId })\n", '  const r = checkRoot(root, { rpId })\n']], 'records.js'],
  ['roots-unsorted', "the change's roots are not sorted", [['roots: [...state.roots, r.id].sort(),', 'roots: [...state.roots, r.id],']], 'records.js'],
  ['inline-script-allowed', "the CSP allows any inline script", [["script-src 'self' 'sha256-", "script-src 'self' 'unsafe-inline' 'sha256-"]], 'index.html'],
  ['hidden-shown', 'hidden parts of the page are displayed', [['[hidden] { display: none !important; }\n', '']], 'page.css'],
  ['pending-forgotten', 'a root is kept as registered before the witness has it', [['joining, registered: false }', 'joining, registered: true }']], 'page.js'],
  ['no-retry-on-load', 'a pending registration is not retried when the page loads', [['\nif (unregistered()) register()\n', '\n']], 'page.js'],
  ['fingerprint-not-shown', 'the joining device shows no fingerprint to compare', [["    $('join-fingerprint').textContent = fingerprint(root.id)\n", '']], 'page.js'],
  ['fingerprint-unchecked', 'the adding device shows no fingerprint of the root it signs in', [["    $('add-fingerprint').textContent = fingerprint(c.added)\n", '']], 'page.js'],
  ['stored-any-form', 'whatever storage holds is taken as the root', [['  const r = checkRoot(x.text, { rpId })\n  if (!r.ok) return null\n', '  return x\n']], 'records.js'],
  ['stored-id-trusted', "a stored root's id is taken from storage, not its record", [['  return { ...x, id: r.id }\n', '  return x\n']], 'records.js'],
  ['create-over-stored', 'a create in a stale tab overwrites the stored identity', [['  if (now !== null) { root = now; show(); return }\n', '']], 'page.js'],
  ['tabs-not-followed', 'what another tab stores is not followed', [["    store.watch(() => refresh().then(() => { withdraw(); show(); notice() }, fail))\n", ""]], 'page.js'],
  ['framed-acts', 'framed, the page still offers its actions', [['const FRAMED = window.top !== window.self', 'const FRAMED = false']], 'page.js'],
  ['origin-unchecked', 'served under another origin, the page still acts', [['  : location.origin !== ORIGIN ?', '  : false ?']], 'page.js'],
  ['cosign-not-kept', 'a co-signature is sent without being kept, so a lost answer loses it', [["    if (!await keepRoot(mine, (kept) => ({ ...kept, cosigned: rootSigned(c.payload, mine.id, a) }))) return\n", "    root = { ...root, cosigned: rootSigned(c.payload, mine.id, a) }\n"]], 'page.js'],
  ['cosign-no-retry-on-load', 'a kept co-signature is not sent again when the page loads', [['\nif (root?.cosigned !== undefined) cosign()\n', '\n']], 'page.js'],
  ['outbox-sent-framed', 'framed, the page still sends what it kept', [["if (REFUSAL === undefined) {\n  try {\n", "if (true) {\n  try {\n"]], 'page.js'],
  ['cosign-kept-after', 'a co-signature the witness took stays in the outbox', [["keepRoot(r, ({ cosigned, ...rest }) => ({ ...rest, identity, joining: false, registered: true }))", "keepRoot(r, (rest) => ({ ...rest, identity, joining: false, registered: true }))"]], 'page.js'],
  ['cosigned-trusted', 'a stored co-signature is sent whatever it is', [["  if (x.cosigned !== undefined && (x.joining !== true || cosignedIdentity(x.cosigned, r.id) === undefined)) return null\n", '']], 'records.js'],
  ['remember-unbounded', 'the remembered list grows without limit', [['worker].slice(-MAX_WORKERS)', 'worker]']], 'records.js'],
  ['remember-drops-newest', 'past its limit the list drops the worker just remembered, not the oldest', [['worker].slice(-MAX_WORKERS)', 'worker].slice(0, MAX_WORKERS)']], 'records.js'],
  ['renew-unbounded', 'more than eight workers are put under one assertion', [['  if (workers.length < 1 || workers.length > MAX_BATCH) throw', '  if (workers.length < 1) throw']], 'records.js'],
  ['renew-covers-unsorted', "a renewal's covers are in the order listed", [['  const covers = delegations.map((d) => d.id).sort()\n', '  const covers = delegations.map((d) => d.id)\n']], 'records.js'],
  ['workers-any-form', 'whatever storage holds is taken as a worker', [['    const w = workerOf(e)\n', '    const w = e ?? undefined\n']], 'records.js'],
  ['renew-selection-keeps-review', 'a change of selection leaves the reviewed renewal signable', [["else unticked.add(slot(w)); withdraw() })", "else unticked.add(slot(w)) })"]], 'page.js'],
  ['renew-late-signature-kept', 'a renewal signed after a change of selection is handed over', [["    if (pending.renewal !== r) return // withdrawn while the passkey was asked\n", ""], ["    if (await changedElsewhere() || pending.renewal !== r || lapsed(r.delegations)) return\n", "    if (await changedElsewhere() || lapsed(r.delegations)) return\n"]], 'page.js'],
  ['renew-unticked', 'a worker that was unticked is renewed', [['    const chosen = workers.filter((w) => !unticked.has(slot(w)))\n', '    const chosen = workers\n']], 'page.js'],
  ['review-wait-keeps', 'a review edited while the witness is asked is shown all the same', [["    if (asked !== withdrawals) return // withdrawn while the witness was asked\n    const r = delegations(", "    const r = delegations("]], 'page.js'],
  ['renew-wait-keeps', 'a renewal changed while the witness is asked is shown all the same', [["    if (asked !== withdrawals) return // withdrawn while the witness was asked\n    const r = renewals(", "    const r = renewals("]], 'page.js'],
  ['withdrawals-uncounted', 'a withdrawal is not counted, so a waiting review goes on', [['  withdrawals++\n', '']], 'page.js'],
  ['reticked', 'a list drawn again ticks what was unticked', [['  for (const s of unticked) if (!listed.has(s)) unticked.delete(s)\n', '  unticked.clear()\n']], 'page.js'],
  ['untick-outlives-entry', 'a forgotten worker authorised again comes back unticked', [['  for (const s of unticked) if (!listed.has(s)) unticked.delete(s)\n', '']], 'page.js'],
  ['stored-key-unchecked', 'a stored worker whose key is not a key is kept', [[' || !checkEd25519Key(x.subject).ok) return undefined', ') return undefined']], 'records.js'],
  ['workers-change-keeps-review', "another tab's change of the workers leaves a review signable", [["refresh().then(() => { withdraw(); show(); notice() }, fail)", "refresh().then(() => { show(); notice() }, fail)"]], 'page.js'],
  ['renew-partly-shown', 'a renewal signs delegations it does not show (I4)', [["    $('renew-list').replaceChildren(...r.delegations.map((d) =>", "    $('renew-list').replaceChildren(...r.delegations.slice(0, 1).map((d) =>"]], 'page.js'],
  ['renew-partly-signed', 'the assertion does not cover every renewed delegation', [['    const a = (await signed(r.covers)).assertion\n', '    const a = (await signed([r.covers[0]])).assertion\n']], 'page.js'],
  ['renew-unauthorised', 'a passkey still joining is offered workers to renew', [["  $('renew').hidden = root === null || joining || workers.length === 0\n", "  $('renew').hidden = root === null || workers.length === 0\n"]], 'page.js'],
  ['worker-not-remembered', 'an authorised worker is not kept for renewal', [["    if (await keepWorkers((list) => given.reduce((l, w) => remember(l, w), list), seen, () => pending.delegation === r) !== 'saved') return\n", ""]], 'page.js'],
  ['stale-list-written', "a tab not yet told of another's change writes its own list over it", [["      return { value: { rev: revOf(now) + 1, workers: change(workersOf(now)) } }\n", "      return { value: { rev: revOf(now) + 1, workers: change(workers) } }\n"]], 'page.js'],
  ['unsaved-unsaid', 'a change that could not be saved is shown as made', [["  } catch {\n    outcome = 'unsaved'\n    await refresh()\n  }\n", "  } catch {\n    workers = change(workers)\n  }\n"]], 'page.js'],
  ['stale-review-signed', 'a worker reviewed before another tab changed the workers is signed', [["  if (r === null || lapsed(r.delegations) || await changedElsewhere()) return\n  $('error').textContent = ''\n  // The application that asked for this worker\'s key", "  if (r === null || lapsed(r.delegations)) return\n  $('error').textContent = ''\n  // The application that asked for this worker\'s key"]], 'page.js'],
  ['stale-renewal-signed', 'a renewal reviewed before another tab changed the workers is signed', [["  if (r === null || lapsed(r.delegations) || await changedElsewhere()) return\n  $('error').textContent = ''\n  try {\n", "  if (r === null || lapsed(r.delegations)) return\n  $('error').textContent = ''\n  try {\n"]], 'page.js'],
  ['change-while-signing-kept', 'a worker signed while another tab changed the workers is handed over', [["    if (await keepWorkers((list) => given.reduce((l, w) => remember(l, w), list), seen, () => pending.delegation === r) !== 'saved') return\n", "    if (await keepWorkers((list) => given.reduce((l, w) => remember(l, w), list), undefined, () => pending.delegation === r) !== 'saved') return\n"]], 'page.js'],
  ['renew-change-while-signing-kept', 'a renewal signed while another tab changed the workers is handed over', [["    if (await changedElsewhere() || pending.renewal !== r || lapsed(r.delegations)) return\n", "    if (pending.renewal !== r || lapsed(r.delegations)) return\n"]], 'page.js'],
  ['expired-signed', 'a worker whose review has expired is signed', [["  if (r === null || lapsed(r.delegations) || await changedElsewhere()) return\n  $('error').textContent = ''\n  // The application that asked for this worker\'s key", "  if (r === null || await changedElsewhere()) return\n  $('error').textContent = ''\n  // The application that asked for this worker\'s key"]], 'page.js'],
  ['expired-handed-over', 'a worker whose review expired while the passkey was asked is handed over', [["    if (pending.delegation !== r || lapsed(r.delegations)) return // withdrawn while the passkey was asked\n", "    if (pending.delegation !== r) return // withdrawn while the passkey was asked\n"]], 'page.js'],
  ['renew-expired-signed', 'a renewal whose review has expired is signed', [["  if (r === null || lapsed(r.delegations) || await changedElsewhere()) return\n  $('error').textContent = ''\n  try {\n", "  if (r === null || await changedElsewhere()) return\n  $('error').textContent = ''\n  try {\n"]], 'page.js'],
  ['renew-expired-handed-over', 'a renewal that expired while the passkey was asked is handed over', [["    if (await changedElsewhere() || pending.renewal !== r || lapsed(r.delegations)) return\n", "    if (await changedElsewhere() || pending.renewal !== r) return\n"]], 'page.js'],
  ['expiry-of-the-longest', 'a renewal is signed while any one of its delegations is unexpired', [['  if (delegations.every((d) => Math.floor(Date.now() / 1000) < d.body.exp)) return false\n', '  if (delegations.some((d) => Math.floor(Date.now() / 1000) < d.body.exp)) return false\n']], 'page.js'],
  ['unsaved-handed-over', 'a worker whose remembering could not be saved is handed over', [["    if (await keepWorkers((list) => given.reduce((l, w) => remember(l, w), list), seen, () => pending.delegation === r) !== 'saved') return\n", "    if (await keepWorkers((list) => given.reduce((l, w) => remember(l, w), list), seen, () => pending.delegation === r) === 'changed') return\n"]], 'page.js'],
  ['add-handoff-restored', "an added passkey's hand-off is shown after it was withdrawn", [["    if (pending.change !== c) return\n    $('add-handoff').value", "    $('add-handoff').value"]], 'page.js'],
  ['store-read-then-write', 'an update reads in one transaction and writes in another, so tabs overwrite each other', [["      const r = await transact('readwrite', { durability: 'strict' }, (values, done, fail) => {\n        const got = values.get(key)\n        got.onsuccess = () => {\n          const now = read(got.result)\n", "      const before = await this.get(key)\n      const r = await transact('readwrite', { durability: 'strict' }, (values, done, fail) => {\n        const got = values.get(key)\n        got.onsuccess = () => {\n          const now = before\n"]], 'store.js'],
  ['store-failure-is-absence', 'a transaction that fails is reported as an absent key', [["    tx.onabort = () => reject(error ?? tx.error ?? new DOMException('the transaction was aborted', 'AbortError'))\n", '    tx.onabort = () => resolve({ absent: true })\n']], 'store.js'],
  ['store-reports-before-commit', 'an update is reported when its request succeeds, before its transaction commits', [['(r) => { result = r }, (e) =>', '(r) => { result = r; resolve(r) }, (e) =>']], 'store.js'],
  ['store-not-durable', 'an update is reported before it is asked to be durable', [["transact('readwrite', { durability: 'strict' }, ", "transact('readwrite', undefined, "]], 'store.js'],
  ['store-answer-unchecked', "a change's answer is stored whatever its form", [['            const next = answer(change(now))\n', '            const next = change(now)\n']], 'store.js'],
  ['store-tells-unchanged', 'other tabs are told of an update that changed nothing', [['      if (r.changed) channel.postMessage(key)\n', '      channel.postMessage(key)\n']], 'store.js'],
  ['store-tells-nobody', 'other tabs are not told of a committed update', [['      if (r.changed) channel.postMessage(key)\n', '']], 'store.js'],
  ['root-overwritten', "a root is stored over another tab's", [['    made = same(r, mine)\n', '    made = true\n']], 'page.js'],
  ['keep-identity-blind', 'a root held now for another identity is changed as if it were the one decided for', [['    made = same(r, mine)\n', '    made = r?.id === mine?.id\n']], 'page.js'],
  ['unknown-after-read', 'a 404 for an identity whose records were read here takes its notice down unsaid', [["    failed = (e.unknown !== true || answered.has(askedOf(r))) && e.message", "    failed = e.unknown !== true && e.message"]], 'page.js'],
  ['unknown-after-no-answer', 'a second 404 after a read takes the notice down unsaid', [["    records = null\n    failed =", "    records = null\n    answered.clear()\n    failed ="]], 'page.js'],
  ['rollback-silent', 'records that leave out a notice read before are taken as its end', [["    if (!taken(r, records)) throw new Error() // a notice read before is left out: no answer either\n", '']], 'page.js'],
  ['withheld-when-shown', 'records that still give the notice are taken as leaving it out', [["  if (before === null || currentMembership(records, ctx).recovering?.record === before.record) return false\n", "  if (before === null) return false\n"]], 'records.js'],
  ['cosign-unfollowed', "a joining passkey co-signs a change that does not follow the identity's membership", [["    if (c.body.prev !== now.membership && !(now.pending && c.id === now.membership)) throw new Error(\"that change does not follow the identity's current membership\")\n", '']], 'page.js'],
  ['cosign-removes-unsaid', 'a joining passkey is not told the passkeys a change removes', [["$('cosign-removed').textContent = listed(before.filter((x) => !c.body.roots.includes(x)))", "$('cosign-removed').textContent = 'none'"]], 'page.js'],
  ['answered-one-slot', "an answer about another root forgets what was read of this one", [["  if (records !== null) answered.set(askedOf(r), records)\n", "  if (records !== null) { answered.clear(); answered.set(askedOf(r), records) }\n"]], 'page.js'],
  ['signin-unasked', 'the sign-in shortcut signs without asking about a recovery', [["  notice()\n  for (let p; p !== latest;) { p = latest; await p }\n  if (unsaid(before)) return\n", "  if (unsaid(before)) return\n"]], 'page.js'],
  ['signin-stops-always', 'the sign-in shortcut stops at a recovery already shown', [["  if (now === null || now === before) return false\n", "  if (now === null) return false\n"]], 'page.js'],
  ['recheck-over-membership', 'a recheck counts what a party signed over the membership, at any time', [["shows(p, t, { record: code, rpId, origin: ORIGIN })", "shows(p, t, { record: current.membership, rpId, origin: ORIGIN })"]], 'page.js'],
  ['recheck-code-reused', 'a recheck code counts again after it was used', [["    recheckCode = freshValue()\n", '']], 'page.js'],
  ['cosign-settled', 'a joining passkey is shown a change that has already settled, as if it asked a signature', [["!(now.pending && c.id === now.membership)", "c.id !== now.membership"]], 'page.js'],
  ['signin-overtaken', 'a sign-in whose check another overtook signs on what it read before', [["  notice()\n  for (let p; p !== latest;) { p = latest; await p }\n", "  await notice()\n"]], 'page.js'],
  ['discover-unseeded', 'records read when a passkey is found bound nothing read after', [[")) && taken(r, records)) answered.set(askedOf(r), records)\n", "))) {}\n"]], 'page.js'],
  ['open-unseeded', 'records read when an identity is opened bound nothing read after', [["    if (taken(r, records)) answered.set(askedOf(r), records) // what was read of it bounds what is read next\n", '']], 'page.js'],
  ['rescue-wait-adds', 'a recovery that adds no passkey says it waits for the passkeys it adds', [["${added.length === 0 ? '' : ' and every passkey it adds'}", " and every passkey it adds"]], 'page.js'],
  ['rescue-removes-all', 'a recovery that keeps every passkey is shown removing them', [["const listed = (ids) => ids.length === 0 ? 'none' : ids.join(' ')", "const listed = (ids) => ids.join(' ')"]], 'page.js'],
  ['no-storage-acts', 'without storage the page still offers to act', [["    REFUSAL = 'This browser gave the page no storage: it can do nothing here.'\n", '']], 'page.js'],
  ['list-put-back-unseen', 'a stored list put back as it was is taken for unchanged', [["      return { value: { rev: revOf(now) + 1, workers: change(workersOf(now)) } }\n", "      return { value: { rev: revOf(now), workers: change(workersOf(now)) } }\n"], ["const text = (held) => JSON.stringify({ rev: revOf(held), workers: workersOf(held) })\n", "const text = (held) => JSON.stringify(workersOf(held))\n"]], 'page.js'],
  ['forget-reaches-new-key', "a Forget in a stale tab forgets the row's new key", [["list.filter((x) => x.agent !== w.agent || x.aud !== w.aud || x.subject !== w.subject)", "list.filter((x) => x.agent !== w.agent || x.aud !== w.aud)"]], 'page.js'],
  ['saved-late-handed-over', 'a worker that expired while it was saved is handed over', [["    if (pending.delegation !== r || lapsed(r.delegations)) return // withdrawn, or expired, while it was saved\n", "    if (pending.delegation !== r) return // withdrawn, or expired, while it was saved\n"]], 'page.js'],
  ['saved-withdrawn-handed-over', 'a worker withdrawn while it was saved is handed over', [["    if (pending.delegation !== r || lapsed(r.delegations)) return // withdrawn, or expired, while it was saved\n", "    if (lapsed(r.delegations)) return // withdrawn, or expired, while it was saved\n"]], 'page.js'],
  ['renew-read-withdrawn-handed-over', 'a renewal withdrawn while storage was read is handed over', [["    if (await changedElsewhere() || pending.renewal !== r || lapsed(r.delegations)) return\n", "    if (await changedElsewhere() || lapsed(r.delegations)) return\n"]], 'page.js'],
  ['copy-changes-review-stays', "a review stays open when the tab's copy of the workers changes under it", [["  if (text(held) !== seen && !own) withdraw()\n", ""]], 'page.js'],
  ['any-saving-keeps-review', "a saving leaves open a review that is not its own", [["adopt(held, outcome === 'saved' && reviewed !== undefined && open())", "adopt(held, outcome === 'saved' && reviewed !== undefined)"]], 'page.js'],
  ['store-open-hangs', 'a database that cannot be opened leaves the page waiting for ever', [["    opening.onerror = () => reject(opening.error)\n", ""]], 'store.js'],
  ['store-closed-still-tells', 'a closed store goes on telling its watchers', [["    channel.close()\n", ""]], 'store.js'],
  ['store-holds-on', "a store stays open when a newer page raises the database's version, holding the upgrade up", [["  db.onversionchange = db.onclose = () => {\n", "  db.onclose = () => {\n"]], 'store.js'],
  ['store-browser-close-unsaid', 'a store the browser closed is not said to be lost', [["  db.onversionchange = db.onclose = () => {\n", "  db.onversionchange = () => {\n"]], 'store.js'],
  ['store-lost-unsaid', 'a store that closed for a newer page does not say so', [["    close()\n    lost()\n", "    close()\n"]], 'store.js'],
  ['forget-leaves-review', 'a Forget leaves a review open until its saving lands, or for good if it cannot be saved', [["forget.addEventListener('click', () => { withdraw(); keepWorkers(", "forget.addEventListener('click', () => { keepWorkers("]], 'page.js'],
  ['renew-withdrawn-reads-storage', 'a renewal withdrawn while the passkey was asked goes on to read storage, and speaks of a change', [["    if (pending.renewal !== r) return // withdrawn while the passkey was asked\n", ""]], 'page.js'],
  ['lost-store-review-stays', "a review stays open in a page whose store was lost", [["    store = await openStore('muid', () => {\n      withdraw()\n", "    store = await openStore('muid', () => {\n"]], 'page.js'],
  ['lost-store-still-offers', "a page whose store was lost goes on offering what it cannot keep", [["      REFUSAL = 'A newer version of this page has taken its storage, or the browser has cleared it: reload this page.'\n", ""]], 'page.js'],
  ['add-wait-keeps', "a new passkey's review edited while the witness is asked is shown all the same", [["    if (asked !== withdrawals) return // withdrawn while the witness was asked\n    const c = addRoot(", "    const c = addRoot("]], 'page.js'],
  // The worker form's refusals under their fields (muid#277): shown at the page's foot, left after an edit, the key's
  // length not said, a paste not trimmed.
  ['field-error-at-foot', "a refusal of the worker form is shown at the page's foot", [["  if (!FIELDS.includes(e.field)) return fail(e)\n", "  return fail(e)\n"]], 'page.js'],
  ['field-error-kept', 'a refusal under a field stays after an edit', [["  for (const id of FIELDS) { $(`${id}-error`).textContent = ''; $(`${id}-error`).hidden = true }\n", '']], 'page.js'],
  ['field-not-focused', 'the refused field is not focused', [["  $(e.field).focus()\n", '']], 'page.js'],
  ['key-length-unsaid', "a key of the wrong length is not told how long it was", [["${subject.length} ${subject.length === 1 ? 'was' : 'were'} given", "given"]], 'records.js'],
  ['paste-untrimmed', 'a pasted key keeps its spaces and line breaks', [["pasted.replace(/\\s/g, '')", 'pasted']], 'page.js'],
  ['paste-key-ends-only', 'a pasted key loses only the space around it', [["pasted.replace(/\\s/g, '')", 'pasted.trim()']], 'page.js'],
  ['paste-others-untrimmed', 'other pasted fields keep the space around them', [[": pasted.trim(), el.selectionStart", ": pasted, el.selectionStart"]], 'page.js'],
  // Worker requests (muid#277, 180 days by Peter's decision): their cap, the sign-in's, the secret, and `asks`.
  ['worker-days-unbounded', 'a worker request may ask for more than 180 days', [["r.days > (worker ? MAX_LIFETIME / 86_400 : entry !== undefined ? FIRST_PARTY_DAYS : SIGNIN_DAYS)", "r.days > (worker ? 10_000 : entry !== undefined ? FIRST_PARTY_DAYS : SIGNIN_DAYS)"]], 'records.js'],
  ['signin-days-180', 'a sign-in request may ask for 180 days', [["r.days > (worker ? MAX_LIFETIME / 86_400 : entry !== undefined ? FIRST_PARTY_DAYS : SIGNIN_DAYS)", "r.days > MAX_LIFETIME / 86_400"]], 'records.js'],
  ['first-party-any-return', 'a request is first-party whatever its return address', [["e.days === r.days &&\n  e.returns.includes(r.return) &&", "e.days === r.days &&\n  true &&"]], 'records.js'],
  ['first-party-no-consent-box', 'a third-party request is given the secret without its box', [["(request.firstParty === true || $('give-secret').checked)", "true"]], 'page.js'],
  ['worker-any-value', 'any value of `worker` is taken as one', [["if (worker && (r.worker !== true || Object.hasOwn(r, 'seal_to'))) throw refused", "if (worker && Object.hasOwn(r, 'seal_to')) throw refused"]], 'records.js'],
  ['worker-with-secret', 'a worker request may ask for a secret', [["if (worker && (r.worker !== true || Object.hasOwn(r, 'seal_to'))) throw refused", "if (worker && r.worker !== true) throw refused"]], 'records.js'],
  ['asks-any-scope', 'a worker request is answered whatever scopes were signed', [[" && b.scopes.every((s) => request.scopes.includes(s))", '']], 'records.js'],
  ['asks-any-lifetime', 'a worker request is answered however long the delegation', [["b.exp - b.nbf <= request.days * 86_400", 'true']], 'records.js'],
  ['asks-any-agent', 'a worker request is answered for another agent', [["(b.agent === request.agent && ", '(']], 'records.js'],
  ['asks-any-audience', 'a worker request is answered at another audience', [[" && b.aud === auds[i]", '']], 'records.js'],
  ['asks-key-only', 'a worker request is answered for its key alone, as a sign-in', [["(request.worker !== true || (", '(true || (']], 'records.js'],
  ['expiry-iso', 'the review shows the expiry as an ISO string', [["    $('show-exp').textContent = plainTime(d.body.exp * 1000)\n", "    $('show-exp').textContent = new Date(d.body.exp * 1000).toISOString()\n"]], 'page.js'],
  ['late-refusal-shown', "a refusal of a worker's review already withdrawn is shown", [["    $('review-panel').hidden = false\n  } catch (e) { if (asked === withdrawals) failField(e) }", "    $('review-panel').hidden = false\n  } catch (e) { failField(e) }"]], 'page.js'],
  ['renew-late-refusal-shown', "a refusal of a renewal already withdrawn is shown", [["    $('renew-panel').hidden = false\n  } catch (e) { if (asked === withdrawals) fail(e) }", "    $('renew-panel').hidden = false\n  } catch (e) { fail(e) }"]], 'page.js'],
  ['add-late-refusal-shown', "a refusal of a new passkey's review already withdrawn is shown", [["    $('add-panel').hidden = false\n  } catch (e) { if (asked === withdrawals) fail(e) }", "    $('add-panel').hidden = false\n  } catch (e) { fail(e) }"]], 'page.js'],
  ['create-loser-registers', "a Create that found another tab's root there goes on to register it", [["    if (!await keepRoot(null, () => ({ ...r, credential: b64u(c.rawId), joining, registered: false }))) return true\n", "    await keepRoot(null, () => ({ ...r, credential: b64u(c.rawId), joining, registered: false }))\n"]], 'page.js'],
  ['registration-marks-any-root', 'a registration marks whatever root the tab holds when the witness answers', [["keepRoot(r, (kept) => ({ ...kept, registered: true }))", "keepRoot(root, (kept) => ({ ...kept, registered: true }))"]], 'page.js'],
  ['registration-said-unmade', 'a registration is said to be made when its root was no longer there', [["    if (await keepRoot(r, (kept) => ({ ...kept, registered: true }))) $('status').textContent", "    await keepRoot(r, (kept) => ({ ...kept, registered: true })); $('status').textContent"]], 'page.js'],
  ['cosign-sent-unkept', 'a co-signature that could not be kept is sent all the same', [["    if (!await keepRoot(mine, (kept) => ({ ...kept, cosigned: rootSigned(c.payload, mine.id, a) }))) return\n", "    await keepRoot(mine, (kept) => ({ ...kept, cosigned: rootSigned(c.payload, mine.id, a) }))\n"]], 'page.js'],
  ['cosign-marks-any-root', "a co-signature the witness took makes whatever root the tab holds the identity's", [["keepRoot(r, ({ cosigned, ...rest })", "keepRoot(root, ({ cosigned, ...rest })"]], 'page.js'],
  ['cosign-said-unmade', 'a co-signing is said to be done when its root was no longer there', [["    if (await keepRoot(r, ({ cosigned, ...rest }) => ({ ...rest, identity, joining: false, registered: true }))) {\n", "    await keepRoot(r, ({ cosigned, ...rest }) => ({ ...rest, identity, joining: false, registered: true })); {\n"]], 'page.js'],
  ['forget-keeps', 'a forgotten worker stays listed', [["keepWorkers((list) => list.filter((x) => x.agent !== w.agent || x.aud !== w.aud || x.subject !== w.subject))", "keepWorkers((list) => list)"]], 'page.js'],
  ['forget-every-audience', "forgetting a worker at one audience forgets it at the others", [["list.filter((x) => x.agent !== w.agent || x.aud !== w.aud || x.subject !== w.subject)", "list.filter((x) => x.agent !== w.agent)"]], 'page.js'],
  ['old-key-renewable', "an agent's replaced key stays remembered for renewal (issue #70)", [['(old.subject !== worker.subject || old.aud === worker.aud)', '(old.subject === worker.subject && old.aud === worker.aud)']], 'records.js'],
  ['old-key-elsewhere', "an agent's replaced key stays remembered at its other audiences", [['(old.subject !== worker.subject || old.aud === worker.aud)', 'old.aud === worker.aud']], 'records.js'],
  ['two-keys-renewed', 'a renewal signs one agent under two keys', [["  if (workers.some((w) => workers.some((v) => v.agent === w.agent && v.subject !== w.subject))) throw new Error('an agent is listed with two keys')\n", '']], 'records.js'],
  ['retires-unsaid', 'a review does not say that it replaces a remembered key', [["    $('show-retires').textContent = old.length === 0 ? '' : `", "    $('show-retires').textContent = true ? '' : `"]], 'page.js'],
  ['retires-left-over', 'a review says a key is replaced when none is', [["    $('show-retires').textContent = old.length === 0 ? '' : `", "    if (old.length > 0) $('show-retires').textContent = `"]], 'page.js'],
  ['registered-not-saved', 'a registration that succeeded is not saved, so it is sent again', [["    if (await keepRoot(r, (kept) => ({ ...kept, registered: true }))) $('status').textContent = 'Registered with the witness.'\n", "    root = { ...root, registered: true }\n"]], 'page.js'],
]

function run (dir) {
  const { NODE_TEST_CONTEXT, ...env } = process.env
  return new Promise((resolve) => {
    const child = start(['--test', '--test-reporter=tap', `--test-timeout=${TEST_TIMEOUT}`, '--test-force-exit', ...SUITE], { env: { ...env, MUID_ID_DIR: dir, MUID_FAIL_FAST: '1' }, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    // A suite that never ends is reported as one that did not run normally, rather than holding up every other twin.
    const stop = setTimeout(() => end(child), 900_000)
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    child.on('close', (code) => {
      clearTimeout(stop)
      const count = (k) => Number((out.match(new RegExp(`^# ${k} (\\d+)`, 'm')) ?? [])[1] ?? NaN)
      // The tail of the output goes with the result, so a suite that did not run normally says why.
      resolve({ code, pass: count('pass'), fail: count('fail'), failed: (out.match(/^\s*not ok \d+ - .+$/gm) ?? []).map((l) => l.trim()), tail: out.slice(-2000) })
    })
  })
}

const sources = Object.fromEntries(FILES.map((f) => [f, readFileSync(join(ROOT, 'id', f), 'utf8')]))
const root = mkdtempSync(join(tmpdir(), 'muid-id-twins-'))

function generate (name, edits, file) {
  const base = join(root, name)
  const dir = join(base, 'id')
  mkdirSync(dir, { recursive: true })
  symlinkSync(join(ROOT, 'src'), join(base, 'src'))
  symlinkSync(join(ROOT, 'node_modules'), join(base, 'node_modules'))
  for (const f of FILES) {
    let text = sources[f]
    for (const [find, replace] of f === file ? edits : []) {
      const n = text.split(find).length - 1
      assert.equal(n, 1, `twin ${name}: target must occur exactly once in id/${f}, found ${n}: ${JSON.stringify(find)}`)
      text = text.replace(find, () => replace)
    }
    writeFileSync(join(dir, f), text)
  }
  return dir
}

test('id page broken twins', { timeout: 7_200_000 }, async (t) => {
  try {
    // MUID_TWIN_TARGETS_ONLY=1 makes every twin, each checking that its targets occur once, and runs none: every
    // pull request does this (tests/guards/twin-targets.test.mjs), the twins themselves running nightly.
    if (process.env.MUID_TWIN_TARGETS_ONLY === '1') {
      assert.equal(TWINS.map(([name, , edits, file]) => generate(name, edits, file)).length, 222, 'twin count')
      return
    }
    await t.test('control: an unmodified copy, run from outside the repository, passes', async () => {
      const r = await run(generate('control', [], null))
      assert.equal(r.code, 0, `control: exit ${r.code}, ${r.fail} failing${r.failed?.length ? ': ' + r.failed.join('; ') : ''}`)
      assert.ok(r.pass >= 14, `control: only ${r.pass} tests ran`)
    })
    const jobs = TWINS.map(([name, why, edits, file]) => [name, why, generate(name, edits, file)])
    assert.equal(jobs.length, 222, 'twin count')
    const results = []
    const queue = part(jobs)
    assert.ok(queue.length > 0, 'this part has twins')
    const workers = Math.max(1, Math.floor(availableParallelism() / 4))
    await Promise.all(Array.from({ length: workers }, async () => {
      for (let job = queue.shift(); job; job = queue.shift()) {
        const [name, why, dir] = job
        results.push([name, why, await run(dir)])
      }
    }))
    results.sort((a, b) => jobs.findIndex((j) => j[0] === a[0]) - jobs.findIndex((j) => j[0] === b[0]))
    for (const [name, why, r] of results) {
      await t.test(`twin ${name} is caught (${why})`, () => {
        assert.notEqual(r.code, 0, `the suite passed against twin ${name}`)
        assert.ok(r.pass > 0 && r.fail > 0, `twin ${name}: the suite did not run normally (pass ${r.pass}, fail ${r.fail}); its output ended:\n${r.tail}`)
      })
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
