// The id page in Chrome, with a virtual authenticator (Chrome DevTools Protocol, WebAuthn domain): an identity is
// created, a worker authorised by one assertion, and what the page hands the worker, once the worker consents,
// verifies under the core — through the witness's head and the relying party's verifier.
import { test as nodeTest, after } from 'node:test'
import assert from 'node:assert/strict'
import { ed25519 } from '@noble/curves/ed25519.js'
import { chromium } from 'playwright-core'
import { runTags } from '../meta/tags.mjs'
import { generateKeyPairSync, createPrivateKey, createHash } from 'node:crypto'
import { p256 } from '@noble/curves/nist.js'
import { records as pageRecords } from './impl.mjs'
import { make as makeAssertion, authData, clientData, challengeFor } from '../assertion/helpers.mjs'
import { membership as membershipModule } from '../impl.mjs'
import { root as rootModule, delegation as delegationModule, assertion as assertionModule, envelope, verifier as verifierModule } from '../impl.mjs'
import { witness, witnessService, memoryHoldings, memoryLog } from '../witness/impl.mjs'
import { serve } from './serve.mjs'
import { activate, handBack } from './mutant.mjs'
import fc from 'fast-check'
import { runs } from '../runs.mjs'

const hex = (b) => Buffer.from(b).toString('hex')
const WORKER = Uint8Array.from({ length: 32 }, (_, i) => 77 + i)
const SUBJECT = hex(ed25519.getPublicKey(WORKER))
const W = Uint8Array.from({ length: 32 }, (_, i) => 120 + i)
const WITNESS = hex(ed25519.getPublicKey(W))

// Under mutation testing (the dry run included) and the broken twins (their control run included), one failing test
// settles the run, and a broken page shows itself within seconds. So there, every wait is cut to 15 s and every test to
// 60 s, and once a test fails or times out, the tests after it fail at once rather than each waiting out its limits.
// The unbroken runs use the same limits, so they are seen to suffice.
const FAIL_FAST = globalThis.__stryker__ !== undefined || process.env.MUID_FAIL_FAST === '1'
const WAIT = 15_000
let failed = false
function test (name, opts, fn) {
  if (!FAIL_FAST) return nodeTest(name, opts, fn)
  return nodeTest(name, { ...opts, timeout: Math.min(opts.timeout, 60_000) }, async (t) => {
    if (failed) throw new Error('an earlier test failed')
    // The signal is aborted when the test ends however it ends: only an abort while it is still running is a timeout.
    let running = true
    t.signal.addEventListener('abort', () => { if (running) failed = true })
    try { return await fn(t) } catch (e) { failed = true; throw e } finally { running = false }
  })
}

// A site serving the page and a witness service (in memory, its contest window a minute, its clock movable), and a
// browser with one device; `device()` adds another, with its own profile and authenticator.
// A test that fails or times out does not reach its own close: what it opened is closed when the file ends, so the
// process exits and the failure is reported. Closing a browser that has stopped answering never returns, so closing is
// given a minute: past it the hook fails, naming what was left open, and the runner's forced exit ends the file.
const opened = new Set()
const CLOSE_WITHIN = 60_000
after(async () => {
  const late = new Promise((resolve) => setTimeout(resolve, CLOSE_WITHIN, 'late').unref())
  const closed = Promise.all([...opened].map((end) => end())).then(async () => { if (shared !== undefined) await (await shared).close() })
  if (await Promise.race([closed, late]) === 'late') throw new Error(`${opened.size} browser(s) still open ${CLOSE_WITHIN / 1000}s after the last test`)
})

// One browser for the file: each test's devices are contexts of it, each with its own storage and authenticator,
// closed when the test ends. Launching one for every test was most of what a test cost.
let shared
async function open ({ init, closed = false, apps, firstParty } = {}) {
  const holder = {}
  const keys = [{ key: WITNESS, nbf: 0, exp: 4_000_000_000 }]
  const site = await serve({ witness: { handle: (r) => holder.svc.handle(r) }, witnessKeys: keys, apps, firstParty, contestWindow: 60 })
  let offset = 0
  const clock = () => Math.floor(Date.now() / 1000) + offset
  const w = witness({ rpId: 'localhost', origin: site.origin, witnessKeys: keys, key: WITNESS, sign: (b) => hex(ed25519.sign(b, W)),
    contestWindow: 60, skew: 60, maxLifetime: 2_592_000 })
  const real = witnessService({ witness: w, holdings: memoryHoldings(), log: memoryLog(), clock, headInterval: 0 })
  holder.svc = real
  shared ??= chromium.launch({ channel: 'chrome', headless: true, args: runTags() })
  const browser = await shared
  const contexts = []
  const end = async () => { opened.delete(end); await Promise.all(contexts.map((c) => c.close())); site.close() }
  opened.add(end)
  const problems = []
  const pages = []
  // Chrome warns that only ES256 is offered: deliberate (I6), and the only warning allowed.
  const ES256_ONLY = /^publicKey\.pubKeyCredParams is missing at least one of the default algorithm identifiers: ES256 and RS256\./
  function watched (page) {
    page.on('console', (m) => { if ((m.type() === 'error' || m.type() === 'warning') && !ES256_ONLY.test(m.text())) problems.push(m.text()) })
    page.on('pageerror', (e) => problems.push(String(e)))
    flying.set(page, 0)
    page.on('request', () => flying.set(page, flying.get(page) + 1))
    for (const over of ['requestfinished', 'requestfailed']) page.on(over, () => flying.set(page, flying.get(page) - 1))
    // A reload begins the page again, and with it the count of what it ran: that is handed back first. So it is
    // before the test sends the page elsewhere.
    const reload = page.reload.bind(page)
    page.reload = async (...options) => { await handBack([page]); return reload(...options) }
    const goto = page.goto.bind(page)
    page.goto = async (...to) => { await handBack([page]); return goto(...to) }
    return page
  }
  // Another tab of a device's browser: the same storage, no authenticator of its own.
  async function tab (context, url = site.origin + '/id/') {
    const page = watched(await context.newPage())
    await page.goto(url)
    pages.push(page)
    return page
  }
  async function device () {
    const context = await browser.newContext()
    contexts.push(context)
    if (FAIL_FAST) context.setDefaultTimeout(WAIT)
    await activate(context)
    await context.addInitScript(COUNT_ANSWERS)
    // The page keeps all but its everyday actions behind closed disclosures (Advanced, Its passkey is on this device already?,
    // Exactly what your passkey signs). These tests drive those actions, so each device opens them all as it loads;
    // the tests of what is shown by default open with `closed`.
    if (!closed) await context.addInitScript(OPEN_DETAILS)
    if (init !== undefined) await context.addInitScript(init)
    const page = watched(await context.newPage())
    const cdp = await context.newCDPSession(page)
    await cdp.send('WebAuthn.enable')
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })
    await page.goto(site.origin + '/id/')
    pages.push(page)
    return { context, page, cdp, authenticatorId }
  }
  const collect = () => handBack(pages)
  const first = await device()
  // What the witness itself holds, whatever the page is shown (an outage or a refusing witness stands in front of it).
  const witnessGet = async (path) => (await real.handle(new Request('http://witness' + path))).json()
  const witnessPost = async (path, body) => (await real.handle(new Request('http://witness' + path, { method: 'POST', body: JSON.stringify(body) }))).json()
  // `refusing(true)` puts a witness that refuses everything in front of the real one, as a test of the page's errors.
  const refusing = (on) => { holder.svc = on ? { handle: async () => Response.json({ ok: false, reason: 'test' }, { status: 422 }) } : real }
  // `outage('down')`: the witness is unreachable; `outage('lost')`: it takes each request, but its answer is lost.
  const outage = (kind) => {
    const unavailable = () => Response.json({ ok: false, reason: 'unavailable' }, { status: 503 })
    holder.svc = kind === 'down' ? { handle: async () => unavailable() } : kind === 'lost' ? { handle: async (r) => { await real.handle(r); return unavailable() } } : real
  }
  // `gate()`: the witness answers nothing until the function it returns is called; then it is itself again.
  const gate = () => {
    let release
    const waiting = new Promise((resolve) => { release = resolve })
    holder.svc = { handle: async (r) => { await waiting; return real.handle(r) } }
    return () => { holder.svc = real; release() }
  }
  return { site, browser, ...first, device, tab, problems, collect, keys, clock, witnessGet, witnessPost, svc: real, refusing, outage, gate, advance: (s) => { offset += s },
    close: async () => { await collect(); await end() } }
}

const OPEN_DETAILS = () => document.addEventListener('DOMContentLoaded', () => { for (const d of document.querySelectorAll('details')) d.open = true })

// The page's store (SPEC §7) read and written directly: IndexedDB, with no notice to any tab, as a tab not yet told
// of a change finds it. `held` gives a key's value (null if absent); `hold` sets it; `drop` removes it.
const direct = (page, mode, key, value) => page.evaluate(([mode, key, value]) => new Promise((resolve, reject) => {
  const opening = indexedDB.open('muid', 1)
  opening.onupgradeneeded = () => opening.result.createObjectStore('values')
  opening.onerror = () => reject(opening.error)
  opening.onsuccess = () => {
    const tx = opening.result.transaction('values', mode === 'get' ? 'readonly' : 'readwrite')
    const values = tx.objectStore('values')
    let out = null
    if (mode === 'get' || mode === 'wait') values.get(key).onsuccess = (e) => { if (e.target.result !== undefined) out = e.target.result.value }
    else if (mode === 'delete') values.delete(key)
    else values.put({ value }, key)
    tx.oncomplete = () => { opening.result.close(); resolve(out) }
    tx.onabort = () => reject(tx.error)
  }
}), [mode, key, value])
const held = (page, key) => direct(page, 'get', key)
// A designation as the page shows it (R11): its terms, then each party's commitment by its fingerprint.
const designated = (terms) => new RegExp('^' + terms + '; parties [0-9a-f]{4}( [0-9a-f]{4}){5}(, [0-9a-f]{4}( [0-9a-f]{4}){5})*$')
// Each page's requests not yet answered, counted from when it was opened.
const flying = new WeakMap()
// The page has nothing on its way, for a check that something did not happen: no request unanswered, and the page's
// tasks and every write its store had queued run since (a writing transaction that changes nothing ends after them).
// Seen so twice running, since an answer may begin a write and a write a request. Playwright's wait for the load
// state 'networkidle' is no such wait: a loaded page reached that state long ago, and it returns at once.
async function idle (page) {
  for (let quiet = 0; quiet < 2;) {
    await direct(page, 'wait', 'root')
    await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0)))
    quiet = flying.get(page) === 0 ? quiet + 1 : 0
    if (quiet === 0) await new Promise((resolve) => setTimeout(resolve, 20)) // polled again: a condition, not a time
  }
}
// As idle, for a page whose requests may be held: its tasks, and every write its store had queued, run since.
async function calm (page) {
  for (let i = 0; i < 2; i++) {
    await direct(page, 'wait', 'root')
    await page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 0)))
  }
}
// As idle, for a page whose store is held or gone, so that it cannot be read: the page's tasks run since.
const tasks = (page) => page.evaluate(() => new Promise((resolve) => setTimeout(() => setTimeout(resolve, 0), 0)))
// Each page counts its passkey's answers (refusals too) from when it is loaded, beneath whatever a test puts in front
// of the passkey: a test waits until the page has had an answer, not for a time it may have had it by.
const COUNT_ANSWERS = () => {
  globalThis.passkeyAnswers = 0
  if (navigator.credentials === undefined) return // a page with no passkeys (about:blank, an application's page)
  const get = navigator.credentials.get.bind(navigator.credentials)
  navigator.credentials.get = (o) => get(o).finally(() => { globalThis.passkeyAnswers++ })
}
const answers = (page) => page.evaluate(() => globalThis.passkeyAnswers)
// The page has had an answer from its passkey since it had `n`, and has done all that follows it: for a check that it
// did not use what it was given. (Where the store is held or gone, `then` is `tasks`.)
async function answered (page, n, then = idle) {
  await page.waitForFunction((n) => globalThis.passkeyAnswers > n, n)
  await then(page)
}
// Polls `holds` (of something outside the page: what the witness holds) until it is true. The test's own timeout is
// the only limit.
async function until (holds) {
  while (!await holds()) await new Promise((resolve) => setTimeout(resolve, 20))
}
const hold = (page, key, value) => direct(page, 'put', key, value)
const drop = (page, key) => direct(page, 'delete', key)
// A change made through the adapter from this page, as any page of the origin makes one: every tab's page is told.
const change = (page, key, value) => page.evaluate(async ([key, value]) => {
  const { openStore } = await import('/id/store.js')
  const s = await openStore('muid')
  await s.update(key, () => value === null ? { absent: true } : { value })
  s.close()
}, [key, value])
// A change made so, once the page has heard it and done what it does on hearing it. A channel opened after the page's
// own hears each message after it (a BroadcastChannel message goes to its listeners in the order they were opened),
// so the page has heard the change once this one has.
async function changeHeard (page, key, value) {
  await page.evaluate(() => {
    const c = new BroadcastChannel('muid-store:muid')
    globalThis.heard = new Promise((resolve) => { c.onmessage = () => { c.close(); resolve() } })
  })
  await change(page, key, value)
  await page.evaluate(() => globalThis.heard)
  await idle(page)
}
// A tab holds a read-write transaction open on the store, so every other operation on it waits, until freed.
const holdStoreIn = (page) => page.evaluate(() => new Promise((resolve, reject) => {
  const opening = indexedDB.open('muid', 1)
  opening.onerror = () => reject(opening.error)
  opening.onsuccess = () => {
    const tx = opening.result.transaction('values', 'readwrite')
    const values = tx.objectStore('values')
    globalThis.holding = true
    globalThis.freed = new Promise((resolve) => { tx.oncomplete = () => { opening.result.close(); resolve() } })
    const spin = () => { if (globalThis.holding) values.get('workers').onsuccess = spin }
    spin()
    resolve()
  }
}))
const freeStoreIn = (page) => page.evaluate(() => { globalThis.holding = false; return globalThis.freed })
// Tells every tab's page that a key changed, whether or not it did.
const tell = (page, key) => page.evaluate((key) => { const c = new BroadcastChannel('muid-store:muid'); c.postMessage(key); c.close() }, key)

const fieldError = (page, field) => page.waitForSelector(`#${field}-error:not([hidden])`)
const errorShown = (page) => page.waitForFunction(() => document.getElementById('error').textContent !== '')

async function createIdentity (page, name = 'test') {
  await page.fill('#name', name)
  await page.click('#create-button')
  await page.waitForSelector('#identity:not([hidden])')
  await page.waitForFunction(() => document.getElementById('status').textContent === 'Registered with the witness.')
  return { text: await page.inputValue('#root-text'), identity: await page.textContent('#identity-id') }
}

async function authorise (page, { agent = 'forecaster', subject = SUBJECT, aud = 'https://app.example', scopes = 'post read', days = '1' } = {}) {
  await page.fill('#agent', agent)
  await page.fill('#subject', subject)
  await page.fill('#aud', aud)
  await page.fill('#scopes', scopes)
  await page.fill('#days', days)
  await page.click('#review')
}

test('create an identity and authorise a worker: the core, the witness and the verifier accept the result', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const r = await createIdentity(t.page)
    const c = rootModule.checkRoot(r.text, { rpId })
    assert.equal(c.ok, true, JSON.stringify(c))
    assert.equal(r.identity, rootModule.identityOf(c.id))
    assert.equal(await t.page.isHidden('#create'), true)
    // A resident credential (a passkey), user-verified, named as the user asked; the record kept under muid.root.
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    assert.equal(credentials.length, 1)
    assert.equal(credentials[0].isResidentCredential, true)
    assert.equal(credentials[0].userName, 'test')
    assert.equal((await held(t.page, 'root')).text, r.text)

    // Surrounding spaces are not part of what is signed.
    await authorise(t.page, { agent: ' forecaster ', subject: ` ${SUBJECT} `, aud: ' https://app.example ', scopes: ' post  read ' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-agent'), 'forecaster')
    assert.equal(await t.page.textContent('#show-aud'), 'https://app.example')
    assert.equal(await t.page.textContent('#show-scopes'), 'post read')
    assert.equal(await t.page.textContent('#show-subject'), SUBJECT)
    const exp = Date.parse(await t.page.getAttribute('#show-exp', 'datetime')) / 1000
    assert.match(await t.page.textContent('#show-exp'), /^\d{1,2} [A-Z][a-z]+ \d{4} at \d{2}:\d{2} \S+$/, 'the expiry as a date a person reads')
    const said = await t.page.evaluate(() => new Date(document.getElementById('show-exp').dateTime).toLocaleString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' }))
    assert.equal(await t.page.textContent('#show-exp'), said, 'the same time as its datetime says, in the page\'s zone')
    assert.ok(Math.abs(exp - (Date.now() / 1000 + 86_400)) < 120)
    assert.equal(await t.page.isHidden('#handoff-copy'), true, 'nothing to copy before anything is handed over')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    const h = JSON.parse(await t.page.inputValue('#handoff'))
    // The Copy button puts exactly the line shown on the clipboard, and says so; a clipboard that refuses is said.
    await t.context.grantPermissions(['clipboard-read', 'clipboard-write'])
    await t.page.click('#handoff-copy')
    await t.page.waitForFunction(() => document.getElementById('status').textContent === 'Copied.')
    assert.equal(await t.page.evaluate(() => navigator.clipboard.readText()), await t.page.inputValue('#handoff'))
    await t.page.evaluate(() => { navigator.clipboard.writeText = async () => { throw new Error('the clipboard refused') } })
    await t.page.click('#handoff-copy')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'the clipboard refused')
    // Reviewing again withdraws what was handed over until it is signed again, and the button with it.
    await t.page.click('#review')
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await t.page.isHidden('#handoff-copy'), true)

    // The worker consents (D6) and has a delegation the core accepts.
    const id = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation').id
    const subject = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(id, 'hex')]), WORKER))
    const text = envelope.wrap(h.payload, { root: h.root, subject })
    const now = Math.floor(Date.now() / 1000)
    const d = delegationModule.checkDelegation(text, { rootKey: c.key, rpId, origin: t.site.origin, now, skew: 60, maxLifetime: 2_592_000 })
    assert.equal(d.ok, true, JSON.stringify(d))

    // The page registered the root with the witness, which signs a head; the worker has the witness log its
    // delegation (R10); a relying party at the audience accepts it.
    const { head } = await t.witnessGet(`/v1/identities/${r.identity}/head`)
    const { logged } = await t.witnessPost('/v1/delegations', { identity: r.identity, text })
    const v = verifierModule.verifier({ rpId, origin: t.site.origin, audience: 'https://app.example', witnessKeys: t.keys, skew: 60,
      maxLifetime: 2_592_000, maxStaleness: 86_400, maxClaimAge: 300 })
    const accepted = v.verifyDelegation({ delegation: text, root: r.text, head, logged }, { now, scope: 'post', revoked: [] })
    assert.equal(accepted.ok, true, JSON.stringify(accepted))
    assert.deepEqual(t.problems, [])

    // The identity is remembered on this browser.
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await t.page.textContent('#identity-id'), r.identity)
  } finally {
    await t.close()
  }
})

test('I4: what is shown is what is signed; any change withdraws it, and refusals are shown', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    // Room above and below the form, so that a field brought to the edge of the view and one brought to its middle differ.
    await t.page.evaluate(() => { for (const at of ['afterbegin', 'beforeend']) document.body.insertAdjacentHTML(at, `<div style="height:${2 * innerHeight}px"></div>`) })
    await authorise(t.page, { aud: 'https://App.example' })
    await fieldError(t.page, 'aud')
    assert.equal(await t.page.textContent('#aud-error'), 'the audience must be an origin, such as https://app.example')
    assert.equal(await t.page.textContent('#error'), '', 'shown under its field, not at the foot of the page')
    assert.equal(await t.page.evaluate(() => document.activeElement.id), 'aud', 'the field is focused')
    assert.ok(await t.page.evaluate(() => { const r = document.getElementById('aud-error').getBoundingClientRect(); return Math.abs((r.top + r.bottom) / 2 - innerHeight / 2) < innerHeight / 4 }), 'brought to the middle of the view, not its edge')
    assert.equal(await t.page.isHidden('#review-panel'), true)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.isHidden('#aud-error'), true, 'a review clears what was refused')
    await t.page.fill('#scopes', 'admin')
    assert.equal(await t.page.isHidden('#review-panel'), true, 'an edit withdraws the reviewed delegation')
    await t.page.evaluate(() => document.getElementById('sign').click())
    assert.equal(await t.page.isHidden('#handoff'), true, 'nothing is signed without a review')
    assert.equal(await t.page.textContent('#error'), '')
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.fill('#agent', 'scorer')
    assert.equal(await t.page.isHidden('#review-panel'), true, 'renaming the agent withdraws it too')
    await authorise(t.page, { agent: 'My agent' })
    await fieldError(t.page, 'agent')
    assert.equal(await t.page.textContent('#agent-error'), "the agent's name must be a lower-case name, such as forecaster")
    await authorise(t.page, { subject: 'x' })
    await fieldError(t.page, 'subject')
    assert.equal(await t.page.textContent('#subject-error'), "the worker's key must be an Ed25519 public key, 64 hex digits: 1 was given")
    assert.equal(await t.page.isHidden('#agent-error'), true, 'only the field refused shows a refusal')
    // A key pasted with spaces and a line break inside it (wrapped in a terminal) goes in without them, taken in by the
    // page and not the browser, and the paste is an edit: it clears the refusal. (The field is emptied first without an
    // event of its own, so that the refusal is still shown when the paste comes.)
    const paste = (id, text) => t.page.evaluate(([id, text]) => {
      const init = { bubbles: true, cancelable: true }
      if (text !== null) { init.clipboardData = new DataTransfer(); init.clipboardData.setData('text/plain', text) }
      return document.getElementById(id).dispatchEvent(new ClipboardEvent('paste', init))
    }, [id, text])
    await t.page.focus('#subject')
    await t.page.evaluate(() => { document.getElementById('subject').value = '' })
    assert.equal(await t.page.isHidden('#subject-error'), false)
    const problems = t.problems.length
    assert.equal(await paste('subject', ` ${SUBJECT.slice(0, 30)}\n  ${SUBJECT.slice(30)} \n`), false, 'the page takes the paste in, the browser does not')
    assert.equal(await t.page.inputValue('#subject'), SUBJECT)
    assert.equal(await t.page.isHidden('#subject-error'), true, 'the paste is an edit: the refusal is cleared')
    // A paste with no text in it, and one into the lifetime (a number), are left to the browser, and nothing is thrown.
    assert.equal(await paste('subject', null), true)
    assert.equal(await t.page.inputValue('#subject'), SUBJECT)
    assert.equal(await paste('days', '30'), true)
    assert.equal(t.problems.length, problems, t.problems.slice(problems).join('\n'))
    await t.page.focus('#aud')
    await t.page.evaluate(() => {
      const el = document.getElementById('aud'); el.value = ''
      const dt = new DataTransfer(); dt.setData('text/plain', '  https://app.example  https://b.example \n')
      el.dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true }))
    })
    assert.equal(await t.page.inputValue('#aud'), 'https://app.example  https://b.example', 'other fields lose only the space around them')
  } finally {
    await t.close()
  }
})

test('the assertion requires user verification: without it, nothing is handed over', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    // The passkey moves to an authenticator that cannot verify the user: asked to prefer verification it would sign
    // without; required to, it refuses.
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    await t.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: t.authenticatorId })
    const { authenticatorId } = await t.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
      hasResidentKey: true, hasUserVerification: false, automaticPresenceSimulation: true } })
    await t.cdp.send('WebAuthn.addCredential', { authenticatorId, credential: credentials[0] })
    await t.page.click('#sign')
    await t.page.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await t.page.textContent('#error'), 'Cancelled.')
    assert.equal(await t.page.isHidden('#handoff'), true)
    await refusedLate(t.page, '#sign', () => t.page.dispatchEvent('#agent', 'input'))
    await t.page.click('#review')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    // Back on an authenticator that verifies the user, signing again hands it over, and the error is gone.
    await t.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId })
    const again = await t.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })
    await t.cdp.send('WebAuthn.addCredential', { authenticatorId: again.authenticatorId, credential: credentials[0] })
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
  } finally {
    await t.close()
  }
})

test('an edit while the passkey is signing withdraws the delegation: the late signature is not handed over', { timeout: 120_000 }, async () => {
  // The passkey answers half a second late, so the edit lands while it is being asked.
  const t = await open({ init: () => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    navigator.credentials.get = async (o) => { await new Promise((resolve) => setTimeout(resolve, 500)); return get(o) }
  } })
  try {
    await createIdentity(t.page)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    const k = await answers(t.page)
    await t.page.click('#sign')
    await t.page.fill('#scopes', 'admin')
    await answered(t.page, k)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await t.page.inputValue('#handoff'), '')
    assert.equal(await kept(t.page), null, 'nor is the worker remembered (a surviving mutant)')
  } finally {
    await t.close()
  }
})

test("with another passkey for this site on the device, the identity's own signs", { timeout: 120_000 }, async () => {
  // The options the page asks with are recorded: which credential signs when none is named is the browser's choice.
  const t = await open({ init: () => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    navigator.credentials.get = (o) => { globalThis.asked = o.publicKey.allowCredentials.map((c) => [c.type, btoa(String.fromCharCode(...new Uint8Array(c.id)))]); return get(o) }
  } })
  try {
    // Other passkeys for this site, held before and after the identity's own.
    const add = (n) => t.cdp.send('WebAuthn.addCredential', { authenticatorId: t.authenticatorId, credential: { credentialId: Buffer.from(`other passkey ${n}`).toString('base64'),
      isResidentCredential: true, rpId: 'localhost', userHandle: Buffer.from(`other ${n}`).toString('base64'), signCount: 0,
      privateKey: generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64') } })
    await add(1)
    const r = await createIdentity(t.page)
    await add(2)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    const h = JSON.parse(await t.page.inputValue('#handoff'))
    const own = (await held(t.page, 'root')).credential
    assert.deepEqual(await t.page.evaluate(() => globalThis.asked), [['public-key', Buffer.from(own, 'base64url').toString('base64')]])
    const key = rootModule.checkRoot(r.text, { rpId: 'localhost' }).key
    const id = h.root.covers[0]
    assert.deepEqual({ ...assertionModule.checkRootAssertion(h.root, { record: id, rpId: 'localhost', origin: t.site.origin, key }) }, { ok: true })
  } finally {
    await t.close()
  }
})

test('an unreadable stored identity is forgotten: the page offers to create one', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await t.page.waitForSelector('#create:not([hidden])')
    for (const unreadable of ['{', 7, [], { identity: 'x' }]) {
      await hold(t.page, 'root', unreadable)
      await t.collect()
      await t.page.reload()
      await t.page.waitForSelector('#create:not([hidden])')
    }
    await t.page.waitForSelector('#create:not([hidden])')
    assert.equal(await t.page.isHidden('#identity'), true)
    assert.equal(await t.page.isHidden('#authorise'), true)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('a stored root of the wrong form is forgotten, not shown; what is stored for the workers and is no list of them is none', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await t.page.waitForSelector('#create:not([hidden])')
    await hold(t.page, 'root', { identity: '<b>x</b>', text: 5 })
    await hold(t.page, 'workers', null)
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#create:not([hidden])')
    assert.equal(await t.page.isHidden('#identity'), true)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// SPEC §7: the page keeps what it keeps through its storage adapter. Without storage it offers nothing, and says so.
test('a browser that gives the page no storage is told so, and offered nothing', { timeout: 120_000 }, async () => {
  const t = await open({ init: () => { IDBFactory.prototype.open = () => { throw new DOMException('no', 'SecurityError') } } })
  try {
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'This browser gave the page no storage: it can do nothing here.')
    for (const id of ['create', 'identity', 'authorise', 'renew', 'add-root', 'joining']) assert.equal(await t.page.isHidden('#' + id), true, id)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Two versions of the page in one browser (model/STATE.md): a page of a later version raises the database's version,
// and this one's store is closed (the standard's `versionchange`). It then offers nothing, whatever it had open, and
// says to reload; the same code loaded again is refused the raised database, so it never writes a later form's data.
test('a page whose storage a newer version of the page has taken withdraws what is open, offers nothing and says so', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    // A signature asked for before the loss and given after it: nothing can be kept, and the page still says why.
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { const c = await get(o); globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return c }
    })
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    const raised = await t.page.evaluate(() => new Promise((resolve) => {
      const o = indexedDB.open('muid', 2)
      o.onblocked = () => resolve('blocked')
      o.onsuccess = () => { o.result.close(); resolve('raised') }
    }))
    assert.equal(raised, 'raised')
    await t.page.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await t.page.textContent('#error'), 'A newer version of this page has taken its storage, or the browser has cleared it: reload this page.')
    const offered = async () => { for (const id of ['create', 'identity', 'authorise', 'renew', 'add-root', 'joining', 'pending', 'review-panel', 'handoff', 'apps', 'safe', 'advanced', 'recovery-more']) assert.equal(await t.page.isHidden('#' + id), true, id) }
    await offered()
    await t.page.evaluate(() => globalThis.answer())
    await tasks(t.page) // the passkey answered before it was held: what follows the answer runs within the page's tasks
    assert.equal(await t.page.textContent('#error'), 'A newer version of this page has taken its storage, or the browser has cleared it: reload this page.')
    await offered()
    await t.collect()
    await t.page.reload()
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'This browser gave the page no storage: it can do nothing here.')
    for (const id of ['create', 'identity', 'authorise']) assert.equal(await t.page.isHidden('#' + id), true, id)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// A root is stored only while storage holds the root this tab acts for (none, when it creates one): the write and
// that check are one transaction, so two tabs creating at once keep one identity, and neither writes over the other.
test('a root another tab stored while this one was creating its own is adopted, not overwritten; nor by a later registration', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    // Another device's root, of the right form for this site, stands for what another tab stores meanwhile.
    const d = await t.device()
    const theirs = await createIdentity(d.page)
    const stored = await held(d.page, 'root')
    await t.page.evaluate(() => {
      const create = navigator.credentials.create.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.create = async (o) => { const c = await create(o); globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return c }
    })
    await t.page.bringToFront()
    await t.page.fill('#name', 'mine')
    await t.page.click('#create-button')
    await t.page.evaluate(() => globalThis.asked)
    await hold(t.page, 'root', stored)
    await t.page.evaluate(() => globalThis.answer())
    await t.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await t.page.textContent('#identity-id'), theirs.identity, 'the stored identity is the one shown')
    assert.deepEqual(await held(t.page, 'root'), stored, 'and it was not written over')
    // A registration that completes after the stored root has become another's marks nothing on it.
    const fresh = await open()
    try {
      await fresh.page.route('**/v1/records', async (route) => { await hold(fresh.page, 'root', { ...stored, registered: false }); await route.continue() })
      await fresh.page.fill('#name', 'second')
      await fresh.page.click('#create-button')
      await fresh.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, theirs.identity)
      assert.deepEqual(await held(fresh.page, 'root'), { ...stored, registered: false }, 'not marked registered by another root\'s registration')
    } finally {
      await fresh.close()
    }
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by review (#74): what a tab does after a root is stored follows the root that was stored, not what the tab
// set out to do. A Create that loses to another tab's Join registers nothing; a registration, or a co-signature,
// marks only the root it was made for.
test('a Create that adopts another tab\'s joining root registers nothing; a registration marks only its own root, though the tab was told of another', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const d = await t.device()
    const theirs = await createIdentity(d.page)
    const stored = await held(d.page, 'root')
    const joiner = { ...stored, joining: true, registered: false }
    const posted = []
    await t.page.route('**/v1/records', async (route) => { posted.push(route.request().postDataJSON()); await route.continue() })
    await t.page.evaluate(() => {
      const create = navigator.credentials.create.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.create = async (o) => { const c = await create(o); globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return c }
    })
    await t.page.bringToFront()
    await t.page.fill('#name', 'mine')
    await t.page.click('#create-button')
    await t.page.evaluate(() => globalThis.asked)
    await hold(t.page, 'root', joiner)
    await t.page.evaluate(() => globalThis.answer())
    await t.page.waitForSelector('#joining:not([hidden])')
    await idle(t.page)
    assert.deepEqual(posted, [], 'the joining root is sent to no witness')
    assert.deepEqual(await held(t.page, 'root'), joiner, 'and is kept as it was')
    assert.equal(await t.page.textContent('#status'), '')
    // A registration under way when the stored root becomes another's, and this tab is told: the other is not marked.
    const fresh = await open()
    try {
      const other = { ...stored, registered: false }
      await fresh.page.route('**/v1/records', async (route) => {
        await change(fresh.page, 'root', other)
        await fresh.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, theirs.identity)
        await route.continue()
      })
      await fresh.page.fill('#name', 'second')
      await fresh.page.click('#create-button')
      await fresh.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, theirs.identity)
      await idle(fresh.page)
      assert.deepEqual(await held(fresh.page, 'root'), other, 'not marked registered by another root\'s registration')
      assert.equal(await fresh.page.textContent('#status'), '', 'nor said to be')
    } finally {
      await fresh.close()
    }
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by review: a tab opened before the identity was made still offered to create one, and overwrote it.
test('another tab that creates an identity is followed here, and one is never created over it', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    const other = await t.tab(t.context)
    await other.waitForSelector('#create:not([hidden])')
    await t.page.bringToFront() // WebAuthn asks only a focused document
    // The other tab, told of the root, asks the witness about it at once, though its registration is still on its
    // way (the witness may hold it: scenarios 107-108); and again once it is registered (R11: a recovery under notice).
    const asks = []
    other.on('request', (r) => { if (r.method() === 'GET' && /\/records$/.test(r.url())) asks.push(r.url()) })
    const release = t.gate()
    await t.page.fill('#name', 'test')
    await t.page.click('#create-button')
    await other.waitForSelector('#identity:not([hidden])')
    await until(() => asks.length > 0) // asked while the witness is held
    release()
    await t.page.waitForFunction(() => document.getElementById('status').textContent === 'Registered with the witness.')
    const a = { text: await t.page.inputValue('#root-text'), identity: await t.page.textContent('#identity-id') }
    await until(() => asks.length > 1)
    assert.deepEqual([...new Set(asks)], [`${t.site.origin}/witness/v1/identities/${a.identity}/records`])
    await idle(other)
    // The other tab, open since before, now shows the identity and offers no create.
    await other.waitForSelector('#identity:not([hidden])')
    assert.equal(await other.textContent('#identity-id'), a.identity)
    assert.equal(await other.isHidden('#create'), true)
    // A create begun in a tab that has not yet heard of it adopts the stored identity and creates nothing.
    const stored = await held(other, 'root')
    await drop(other, 'root')
    await tell(t.page, 'root')
    await other.waitForSelector('#create:not([hidden])')
    await hold(other, 'root', stored)
    await other.click('#create-button')
    await other.waitForSelector('#identity:not([hidden])')
    assert.equal(await other.textContent('#identity-id'), a.identity)
    assert.equal((await held(t.page, 'root')).identity, a.identity, 'not overwritten')
    // A review open in the other tab is withdrawn when what is stored changes; storage cleared there is followed too.
    await other.fill('#agent', 'forecaster')
    await other.fill('#subject', SUBJECT)
    await other.fill('#aud', 'https://app.example')
    await other.fill('#scopes', 'post')
    await other.click('#review')
    await other.waitForSelector('#review-panel:not([hidden])')
    await change(t.page, 'root', { ...stored, note: 1 })
    await other.waitForSelector('#review-panel', { state: 'hidden' })
    await change(t.page, 'root', null)
    await other.waitForSelector('#create:not([hidden])')
    assert.equal(await other.isHidden('#identity'), true)
    // The witness's 404 for the root asked about before it was registered, which the browser logs, is no problem.
    assert.deepEqual(t.problems.filter((p) => !/status of 404/.test(p)), [])
  } finally {
    await t.close()
  }
})

// SPEC §8: root registration and every root-signed action happen in a top-level window. The headers refuse framing;
// here they are removed, and the framed page still offers nothing to click.
test('framed, the page offers nothing and says to open it in its own window', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    // A registration left pending (the witness was down) is not sent from a frame.
    t.outage('down')
    await t.page.fill('#name', 'test')
    await t.page.click('#create-button')
    await t.page.waitForSelector('#pending:not([hidden])')
    const identity = await t.page.textContent('#identity-id')
    t.outage(null)
    await t.context.route('**/id/**', async (route) => {
      const r = await route.fetch()
      const headers = { ...r.headers() }
      delete headers['x-frame-options']
      delete headers['content-security-policy']
      await route.fulfill({ response: r, headers })
    })
    // A page of this origin (so the frame shares its storage, unpartitioned) and no CSP of its own.
    await t.context.route(t.site.origin + '/outer', (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><body></body>' }))
    const outer = await t.tab(t.context, t.site.origin + '/outer')
    await outer.evaluate((src) => { const f = document.createElement('iframe'); f.src = src; document.body.append(f) }, t.site.origin + '/id/')
    const frame = await (await outer.waitForSelector('iframe')).contentFrame()
    await frame.waitForSelector('#error', { state: 'attached' })
    await frame.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await frame.textContent('#error'), 'This page acts only in its own window: open it directly.')
    for (const id of ['create', 'joining', 'identity', 'add-root', 'authorise']) assert.equal(await frame.isHidden('#' + id), true, id)
    await idle(outer)
    assert.deepEqual(await t.witnessGet(`/v1/identities/${identity}/records`), { ok: false, reason: 'unknown-identity' }, 'nothing registered')
    // The same page, not framed, sends the pending registration.
    await t.collect()
    await t.page.reload()
    await t.page.waitForFunction(() => document.getElementById('status').textContent === 'Registered with the witness.')
  } finally {
    await t.close()
  }
})

// SPEC §8: the rp ID and origin are deployment configuration. The same page served under another origin (here the
// server's address rather than its configured name) makes nothing, registers nothing, and says where to open it.
test('under an origin other than its configured one, the page offers nothing and says where it acts', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    const elsewhere = await t.tab(t.context, t.site.origin.replace('localhost', '127.0.0.1') + '/id/')
    await elsewhere.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await elsewhere.textContent('#error'), `This page acts only at ${t.site.origin}: open it there.`)
    for (const id of ['create', 'joining', 'identity', 'add-root', 'authorise']) assert.equal(await elsewhere.isHidden('#' + id), true, id)
    assert.equal(await t.page.isHidden('#create'), false, 'at its own origin it offers to create an identity')
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('a passkey that refuses (no user verification) is reported, and nothing is created', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await t.cdp.send('WebAuthn.setUserVerified', { authenticatorId: t.authenticatorId, isUserVerified: false })
    await t.page.click('#create-button')
    await t.page.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await t.page.textContent('#error'), 'Cancelled.')
    assert.equal(await t.page.isHidden('#identity'), true)
    assert.equal(await t.page.isHidden('#authorise'), true)
    // Allowed again, the next attempt clears the message; an empty name falls back to a default.
    await t.cdp.send('WebAuthn.setUserVerified', { authenticatorId: t.authenticatorId, isUserVerified: true })
    await createIdentity(t.page, '  ')
    assert.equal(await t.page.textContent('#error'), '')
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    assert.equal(credentials[0].userName, 'muid identity')
  } finally {
    await t.close()
  }
})

test('a second passkey: one device adds it, the other co-signs; once settled it authorises a worker the verifier accepts', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const a = await createIdentity(t.page)
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    assert.equal(await b.page.isHidden('#identity'), true)
    const bRoot = await b.page.inputValue('#join-root')
    const bId = rootModule.checkRoot(bRoot, { rpId }).id
    // Its fingerprint, to compare with what the other device shows before signing.
    const print = bId.slice(0, 24).match(/.{4}/g).join(' ')
    assert.equal(await b.page.textContent('#join-fingerprint'), print)
    // A joining passkey is never registered as an identity of its own, not even when the page loads again.
    await t.collect()
    await b.page.reload()
    await b.page.waitForSelector('#joining:not([hidden])')
    await idle(b.page)
    assert.equal((await t.witnessGet(`/v1/identities/${rootModule.identityOf(bId)}/records`)).ok, false)

    // On the first device: what is added is shown, and an edit withdraws it.
    await t.page.fill('#new-root', 'x')
    await t.page.click('#add-review')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'that is not a root record: envelope-encoding')
    await t.page.fill('#new-root', ` ${bRoot} `)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    assert.equal(await t.page.textContent('#add-added'), bId)
    assert.equal(await t.page.textContent('#add-fingerprint'), print, 'the same fingerprint as on the joining device')
    assert.equal(await t.page.textContent('#add-epoch'), '2')
    assert.equal(await t.page.textContent('#add-recovery'), 'none')
    await t.page.fill('#new-root', bRoot + ' ')
    assert.equal(await t.page.isHidden('#add-panel'), true, 'an edit withdraws the change')
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    const payload = await t.page.inputValue('#add-handoff')
    const change = envelope.open(envelope.wrap(payload, {}), 'membership')
    assert.deepEqual(Array.from(change.body.roots), [rootModule.checkRoot(a.text, { rpId }).id, bId].sort())

    // On the second device: a change that does not add it is refused; this one is shown, then co-signed.
    const elsewhere = envelope.seal('membership', { ...change.body, roots: [rootModule.checkRoot(a.text, { rpId }).id] }).payload
    await b.page.fill('#cosign-payload', elsewhere)
    await b.page.click('#cosign-review')
    await errorShown(b.page)
    assert.equal(await b.page.textContent('#error'), 'that change does not add this passkey')
    await b.page.fill('#cosign-payload', 'x')
    await b.page.click('#cosign-review')
    assert.equal(await b.page.textContent('#error'), 'that is not a membership change')
    // A change that replaces the identity's passkey with this one says so, before this passkey signs (I4, #246);
    // one that does not follow the identity's current membership is refused.
    const aId = rootModule.checkRoot(a.text, { rpId }).id
    await b.page.fill('#cosign-payload', envelope.seal('membership', { ...change.body, roots: [bId] }).payload)
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    assert.deepEqual([await b.page.textContent('#cosign-roots'), await b.page.textContent('#cosign-removed'), await b.page.textContent('#cosign-added')], [bId, aId, bId])
    const two = [bId, 'f'.repeat(64)].sort()
    await b.page.fill('#cosign-payload', envelope.seal('membership', { ...change.body, roots: two }).payload)
    await b.page.click('#cosign-review')
    await b.page.waitForFunction((t) => document.getElementById('cosign-added').textContent === t, two.join(' '))
    // Withdrawn while the witness is asked, it shows nothing of the late answer, a refusal or not.
    for (const answer of [NO_ANSWER, undefined]) {
      const asked = await holdNext(b.page, `**/v1/identities/${a.identity}/records`)
      await b.page.click('#cosign-review')
      const go = await asked()
      await b.page.fill('#cosign-payload', payload)
      await go(answer)
      await idle(b.page)
      assert.deepEqual([await b.page.textContent('#error'), await b.page.isHidden('#cosign-panel')], ['', true])
    }
    await b.page.fill('#cosign-payload', envelope.seal('membership', { ...change.body, prev: '0'.repeat(64) }).payload)
    await b.page.click('#cosign-review')
    await errorIs(b.page, "that change does not follow the identity's current membership")
    assert.equal(await b.page.isHidden('#cosign-panel'), true)
    await b.page.fill('#cosign-payload', payload)
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    assert.equal(await b.page.textContent('#cosign-identity'), a.identity)
    assert.equal(await b.page.textContent('#cosign-roots'), Array.from(change.body.roots).join(' '))
    assert.deepEqual([await b.page.textContent('#cosign-removed'), await b.page.textContent('#cosign-added')], ['none', bId], 'it adds this passkey and removes none')
    assert.equal(await b.page.textContent('#cosign-recovery'), 'none')
    await b.page.click('#cosign-sign')
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await b.page.textContent('#identity-id'), a.identity)
    // Co-signed, it is part of the identity: nothing is pending, and a reload registers nothing.
    await t.collect()
    await b.page.reload()
    await b.page.waitForSelector('#identity:not([hidden])')
    await idle(b.page)
    assert.deepEqual([await b.page.isHidden('#pending'), await b.page.textContent('#status')], [true, ''])

    // The witness anchored the change: pending; the new root has no authority until it settles.
    const held = await t.witnessGet(`/v1/identities/${a.identity}/records`)
    assert.equal(held.anchors.length, 1)
    await authorise(b.page)
    await errorShown(b.page)
    assert.equal(await b.page.textContent('#error'), 'this passkey has no authority yet: wait for the change to settle')
    t.advance(61)
    assert.equal((await t.svc.tick()).length, 1, 'the settlement, once the window has passed')

    // Now the second passkey authorises a worker, under the settled membership; the verifier accepts it.
    await authorise(b.page)
    await b.page.waitForSelector('#review-panel:not([hidden])')
    await b.page.click('#sign')
    await b.page.waitForSelector('#handoff:not([hidden])')
    const h = JSON.parse(await b.page.inputValue('#handoff'))
    const id = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    assert.equal(id.body.membership, change.id)
    const subject = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(id.id, 'hex')]), WORKER))
    const text = envelope.wrap(h.payload, { root: h.root, subject })
    const { head } = await t.witnessGet(`/v1/identities/${a.identity}/head`)
    const { logged } = await t.witnessPost('/v1/delegations', { identity: a.identity, text })
    const v = verifierModule.verifier({ rpId, origin: t.site.origin, audience: 'https://app.example', witnessKeys: t.keys, skew: 60,
      maxLifetime: 2_592_000, maxStaleness: 86_400, maxClaimAge: 300 })
    const accepted = v.verifyDelegation({ delegation: text, root: bRoot, head, logged }, { now: t.clock(), scope: 'post', revoked: [] })
    assert.equal(accepted.ok, true, JSON.stringify(accepted))
    assert.deepEqual(t.problems.filter((p) => !/status of 503 \(Service Unavailable\)$/.test(p)), [])
  } finally {
    await t.close()
  }
})

test('new here, or one on another device: the page asks before any passkey is made; asked by an app, this device joins and then answers it', { timeout: 180_000 }, async () => {
  const t = await open({ closed: true })
  try {
    const rpId = 'localhost'
    // The full page asks first, both answers side by side; the folded way in by an id stays folded.
    await t.page.waitForSelector('#create:not([hidden])')
    assert.equal(await t.page.textContent('#create h2'), 'New here, or already have an identity on another device?')
    const controls = () => t.page.evaluate(() => [...document.querySelectorAll('button, input, summary')].filter((e) => e.checkVisibility()).map((e) => e.tagName === 'SUMMARY' ? 'summary: ' + e.textContent : e.id))
    assert.deepEqual(await controls(), ['name', 'create-button', 'join-button', 'summary: Its passkey is on this device already?'])
    assert.equal(await t.page.isHidden('#request-waiting'), true)
    const a = await createIdentity(t.page)

    // A device with no passkey, sent by an app: no passkey here, and two answers.
    const request = { v: 1, agent: 'chatgpt', subject: SUBJECT, aud: 'https://node.example', scopes: ['paperstream.read'], days: 7, return: 'https://app.example/connect/', state: 'S-2' }
    const b = await t.device()
    await b.context.route('https://app.example/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))
    await b.page.goto('about:blank')
    await b.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(request)).toString('base64url'))
    await b.page.waitForSelector('#signin:not([hidden])')
    // Before a press, the answers do nothing: no passkey is made (scenario 97's rule for hidden controls).
    await b.page.evaluate(() => { document.getElementById('signin-new').hidden = false; document.getElementById('signin').hidden = true })
    await b.page.evaluate(() => document.getElementById('signin-join').click())
    await idle(b.page)
    assert.deepEqual(await held(b.page, 'root'), null)
    await b.page.evaluate(() => { document.getElementById('signin').hidden = false; document.getElementById('signin-new').hidden = true })
    await b.page.evaluate(() => document.getElementById('signin-join').click())
    await idle(b.page)
    assert.deepEqual(await held(b.page, 'root'), null)
    // A cancelled passkey leaves the sign-in view as it was.
    await b.page.click('#signin-button')
    await b.page.waitForSelector('#signin-new:not([hidden])')
    await b.cdp.send('WebAuthn.setUserVerified', { authenticatorId: b.authenticatorId, isUserVerified: false }).catch(() => {})
    await b.page.evaluate(() => { const c = navigator.credentials.create.bind(navigator.credentials); navigator.credentials.create = async () => { throw new DOMException('cancelled', 'NotAllowedError') }; globalThis.restore = () => { navigator.credentials.create = c } })
    await b.page.click('#signin-join')
    await errorIs(b.page, 'Cancelled.')
    assert.deepEqual([await b.page.isHidden('#signin'), await held(b.page, 'root')], [false, null])
    await b.page.evaluate(() => globalThis.restore())
    await b.cdp.send('WebAuthn.setUserVerified', { authenticatorId: b.authenticatorId, isUserVerified: true }).catch(() => {})

    // "Add this device to it": a joining passkey, on the full page, with what to give the other device.
    await b.page.click('#signin-join')
    await b.page.waitForSelector('#joining:not([hidden])')
    const SECTIONS = ['create', 'joining', 'identity', 'add-root', 'authorise', 'recovery', 'party', 'renew', 'request-waiting', 'request', 'signin', 'apps', 'safe', 'advanced', 'recovery-more', 'heading']
    const visible = async (page) => (await Promise.all(SECTIONS.map(async (id) => (await page.isHidden('#' + id)) ? null : id))).filter((x) => x !== null)
    assert.deepEqual(await visible(b.page), ['joining', 'heading'], 'its join alone, the request waiting')
    assert.equal((await held(b.page, 'root')).joining, true)
    const bRoot = await b.page.inputValue('#join-root')
    const bId = rootModule.checkRoot(bRoot, { rpId }).id

    // The other device adds it; this one co-signs; once settled, the app's request is shown, and answered.
    await t.page.click('summary:text-is("Add another device")')
    await t.page.fill('#new-root', bRoot)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    await b.page.fill('#cosign-payload', await t.page.inputValue('#add-handoff'))
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    await b.page.click('#cosign-sign')
    await b.page.waitForSelector('#signin:not([hidden])')
    assert.equal(await b.page.isHidden('#joining'), true, 'joined, the app\'s request is shown again')
    assert.equal(await b.page.isHidden('#signin-new'), true, 'a passkey here now: no offer to make one, or to join')
    // Not final yet: no Allow, which would be refused, but what is happening and the way back to the app.
    await b.page.waitForSelector('#signin-unsettled:not([hidden])')
    assert.equal(await b.page.textContent('#signin-unsettled'), 'Not ready on this computer yet. Go back to app.example and try again later.')
    assert.deepEqual([await b.page.isHidden('#signin-button'), await b.page.getAttribute('#signin-later', 'href'), await b.page.textContent('#status')], [true, 'https://app.example', ''])
    // Too old meanwhile: that is what is said, once.
    await b.page.evaluate((at) => history.replaceState({ requestRead: { state: 'S-2', at } }, ''), Date.now() - 16 * 60 * 1000)
    await b.page.reload()
    await b.page.waitForSelector('#signin-old:not([hidden])')
    assert.deepEqual([await b.page.isHidden('#signin-unsettled'), await b.page.isHidden('#signin-button')], [true, true])
    await b.page.evaluate((at) => history.replaceState({ requestRead: { state: 'S-2', at } }, ''), Date.now())
    // Every other device of the identity is told, at open, with when it takes effect; the one it adds is not.
    await t.page.reload()
    await t.page.waitForSelector('#change-notice:not([hidden])')
    assert.deepEqual(await Promise.all(['#change-what', '#change-when', '#change-who'].map((x) => t.page.textContent(x))),
      ['A device is being added to your identity.', 'It can sign in in about 1 minute.', "If this wasn't you, someone else can use your passkey."])
    // What can be done, in a closed Details: what is true of a change by passkeys, not of a recovery's.
    assert.deepEqual(await t.page.evaluate(() => ['change-own', 'change-recovery'].map((x) => document.getElementById(x).hidden)), [false, true])
    assert.equal(await b.page.isHidden('#change-notice'), true, 'not the device it adds')
    t.advance(61)
    assert.equal((await t.svc.tick()).length, 1)
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    await idle(t.page)
    assert.equal(await t.page.isHidden('#change-notice'), true, 'settled: nothing pending')
    // Final: the request, read minutes ago in this tab, is answered on a press.
    await b.page.reload()
    await b.page.waitForSelector('#signin-button:not([hidden])')
    assert.equal(await b.page.isHidden('#signin-unsettled'), true)
    await b.page.click('#signin-button')
    await b.page.waitForURL((u) => u.origin === 'https://app.example')
    const back = JSON.parse(Buffer.from(b.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
    assert.equal(back.state, 'S-2')
    const h = JSON.parse(back.handOff)
    const { body } = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    assert.deepEqual([body.identity, body.root, body.agent], [a.identity, bId, 'chatgpt'], 'for the identity, by this device\'s passkey')
    assert.deepEqual(t.problems.filter((p) => !/status of (404|503)/.test(p)), [])
  } finally { await t.close() }
})

test('an app\'s request is answered only within 15 minutes of this tab first reading it: a reload keeps the time, a new tab starts its own', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref'], days: 7, return: 'https://app.example/drive/', state: 'S-OLD' }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    const arrivals = []
    await t.context.route('https://app.example/**', async (route) => { arrivals.push(route.request().url()); await route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }) })
    await createIdentity(t.page)
    const late = (page) => page.evaluate(() => { const real = Date.now(); Date.now = () => real + 15 * 60 * 1000 + 1000 })
    const refused = async (page) => {
      await page.waitForSelector('#signin-old:not([hidden])')
      assert.equal(await page.textContent('#signin-old'), 'Go back to app.example and try again.')
      assert.equal(await page.textContent('#signin-title'), 'This request is too old to answer.')
      assert.equal(await page.textContent('#error'), '', 'said once')
      assert.deepEqual([await page.isHidden('#signin-button'), await page.isHidden('#signin-new')], [true, true])
      assert.equal(await page.getAttribute('#signin-back', 'href'), 'https://app.example')
      assert.equal(await page.textContent('#signin-back'), 'app.example')
      await idle(page)
      assert.equal(new URL(page.url()).origin, t.site.origin, 'nothing answered')
    }
    // Read, then reloaded: the same time, still within it, and the view as ever.
    await t.page.goto('about:blank')
    await t.page.goto(link(request))
    await t.page.waitForSelector('#signin:not([hidden])')
    const first = await t.page.evaluate(() => history.state.requestRead)
    assert.equal(first.state, 'S-OLD')
    assert.ok(Math.abs(first.at - Date.now()) < 60_000)
    await t.page.reload()
    await t.page.waitForSelector('#signin:not([hidden])')
    assert.deepEqual(await t.page.evaluate(() => history.state.requestRead), first, 'a reload keeps the time')
    assert.deepEqual([await t.page.isHidden('#signin-old'), await t.page.isHidden('#signin-button')], [true, false])
    // A time kept for another request, or one still to come, is no time of this one's: read afresh.
    for (const kept of [{ state: 'S-ELSE', at: Date.now() - 16 * 60 * 1000 }, { state: 'S-OLD', at: Date.now() + 60 * 60 * 1000 }, { state: 'S-OLD', at: 0 }]) {
      await t.page.evaluate((k) => history.replaceState({ requestRead: k }, ''), kept)
      await t.page.reload()
      await t.page.waitForSelector('#signin:not([hidden])')
      const now = await t.page.evaluate(() => history.state.requestRead)
      assert.deepEqual([now.state, Math.abs(now.at - Date.now()) < 60_000, await t.page.isHidden('#signin-old')], ['S-OLD', true, true], kept.state)
    }
    // The time passes while the page is open: the press is refused before any passkey is asked.
    await t.page.evaluate(() => { const get = navigator.credentials.get.bind(navigator.credentials); globalThis.asked = 0; navigator.credentials.get = (o) => { globalThis.asked++; return get(o) } })
    await late(t.page)
    await t.page.click('#signin-button')
    await refused(t.page)
    assert.equal(await t.page.evaluate(() => globalThis.asked), 0, 'no passkey asked')
    // Reloaded after the time: refused as it loads.
    await t.page.evaluate((at) => history.replaceState({ requestRead: { state: 'S-OLD', at } }, ''), Date.now() - 16 * 60 * 1000)
    await t.page.reload()
    await t.page.waitForSelector('#signin-old:not([hidden])')
    assert.equal(await t.page.isHidden('#signin-button'), true)
    // On the full page, the time passing between the review and the press: nothing signed, nothing answered.
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, state: 'S-FULL' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await late(t.page)
    await t.page.click('#sign')
    await errorIs(t.page, 'This request from app.example is too old to answer. Go back to app.example and try again.')
    assert.equal(await t.page.isHidden('#handoff'), true, 'nothing signed')
    await idle(t.page)
    assert.equal(new URL(t.page.url()).origin, t.site.origin)
    // The time passing while the passkey is asked: signed, but the app is given nothing.
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, state: 'S-SLOW' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      navigator.credentials.get = async (o) => { const r = await get(o); const real = Date.now(); Date.now = () => real + 15 * 60 * 1000 + 1000; return r }
    })
    await t.page.click('#signin-button')
    await refused(t.page)
    assert.equal(arrivals.length, 0)
    // A new arrival (a new tab, or the app's link followed again) is a new history entry, and a new read: answered.
    await t.page.goto('about:blank')
    await t.page.goto(link(request))
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.click('#signin-button')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.equal(arrivals.length, 1)
  } finally { await t.close() }
})

test('a co-signature is kept, and its root made the identity\'s, only for the root that signed it', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    const mine = await held(b.page, 'root')
    // Another joining root, of the right form for this site, stands for what the browser holds instead meanwhile.
    const c = await t.device()
    await c.page.click('#join-button')
    await c.page.waitForSelector('#joining:not([hidden])')
    const other = await held(c.page, 'root')
    await t.page.bringToFront()
    await t.page.fill('#new-root', await b.page.inputValue('#join-root'))
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    const payload = await t.page.inputValue('#add-handoff')
    const posted = []
    let swap = null // what another tab stores while the witness is asked
    await b.page.route('**/v1/records', async (route) => {
      posted.push(route.request().postDataJSON().type)
      if (swap !== null) {
        await change(b.page, 'root', swap)
        if (swap === other) await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, other.text)
        // From here the page's next write to its store is the one that follows the witness's answer.
        await b.page.evaluate(() => { globalThis.from = globalThis.begun })
      }
      await route.continue()
    })
    const review = async () => {
      await b.page.bringToFront()
      await b.page.fill('#cosign-payload', payload)
      await b.page.click('#cosign-review')
      await b.page.waitForSelector('#cosign-panel:not([hidden])')
    }
    // The stored root becomes another while the passkey is asked: the co-signature is not kept, and not sent.
    await b.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { const a = await get(o); navigator.credentials.get = get; globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return a }
    })
    await review()
    await b.page.click('#cosign-sign')
    await b.page.evaluate(() => globalThis.asked)
    await hold(b.page, 'root', other)
    await b.page.evaluate(() => globalThis.answer())
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, other.text)
    await idle(b.page)
    assert.deepEqual(posted, [], 'nothing is sent')
    assert.equal(await b.page.textContent('#error'), ROOT_CHANGED, 'and nothing is tried, and why is said')
    assert.deepEqual(await held(b.page, 'root'), other, 'and the root there is left as it was')
    // It becomes another after the root is read again and before the co-signature is kept: written by a transaction
    // begun as that read ends, so ahead of the keeping. It is not kept, and not sent.
    await change(b.page, 'root', mine)
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, mine.text)
    await b.page.evaluate((other) => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      const transaction = IDBDatabase.prototype.transaction
      let armed = false
      IDBDatabase.prototype.transaction = function (names, mode, options) {
        const tx = transaction.call(this, names, mode, options)
        if (armed && mode !== 'readwrite') {
          armed = false
          tx.addEventListener('complete', () => { transaction.call(this, 'values', 'readwrite').objectStore('values').put({ value: other }, 'root') })
        }
        return tx
      }
      navigator.credentials.get = async (o) => { const a = await get(o); navigator.credentials.get = get; armed = true; return a }
    }, other)
    await review()
    await b.page.click('#cosign-sign')
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, other.text)
    await idle(b.page)
    assert.deepEqual(posted, [], 'nothing is sent')
    assert.equal(await b.page.textContent('#error'), '', 'nor anything tried')
    assert.equal(await b.page.isHidden('#cosign-panel'), true, 'and the review is withdrawn')
    assert.deepEqual(await held(b.page, 'root'), other, 'and the root there is left as it was')
    // It becomes another while the witness is asked, and the tab is told: the other root is not marked.
    await change(b.page, 'root', mine)
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, mine.text)
    await review()
    swap = other
    // The page's writes to its store are counted as they begin and noted as they end, so that the one after the
    // witness's answer is waited for: until then a page that marks the wrong root has not yet done so.
    await b.page.evaluate(() => {
      globalThis.begun = 0
      globalThis.ended = -1
      const transaction = IDBDatabase.prototype.transaction
      IDBDatabase.prototype.transaction = function (names, mode, options) {
        const tx = transaction.call(this, names, mode, options)
        if (mode !== 'readwrite') return tx
        const n = globalThis.begun++
        for (const e of ['complete', 'abort']) tx.addEventListener(e, () => { globalThis.ended = Math.max(globalThis.ended, n) })
        return tx
      }
    })
    await b.page.click('#cosign-sign')
    await b.page.waitForFunction(() => globalThis.from !== undefined && globalThis.ended >= globalThis.from)
    assert.equal(await b.page.inputValue('#join-root'), other.text)
    assert.deepEqual(posted, ['membership'])
    assert.deepEqual(await held(b.page, 'root'), other, 'the other root is not made the identity\'s')
    assert.equal(await b.page.textContent('#status'), '', 'nor said to be co-signed')
    // The same, when what is stored meanwhile is this root, held for another identity: it is left so.
    await change(b.page, 'root', mine)
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, mine.text)
    await review()
    swap = { ...mine, identity: other.identity }
    await b.page.evaluate(() => { globalThis.from = undefined })
    await b.page.click('#cosign-sign')
    await b.page.waitForFunction(() => globalThis.from !== undefined && globalThis.ended >= globalThis.from)
    assert.deepEqual(posted, ['membership', 'membership'])
    assert.deepEqual(await held(b.page, 'root'), swap, 'this root, held for another identity, is not made this one\'s')
    assert.equal(await b.page.textContent('#status'), '', 'nor said to be co-signed')
    // And when it is another root, held for this root's identity: that root is not the one decided for.
    await change(b.page, 'root', mine)
    await b.page.waitForFunction((text) => document.getElementById('join-root').value === text, mine.text)
    await review()
    swap = { ...other, identity: mine.identity }
    await b.page.evaluate(() => { globalThis.from = undefined })
    await b.page.click('#cosign-sign')
    await b.page.waitForFunction(() => globalThis.from !== undefined && globalThis.ended >= globalThis.from)
    assert.deepEqual(posted, ['membership', 'membership', 'membership'])
    assert.deepEqual(await held(b.page, 'root'), swap, 'another root of this identity is not marked co-signed')
    assert.equal(await b.page.textContent('#status'), '', 'nor said to be co-signed')
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('hidden sign-in shortcuts cannot review and sign in the absence of an app request', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    // Valid form values, but there is no app request and the person has not reviewed a delegation.
    for (const [id, value] of Object.entries({ agent: 'forecaster', subject: SUBJECT,
      aud: 'https://app.example', scopes: 'post read', days: '1' })) await t.page.fill('#' + id, value)
    assert.equal(await t.page.isHidden('#signin'), true)
    assert.equal(await t.page.isHidden('#signin-new'), true)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    await t.page.evaluate(() => {
      globalThis.__hiddenSigninPrompts = 0
      navigator.credentials.get = () => {
        globalThis.__hiddenSigninPrompts++
        return Promise.reject(new Error('hidden sign-in requested a passkey'))
      }
    })
    // Calling either handler while its view is hidden must not build a fresh review or prompt a passkey.
    for (const id of ['signin-button', 'signin-create']) {
      await t.page.evaluate((id) => document.getElementById(id).click(), id)
      await idle(t.page)
      assert.equal(await t.page.evaluate(() => globalThis.__hiddenSigninPrompts), 0, id + ' requested a passkey')
      assert.equal(await t.page.isHidden('#review-panel'), true, id + ' created a review')
      assert.equal(await t.page.isHidden('#handoff'), true, id + ' made a hand-off')
    }
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// The sign-in view of an app request, open when its store is lost: it goes with the rest, and its button is inert.
test('a sign-in view open when the store is lost is hidden, and its button then asks for no passkey', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref'], days: 1, return: 'https://app.example/drive/', state: 'S-1' }
    await t.page.goto('about:blank')
    await t.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(request)).toString('base64url'))
    await t.page.waitForSelector('#signin:not([hidden])')
    const raised = await t.page.evaluate(() => new Promise((resolve) => {
      const o = indexedDB.open('muid', 2)
      o.onblocked = () => resolve('blocked')
      o.onsuccess = () => { o.result.close(); resolve('raised') }
    }))
    assert.equal(raised, 'raised')
    await t.page.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.equal(await t.page.isHidden('#signin'), true)
    await t.page.evaluate(() => {
      globalThis.__lostSigninPrompts = 0
      navigator.credentials.get = () => { globalThis.__lostSigninPrompts++; return Promise.reject(new Error('a lost store asked for a passkey')) }
    })
    await t.page.evaluate(() => document.getElementById('signin-button').click())
    await tasks(t.page) // the store is gone, so idle() cannot read it
    assert.equal(await t.page.evaluate(() => globalThis.__lostSigninPrompts), 0)
    await t.collect()
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// SPEC §7: nothing depends on a change notice arriving. Another tab that replaces the stored root without one, before
// the passkey is asked or while it is, leaves nothing to sign or hand over for the old root (scenario 116).
const ROOT_CHANGED = 'The passkey for this page was changed in another tab: review again.'
test('a root replaced in storage without notice, before or during the passkey prompt, withdraws the review and hands nothing over', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const b = await t.device()
    const other = await createIdentity(b.page, 'other')
    const theirs = await held(b.page, 'root')
    const mine = await held(t.page, 'root')
    // Before: the passkey is not asked, and the page shows the root storage holds.
    const before = await signCount(t)
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await hold(t.page, 'root', theirs)
    // The witness is asked about the root adopted, for any recovery of it under notice.
    const askedOfOther = t.page.waitForRequest((q) => q.url().includes(`/v1/identities/${other.identity}/records`))
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), ROOT_CHANGED)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await signCount(t), before, 'the passkey was not asked')
    await askedOfOther
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity) // the stored root is adopted
    // During: the signature is made, and not handed over (the worker is remembered, as any list here may be: a renewal
    // is reviewed before it is signed).
    await hold(t.page, 'root', mine)
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return get(o) }
    })
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    await hold(t.page, 'root', theirs)
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), ROOT_CHANGED)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.equal(await t.page.isHidden('#handoff'), true)
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
    // A renewal, the same: signed, and not handed over.
    await hold(t.page, 'root', mine)
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return get(o) }
    })
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await t.page.click('#renew-sign')
    await t.page.evaluate(() => globalThis.asked)
    await hold(t.page, 'root', theirs)
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), ROOT_CHANGED)
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
    // Any signature, the same: the root is read again once the passkey has signed, and what it signed is neither
    // handed over (a party's possession check) nor sent to the witness (a passkey added) (scenario 109).
    const replacedWhileSigning = async (sign) => {
      await t.page.evaluate(() => {
        const get = navigator.credentials.get.bind(navigator.credentials)
        globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
        navigator.credentials.get = async (o) => { navigator.credentials.get = get; globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); return get(o) }
      })
      const signs = await signCount(t)
      await t.page.click(sign)
      await t.page.evaluate(() => globalThis.asked)
      await hold(t.page, 'root', theirs)
      await t.page.evaluate(() => globalThis.answer())
      await errorShown(t.page)
      assert.equal(await t.page.textContent('#error'), ROOT_CHANGED, sign)
      assert.equal(await signCount(t), signs + 1, `${sign}: the passkey did sign`)
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
      await hold(t.page, 'root', mine)
      await t.page.reload()
      await t.page.waitForSelector('#identity:not([hidden])')
    }
    await hold(t.page, 'root', mine)
    await t.page.reload()
    await t.page.waitForSelector('#party:not([hidden])')
    await t.page.fill('#proof-code', other.identity)
    await t.page.click('#proof-review')
    await t.page.waitForSelector('#proof-panel:not([hidden])')
    await replacedWhileSigning('#proof-sign')
    assert.deepEqual([await t.page.isHidden('#proof'), await t.page.inputValue('#proof')], [true, ''])
    const mineRecords = `/v1/identities/${mine.identity}/records`
    const sent = (await t.witnessGet(mineRecords)).memberships.length
    await t.page.fill('#new-root', theirs.text)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await replacedWhileSigning('#add-sign')
    assert.equal((await t.witnessGet(mineRecords)).memberships.length, sent, 'nothing was sent')
    assert.equal(await t.page.isHidden('#add-handoff'), true)
    // This same root stored for another identity: the same (it is not the identity the review was for).
    await hold(t.page, 'root', mine)
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await hold(t.page, 'root', { ...mine, identity: other.identity })
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), ROOT_CHANGED)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.equal(await t.page.isHidden('#handoff'), true)
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
    // No root stored at all: the same, and the page offers only creation.
    await hold(t.page, 'root', mine)
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await direct(t.page, 'delete', 'root')
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), ROOT_CHANGED)
    assert.equal(await t.page.isHidden('#create'), false)
    assert.equal(await t.page.isHidden('#identity'), true)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('signing buttons do nothing before a review; the witness refusing is shown; a retry clears it', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    // A fresh page shows only creation.
    for (const id of ['#identity', '#add-root', '#authorise', '#joining']) assert.equal(await t.page.isHidden(id), true, id)
    const a = await createIdentity(t.page)
    // Every signing button, pressed by a script while hidden with nothing to sign, does nothing: asks no passkey, says
    // nothing, and throws nothing.
    // Whatever the error line says at any moment is kept, since a later withdrawal clears it.
    await idle(t.page)
    await t.page.evaluate(() => {
      globalThis.said = []
      new MutationObserver(() => { const s = document.getElementById('error').textContent; if (s !== '') globalThis.said.push(s) })
        .observe(document.getElementById('error'), { childList: true, characterData: true, subtree: true })
    })
    const k = await answers(t.page)
    const seen = t.problems.length
    // A click inside a hidden part is stopped before any handler hears it; each handler also does nothing with nothing
    // to sign, so a button shown so (its hidden parts shown by a script) does nothing either.
    for (const shown of [false, true]) {
      for (const id of ['#sign', '#add-sign', '#designate-sign', '#recovery-cosign-sign', '#recover-sign', '#rescue-sign', '#proof-sign', '#notice-cancel']) {
        await t.page.evaluate(([x, shown]) => {
          const b = document.querySelector(x)
          const hidden = []
          for (let e = b; e !== null; e = e.parentElement) if (shown && e.hidden) { hidden.push(e); e.hidden = false }
          b.click()
          for (const e of hidden) e.hidden = true
        }, [id, shown])
        await idle(t.page)
        assert.deepEqual([await t.page.evaluate(() => globalThis.said), await answers(t.page), t.problems.slice(seen)], [[], k, []], `${id} before any review (shown: ${shown})`)
      }
    }
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    for (const id of ['#identity', '#add-root', '#authorise']) assert.equal(await b.page.isHidden(id), true, `joining: ${id}`)
    // Each section a joining passkey has no use for hides itself, not only by the fold it sits in, so moving it out of
    // Advanced or a "Set up" fold cannot offer it (a joining passkey is no recovery party, and signs nothing).
    for (const id of ['identity', 'add-root', 'authorise', 'recovery', 'party', 'renew', 'apps', 'safe', 'advanced', 'recovery-more']) {
      assert.equal(await b.page.$eval('#' + id, (e) => e.hidden), true, `joining hides ${id} itself`)
    }
    await b.page.evaluate(() => document.getElementById('cosign-sign').click())
    assert.equal(await b.page.textContent('#error'), '')
    const bRoot = await b.page.inputValue('#join-root')
    // The joining passkey is not registered as an identity of its own.
    const own = rootModule.identityOf(rootModule.checkRoot(bRoot, { rpId: 'localhost' }).id)
    assert.equal((await t.svc.handle(new Request(`http://witness/v1/identities/${own}/records`))).status, 404)

    // The witness refuses the change: shown; once it accepts, the retry clears the message.
    await t.page.fill('#new-root', bRoot)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    t.refusing(true)
    await t.page.click('#add-sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'the witness refused the membership: test')
    t.refusing(false)
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.textContent('#status'), 'Signed. The other device co-signs this change.')
    // Reviewing again withdraws what was handed over.
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    assert.equal(await t.page.isHidden('#add-handoff'), true)
    const payload = JSON.parse(JSON.stringify(await t.page.inputValue('#add-handoff')))

    // The same on the co-signing device; surrounding spaces in what is pasted are not part of it.
    await b.page.fill('#cosign-payload', `  ${payload}  `)
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    t.refusing(true)
    await b.page.click('#cosign-sign')
    await errorShown(b.page)
    assert.equal(await b.page.textContent('#error'), 'the witness refused the membership: test')
    t.refusing(false) // a review asks the witness for the membership the change follows
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    assert.equal(await b.page.textContent('#error'), '', 'a new review clears the message')
    t.refusing(true)
    await b.page.click('#cosign-sign')
    await errorShown(b.page)
    t.refusing(false)
    await b.page.click('#cosign-sign') // signed again, with no new review: the message goes when it succeeds
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await b.page.textContent('#error'), '')
    assert.equal(await b.page.textContent('#status'), 'This device is being added to your identity. It can sign in once that is final.')
    assert.equal(await b.page.textContent('#identity-id'), a.identity)
    // The joined identity is remembered; on a reloaded page the signing buttons still do nothing before a review.
    await t.collect()
    await b.page.reload()
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await b.page.textContent('#identity-id'), a.identity)
    for (const id of ['#sign', '#add-sign']) {
      await b.page.evaluate((x) => document.querySelector(x).click(), id)
      assert.equal(await b.page.textContent('#error'), '', `${id} on a reloaded page`)
    }
    // The browser reports each refusal this test caused; nothing else.
    assert.deepEqual(t.problems.filter((p) => !/status of 422 \(Unprocessable Entity\)$/.test(p)), [])
    assert.equal(t.problems.length, 3)
  } finally {
    await t.close()
  }
})

test('a change withdrawn while the witness answers its submission is told nothing of the answer', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    const bRoot = await b.page.inputValue('#join-root')
    await t.page.bringToFront()
    for (const answer of [REFUSED, TAKEN]) {
      await t.page.fill('#new-root', bRoot)
      await t.page.click('#add-review')
      await t.page.waitForSelector('#add-panel:not([hidden])')
      await lateAnswer(t.page, '#add-sign', () => t.page.fill('#new-root', bRoot + ' '), answer)
      assert.equal(await t.page.isHidden('#add-handoff'), true)
    }
  } finally { await t.close() }
})

test('a change edited while the passkey is signing is not submitted, on either device', { timeout: 180_000 }, async () => {
  const t = await open({ init: () => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    navigator.credentials.get = async (o) => { await new Promise((resolve) => setTimeout(resolve, 500)); return get(o) }
  } })
  try {
    const a = await createIdentity(t.page)
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    const bRoot = await b.page.inputValue('#join-root')
    await t.page.fill('#new-root', bRoot)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    const k = await answers(t.page)
    await t.page.click('#add-sign')
    await t.page.fill('#new-root', bRoot + ' ')
    await answered(t.page, k)
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length, 0)
    // Signed properly, then the co-signer edits while its passkey is asked.
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    await b.page.fill('#cosign-payload', await t.page.inputValue('#add-handoff'))
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    const j = await answers(b.page)
    await b.page.click('#cosign-sign')
    await b.page.fill('#cosign-payload', 'x')
    await answered(b.page, j)
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length, 1, "only the first device's signature")
    assert.equal(await b.page.isHidden('#identity'), true)
  } finally {
    await t.close()
  }
})

// Issue #34: the passkey and its root are kept before the witness is asked to register the root, so a failed
// registration leaves a pending state with a retry, which sends the same root (no new passkey); a lost answer is
// recovered too, since the witness accepts a root it already holds.
test('a registration that fails is pending: retried with the same root, by the button and on reload', { timeout: 180_000 }, async () => {
  const t = await open()
  const unavailable = /^Failed to load resource: the server responded with a status of 503/
  try {
    t.outage('down')
    await t.page.fill('#name', 'test')
    await t.page.click('#create-button')
    await t.page.waitForSelector('#pending:not([hidden])')
    await errorShown(t.page)
    assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'a root not yet registered is not asked about, and nothing is said of that')
    const identity = await t.page.textContent('#identity-id')
    const rootText = await t.page.inputValue('#root-text')
    assert.deepEqual(await t.witnessGet(`/v1/identities/${identity}/records`), { ok: false, reason: 'unknown-identity' }, 'the witness does not have it')
    // Retried while still down: still pending.
    await t.page.click('#register-retry')
    await errorShown(t.page)
    assert.equal(await t.page.isHidden('#pending'), false)
    // The answer is lost: a reload retries by itself, with the same root; the witness takes it, and the page,
    // without the answer, still shows it pending.
    t.outage('lost')
    await t.collect()
    await t.page.reload()
    await errorShown(t.page)
    assert.equal(await t.page.isHidden('#pending'), false)
    const held = await t.witnessGet(`/v1/identities/${identity}/records`)
    assert.deepEqual(held.roots, [rootText], 'the witness has the root')
    // Back up: the retry button sends the same root again, which the witness already holds; the error is cleared.
    t.outage(null)
    await t.page.click('#register-retry')
    await t.page.waitForFunction(() => document.getElementById('status').textContent === 'Registered with the witness.')
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.isHidden('#pending'), true)
    assert.equal(await t.page.textContent('#identity-id'), identity)
    assert.equal(await t.page.inputValue('#root-text'), rootText)
    // Registered: a reload does not register again, and nothing is pending.
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await t.page.isHidden('#pending'), true)
    assert.equal(await t.page.textContent('#status'), '')
    const credentials = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    assert.equal(credentials.credentials.length, 1, 'one passkey, never another')
    assert.deepEqual(t.problems.filter((p) => !unavailable.test(p)), [])
  } finally {
    await t.close()
  }
})

// A co-signature whose answer is lost is kept and sent again, as a registration is (#34): by the button and on
// reload, with the change gone from the page; the witness takes the same signature again.
test('a co-signature whose answer is lost is pending: sent again on reload and by the button', { timeout: 180_000 }, async () => {
  const t = await open()
  const unavailable = /^Failed to load resource: the server responded with a status of (503|422)/
  try {
    const a = await createIdentity(t.page)
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    await t.page.fill('#new-root', await b.page.inputValue('#join-root'))
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    const handed = await t.page.inputValue('#add-handoff')
    await b.page.fill('#cosign-payload', handed)
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    assert.equal(await b.page.isHidden('#cosign-pending'), true, 'nothing kept yet')
    // A passkey that refuses: reported, and nothing is kept or sent.
    await b.cdp.send('WebAuthn.setUserVerified', { authenticatorId: b.authenticatorId, isUserVerified: false })
    await b.page.click('#cosign-sign')
    await errorShown(b.page)
    assert.equal(await b.page.textContent('#error'), 'Cancelled.')
    assert.equal(await b.page.isHidden('#cosign-pending'), true, 'nothing kept')
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length, 1, 'nothing sent')
    await b.cdp.send('WebAuthn.setUserVerified', { authenticatorId: b.authenticatorId, isUserVerified: true })
    await refusedLate(b.page, '#cosign-sign', () => b.page.dispatchEvent('#cosign-payload', 'input'))
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    t.outage('lost')
    await b.page.click('#cosign-sign')
    await errorShown(b.page)
    assert.equal(await b.page.isHidden('#cosign-pending'), false)
    assert.equal(await b.page.isHidden('#identity'), true, 'still joining')
    const signers = async () => (await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length
    assert.equal(await signers(), 2, 'the witness took it')
    // Taken, its answer lost, the change is pending: reviewed again, it is shown (scenario 162). Once it has settled
    // it asks nothing more of this passkey: reviewed again, it is refused (#257); the kept co-signature is still sent
    // again, below.
    t.outage(null)
    // While it is pending, a change that follows another is refused all the same.
    const unfollowed = envelope.seal('membership', { ...envelope.open(envelope.wrap(handed, {}), 'membership').body, prev: '0'.repeat(64) }).payload
    await b.page.fill('#cosign-payload', unfollowed)
    await b.page.click('#cosign-review')
    await b.page.waitForFunction((text) => document.getElementById('error').textContent === text, "that change does not follow the identity's current membership")
    await b.page.fill('#cosign-payload', handed)
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    t.advance(61)
    assert.equal((await t.svc.tick()).length, 1, 'the settlement, once the window has passed')
    await b.page.click('#cosign-review')
    await b.page.waitForFunction((text) => document.getElementById('error').textContent === text, "that change does not follow the identity's current membership")
    assert.equal(await b.page.isHidden('#cosign-panel'), true)
    t.outage('lost')
    // Reloaded, the change is no longer on the page; the kept co-signature is sent again, and its answer lost again.
    await t.collect()
    await b.page.reload()
    await errorShown(b.page)
    assert.equal(await b.page.inputValue('#cosign-payload'), '')
    assert.equal(await b.page.isHidden('#cosign-pending'), false)
    // What the witness says of the co-signature is said while its root is held: not once another tab has stored
    // another root here, or forgotten it (scenario 101).
    t.outage(null)
    const joiner = await held(b.page, 'root')
    const other = await held(t.page, 'root')
    for (const [away, shown] of [[other, '#identity'], [null, '#create']]) {
      const answer = await holdNext(b.page, '**/v1/records')
      await b.page.click('#cosign-retry')
      const give = await answer()
      await change(b.page, 'root', away)
      await b.page.waitForSelector(`${shown}:not([hidden])`)
      await give(REFUSED)
      await idle(b.page)
      assert.deepEqual([await b.page.textContent('#error'), await b.page.textContent('#status')], ['', ''], `root ${away === null ? 'forgotten' : 'replaced'}`)
      await change(b.page, 'root', joiner)
      await b.page.waitForSelector('#cosign-pending:not([hidden])')
    }
    // Back up: the button sends it again; the witness already holds it, and this passkey is the identity's.
    await b.page.click('#cosign-retry')
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await b.page.textContent('#identity-id'), a.identity)
    assert.equal(await b.page.textContent('#error'), '')
    assert.equal(await b.page.textContent('#status'), 'This device is being added to your identity. It can sign in once that is final.')
    assert.equal(await signers(), 2, 'one signature each, never another')
    // Nothing is pending after a reload, and nothing is sent.
    await t.collect()
    await b.page.reload()
    await b.page.waitForSelector('#identity:not([hidden])')
    await idle(b.page)
    assert.deepEqual([await b.page.isHidden('#cosign-pending'), await b.page.isHidden('#joining'), await b.page.textContent('#status')], [true, true, ''])
    assert.deepEqual(t.problems.filter((p) => !unavailable.test(p)), [])
  } finally {
    await t.close()
  }
})

// Decision 3's batched renewal: the workers the page authorised are remembered, and one assertion renews up to eight.
const workerKey = (i) => Uint8Array.from({ length: 32 }, (_, j) => i + j)
const workerPub = (i) => hex(ed25519.getPublicKey(workerKey(i)))
const stored = (i, over = {}) => ({ agent: `w${i}`, subject: workerPub(i), aud: 'https://app.example', scopes: ['post'], lifetime: 3600, ...over })
// What is stored for the workers is { rev, workers }: `seed` writes a list as one more change; `kept` reads the list.
const seed = async (page, value) => hold(page, 'workers', { rev: ((await held(page, 'workers'))?.rev ?? 0) + 1, workers: value })
const kept = async (page) => (await held(page, 'workers'))?.workers ?? null
const signCount = async (t) => (await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })).credentials[0].signCount

// Forget pressed on the nth remembered worker, and the change made (the list is one shorter) or refused (an error).
async function forget (page, n) {
  const listed = await page.locator('#workers li').count()
  await page.locator('#workers button').nth(n).click()
  await page.waitForFunction((listed) => document.querySelectorAll('#workers li').length !== listed || document.getElementById('error').textContent !== '', listed)
}

async function authoriseAndSign (page, fields) {
  await authorise(page, fields)
  await page.waitForSelector('#review-panel:not([hidden])')
  await page.click('#sign')
  await page.waitForSelector('#handoff:not([hidden])')
}

test('renewal: the workers authorised here are remembered, and one assertion renews them all, each accepted by the verifier', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const r = await createIdentity(t.page)
    const c = rootModule.checkRoot(r.text, { rpId })
    assert.equal(await t.page.isHidden('#renew'), true, 'nothing to renew yet')
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1), scopes: 'read post', days: '1' })
    await authoriseAndSign(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post', days: '2' })
    await authoriseAndSign(t.page, { agent: 'w3', subject: workerPub(3), aud: 'https://other.example', scopes: 'score', days: '1' })
    // What was signed is remembered, with its lifetime; never a signature.
    const expected = [
      { agent: 'w1', subject: workerPub(1), aud: 'https://app.example', scopes: ['post', 'read'], lifetime: 86_400 },
      { agent: 'w2', subject: workerPub(2), aud: 'https://app.example', scopes: ['post'], lifetime: 172_800 },
      { agent: 'w3', subject: workerPub(3), aud: 'https://other.example', scopes: ['score'], lifetime: 86_400 },
    ]
    assert.deepEqual(await kept(t.page), expected)
    // Authorised again with other scopes, a worker replaces its older entry, last.
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1), scopes: 'score post', days: '1' })
    expected.push({ ...expected.shift(), scopes: ['post', 'score'] })
    assert.deepEqual(await kept(t.page), expected)

    assert.equal(await t.page.isHidden('#renew'), false)
    const rows = await t.page.$$eval('#workers li', (lis) => lis.map((li) => ({ label: li.querySelector('label').textContent, key: li.querySelector('code').textContent,
      type: li.querySelector('input').getAttribute('type'), checked: li.querySelector('input').checked,
      button: li.querySelector('button').textContent, buttonType: li.querySelector('button').getAttribute('type') })))
    assert.deepEqual(rows, expected.map((w) => ({ label: ` ${w.agent} at ${w.aud}: ${w.scopes.join(' ')} ${w.subject}`, key: w.subject, type: 'checkbox', checked: true,
      button: 'Forget', buttonType: 'button' })))

    const before = await signCount(t)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    assert.equal(await t.page.isHidden('#handoff'), true, 'a review withdraws what was handed over before')
    // I4: every delegation to be signed is shown, field by field.
    const shown = await t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => [...li.querySelectorAll('dl > *')].map((e) => `${e.tagName}:${e.textContent}`)))
    assert.equal(shown.length, 3)
    for (const [i, w] of expected.entries()) {
      assert.deepEqual(shown[i].slice(0, 6), ['DT:Agent', `DD:${w.agent}`, 'DT:Audience', `DD:${w.aud}`, 'DT:Scopes', `DD:${w.scopes.join(' ')}`])
      assert.equal(shown[i][6], 'DT:Expires')
      assert.ok(Math.abs(Date.parse(shown[i][7].slice(3)) / 1000 - (Date.now() / 1000 + w.lifetime)) < 120, shown[i][7])
      assert.deepEqual(shown[i].slice(8), ['DT:Worker key', `DD:${w.subject}`])
    }
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    await t.page.click('#renew-sign')
    await t.page.waitForSelector('#renew-handoffs:not([hidden])')
    assert.equal(await signCount(t) - before, 1, 'one assertion')
    const areas = await t.page.$$eval('#renew-handoffs textarea', (ts) => ts.map((x) => ({ value: x.value, readOnly: x.readOnly, label: x.getAttribute('aria-label') })))
    // Each hand-off has its own Copy button, after it, which copies that one and no other; a failure clears on the next.
    assert.deepEqual(await t.page.$$eval('#renew-handoffs > *', (xs) => xs.map((x) => [x.tagName, x.className, x.type, x.tagName === 'BUTTON' ? x.textContent : ''])),
      areas.flatMap(() => [['TEXTAREA', '', 'textarea', ''], ['BUTTON', 'copy', 'button', 'Copy']]))
    await t.context.grantPermissions(['clipboard-read', 'clipboard-write'])
    await t.page.evaluate(() => { document.getElementById('error').textContent = 'an earlier error' })
    for (let i = areas.length - 1; i >= 0; i--) {
      await t.page.evaluate(() => { document.getElementById('status').textContent = '' })
      await t.page.locator('#renew-handoffs button.copy').nth(i).click()
      await t.page.waitForFunction(() => document.getElementById('status').textContent === 'Copied.')
      assert.equal(await t.page.evaluate(() => navigator.clipboard.readText()), areas[i].value)
      assert.equal(await t.page.textContent('#error'), '')
    }
    assert.deepEqual(areas.map((a) => [a.readOnly, a.label]), expected.map((w) => [true, `Give this to ${w.agent}`]))
    const now = Math.floor(Date.now() / 1000)
    const { head } = await t.witnessGet(`/v1/identities/${r.identity}/head`)
    const ids = []
    for (const [i, w] of expected.entries()) {
      const h = JSON.parse(areas[i].value)
      const opened = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
      ids.push(opened.id)
      assert.deepEqual(JSON.parse(JSON.stringify(opened.body)), { agent: w.agent, identity: r.identity, membership: r.identity, root: c.id, subject: w.subject, aud: w.aud,
        scopes: w.scopes, nbf: opened.body.nbf, exp: opened.body.nbf + w.lifetime })
      assert.ok(Math.abs(opened.body.nbf - now) < 120)
      const secret = workerKey(Number(w.agent.slice(1)))
      const subject = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(opened.id, 'hex')]), secret))
      const text = envelope.wrap(h.payload, { root: h.root, subject })
      const d = delegationModule.checkDelegation(text, { rootKey: c.key, rpId, origin: t.site.origin, now, skew: 60, maxLifetime: 2_592_000 })
      assert.equal(d.ok, true, JSON.stringify(d))
      const { logged } = await t.witnessPost('/v1/delegations', { identity: r.identity, text })
      const v = verifierModule.verifier({ rpId, origin: t.site.origin, audience: w.aud, witnessKeys: t.keys, skew: 60,
        maxLifetime: 2_592_000, maxStaleness: 86_400, maxClaimAge: 300 })
      const accepted = v.verifyDelegation({ delegation: text, root: r.text, head, logged }, { now, scope: w.scopes[0], revoked: [] })
      assert.equal(accepted.ok, true, JSON.stringify(accepted))
      assert.deepEqual(h.root.covers, JSON.parse(areas[0].value).root.covers, 'the one assertion, in every hand-off')
    }
    assert.deepEqual(JSON.parse(areas[0].value).root.covers, [...ids].sort(), 'it covers each delegation, sorted (W0)')
    assert.deepEqual(await kept(t.page), expected, 'a renewal changes nothing remembered')
    assert.deepEqual(t.problems, [])

    // Remembered on this browser: after a reload the workers are listed again.
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.equal(await t.page.locator('#workers li').count(), 3)
  } finally {
    await t.close()
  }
})

// Issue #70: a new key authorised for an agent replaces the key remembered for it. The review says so before the
// passkey signs; afterwards only the new key is listed, renewed and stored, and a stored old key is not read back.
test('renewal: a new key for an agent retires its old one, said at the review; only the new key is renewed', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '', 'nothing remembered: nothing replaced')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    await authoriseAndSign(t.page, { agent: 'other', subject: workerPub(3), scopes: 'post' })
    // The same key again, here at another audience: nothing is replaced.
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(1), aud: 'https://other.example', scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '', 'the same key')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    assert.equal(await t.page.locator('#workers li').count(), 3)

    // A new key for the agent: the review names the key it replaces, and until it is signed nothing changes.
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), `This replaces the key remembered for forecaster, ${workerPub(1)}: that key will no longer be renewed here. ` +
      'It keeps working until what it was given expires, unless it is revoked.')
    assert.equal(await t.page.locator('#workers li').count(), 3)
    assert.equal((await kept(t.page)).length, 3)
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    const now = [{ agent: 'other', subject: workerPub(3), aud: 'https://app.example', scopes: ['post'], lifetime: 86_400 },
      { agent: 'forecaster', subject: workerPub(2), aud: 'https://app.example', scopes: ['post'], lifetime: 86_400 }]
    assert.deepEqual(await kept(t.page), now, 'the old key is gone, at both audiences')
    assert.deepEqual(await t.page.$$eval('#workers code', (cs) => cs.map((c) => c.textContent)), [workerPub(3), workerPub(2)])

    // Reviewed again once remembered, the new key replaces nothing: the notice is not left over.
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '')

    // The renewal signs the new key and never the old.
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await t.page.click('#renew-sign')
    await t.page.waitForSelector('#renew-handoffs:not([hidden])')
    const handed = await t.page.$$eval('#renew-handoffs textarea', (ts) => ts.map((x) => x.value))
    const subjectOf = (h) => envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation').body.subject
    assert.deepEqual(handed.map((h) => subjectOf(JSON.parse(h))), [workerPub(3), workerPub(2)])

    // An old key written back into storage (another tab of an older page, or anything on the origin) is not read back.
    await seed(t.page, [{ ...now[1], subject: workerPub(1) }, ...now])
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.deepEqual(await t.page.$$eval('#workers code', (cs) => cs.map((c) => c.textContent)), [workerPub(3), workerPub(2)])
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('renewal, I4: 1 to 8 at once; a change of selection withdraws; a forgotten worker is gone; stored workers are untrusted', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    // Before there is an identity, remembered workers are not offered.
    await seed(t.page, Array.from({ length: 9 }, (_, i) => stored(i + 1)))
    await t.page.reload()
    await t.page.waitForSelector('#create:not([hidden])')
    assert.equal(await t.page.isHidden('#renew'), true)
    await createIdentity(t.page)
    assert.equal(await t.page.isHidden('#renew'), false)
    assert.equal(await t.page.locator('#workers li').count(), 9)
    await t.page.evaluate(() => document.getElementById('renew-sign').click())
    assert.equal(await t.page.isHidden('#renew-handoffs'), true, 'nothing is signed without a review')
    await t.page.click('#renew-review')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'renew 1 to 8 workers at once')
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    // Without the third, eight are reviewed: the others, in order.
    await t.page.locator('#workers input').nth(2).uncheck()
    assert.equal(await t.page.textContent('#error'), '', 'a change of selection clears the refusal')
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    const agents = () => t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => li.querySelector('dd').textContent))
    assert.deepEqual(await agents(), ['w1', 'w2', 'w4', 'w5', 'w6', 'w7', 'w8', 'w9'])
    await t.page.locator('#workers input').nth(0).uncheck()
    assert.equal(await t.page.isHidden('#renew-panel'), true, 'a change of selection withdraws the review')
    await t.page.evaluate(() => document.getElementById('renew-sign').click())
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.equal(await t.page.textContent('#error'), '')
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    assert.deepEqual(await agents(), ['w2', 'w4', 'w5', 'w6', 'w7', 'w8', 'w9'])
    // Signed and handed over; any later change of selection withdraws the hand-offs too.
    await t.page.click('#renew-sign')
    await t.page.waitForSelector('#renew-handoffs:not([hidden])')
    assert.equal(await t.page.locator('#renew-handoffs textarea').count(), 7)
    await t.page.locator('#workers input').nth(0).check()
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    // Forgetting a worker withdraws a review, removes it from the list and from what is kept; the rest stay.
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await forget(t.page, 1)
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    assert.deepEqual((await kept(t.page)).map((w) => w.agent), ['w1', 'w3', 'w4', 'w5', 'w6', 'w7', 'w8', 'w9'])
    assert.equal(await t.page.locator('#workers li').count(), 8)
    // The list is drawn again: what was unticked (the third, now second) stays unticked.
    assert.deepEqual(await t.page.$$eval('#workers input', (bs) => bs.map((b) => b.checked)), [true, false, true, true, true, true, true, true])
    await t.page.locator('#workers input').nth(1).check()
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    assert.deepEqual(await agents(), ['w1', 'w3', 'w4', 'w5', 'w6', 'w7', 'w8', 'w9'])
    // None ticked: refused.
    for (let i = 0; i < 8; i++) await t.page.locator('#workers input').nth(i).uncheck()
    await t.page.click('#renew-review')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'renew 1 to 8 workers at once')
    // One agent at two audiences is two entries, and so are two agents with one key: forgetting one keeps the others.
    await seed(t.page, [stored(1), stored(1, { aud: 'https://other.example' }), stored(1, { agent: 'w5' })])
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.equal(await t.page.locator('#workers li').count(), 3)
    await forget(t.page, 0)
    assert.deepEqual(await kept(t.page), [stored(1, { aud: 'https://other.example' }), stored(1, { agent: 'w5' })])
    // The last one forgotten, there is nothing to renew.
    await forget(t.page, 0)
    await forget(t.page, 0)
    assert.deepEqual(await kept(t.page), [])
    assert.equal(await t.page.isHidden('#renew'), true)

    // Stored state is untrusted: entries not of a worker's form are dropped, and one of the form gets every check a
    // new delegation gets, shown as text.
    await seed(t.page, [stored(1), { agent: 'x' }, 7, stored(2, { aud: 'https://App.example', agent: '<b>bold</b>' })])
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.equal(await t.page.locator('#workers li').count(), 2)
    assert.equal(await t.page.locator('#workers b').count(), 0)
    assert.match(await t.page.locator('#workers label').nth(1).textContent(), /^ <b>bold<\/b> at /)
    await t.page.click('#renew-review')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), "the agent's name must be a lower-case name, such as forecaster")
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    // Unreadable, or not a list: nothing to renew.
    for (const junk of ['{', '{"length":1}', 'null']) {
      await seed(t.page, junk)
      await t.collect()
      await t.page.reload()
      await t.page.waitForSelector('#identity:not([hidden])')
      assert.equal(await t.page.isHidden('#renew'), true, junk)
    }
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('renewal: a change of selection while the passkey is signing withdraws it: the late signature is not handed over', { timeout: 120_000 }, async () => {
  const t = await open({ init: () => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    navigator.credentials.get = async (o) => {
      await new Promise((resolve) => setTimeout(resolve, 500))
      if (globalThis.refusing) throw new DOMException('refused', 'NotAllowedError')
      return get(o)
    }
  } })
  try {
    await seed(t.page, [stored(1), stored(2)])
    await t.page.reload()
    await createIdentity(t.page)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    const k = await answers(t.page)
    await t.page.click('#renew-sign')
    await t.page.locator('#workers input').nth(1).uncheck()
    await answered(t.page, k)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.equal(await t.page.locator('#renew-handoffs textarea').count(), 0)
    // A passkey that refuses is reported, and nothing is handed over; signing again clears it.
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await t.page.evaluate(() => { globalThis.refusing = true })
    await t.page.click('#renew-sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'Cancelled.')
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    await refusedLate(t.page, '#renew-sign', async () => {
      await t.page.click('#renew-review')
      await t.page.waitForSelector('#renew-panel:not([hidden])')
    })
    await t.page.evaluate(() => { globalThis.refusing = false })
    await t.page.click('#renew-sign')
    await t.page.waitForSelector('#renew-handoffs:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.locator('#renew-handoffs textarea').count(), 1)
  } finally {
    await t.close()
  }
})

// Found by review: a review waits for the witness (the current membership) before it shows anything. Whatever
// withdraws a review withdraws one that is still waiting: it shows nothing when the answer comes, and signs nothing.
test('a change made while a review waits for the witness withdraws it: of one worker, and of a renewal', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1), scopes: 'post' })
    await authoriseAndSign(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post' })
    const other = await t.tab(t.context)
    await other.waitForSelector('#renew:not([hidden])')
    // The witness's answer to the page's question is held until released.
    let release
    let asked
    const hold = () => {
      const seen = new Promise((resolve) => { asked = resolve })
      const gate = new Promise((resolve) => { release = resolve })
      return { seen, gate }
    }
    let held = null
    await t.page.route('**/v1/identities/*/records', async (route) => {
      if (held !== null) { asked(); await held.gate }
      await route.continue()
    })
    const settled = async () => { release(); held = null; await idle(t.page) }
    const before = await signCount(t)

    // One worker: a field edited while the witness is asked.
    held = hold()
    await authorise(t.page, { agent: 'w3', subject: workerPub(3), scopes: 'post' })
    await held.seen
    await t.page.fill('#scopes', 'admin')
    await settled()
    assert.equal(await t.page.isHidden('#review-panel'), true, 'the edited review is not shown')
    await t.page.evaluate(() => document.getElementById('sign').click())
    // Read before the question, the fields signed are those reviewed: reviewed again, unedited, it is what is shown.
    held = hold()
    await authorise(t.page, { agent: 'w3', subject: workerPub(3), scopes: 'post' })
    await held.seen
    await settled()
    assert.equal(await t.page.isHidden('#review-panel'), false)
    assert.equal(await t.page.textContent('#show-scopes'), 'post')

    // A renewal: a box unticked while the witness is asked.
    held = hold()
    await t.page.click('#renew-review')
    await held.seen
    await t.page.locator('#workers input').nth(0).uncheck()
    await settled()
    assert.equal(await t.page.isHidden('#renew-panel'), true, 'the changed selection is not shown')
    await t.page.evaluate(() => document.getElementById('renew-sign').click())
    // A renewal: another tab forgets a worker while the witness is asked.
    await t.page.locator('#workers input').nth(0).check()
    held = hold()
    await t.page.click('#renew-review')
    await held.seen
    await forget(other, 0)
    await t.page.waitForFunction(() => document.querySelectorAll('#workers li').length === 1)
    await settled()
    assert.equal(await t.page.isHidden('#renew-panel'), true, 'the forgotten worker is not shown for renewal')
    await t.page.evaluate(() => document.getElementById('renew-sign').click())
    await idle(t.page)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await signCount(t), before, 'nothing was signed')
    // Unchanged while the witness is asked, a renewal is shown.
    held = hold()
    await t.page.click('#renew-review')
    await held.seen
    await settled()
    assert.equal(await t.page.isHidden('#renew-panel'), false)
    assert.deepEqual(await t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => li.querySelector('dd').textContent)), ['w2'])
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by review of #71. Each tab drew its list from storage once and wrote the whole list back, so a tab not yet told
// of another's change undid it. A change is now made to what storage holds at that moment, and a review made before
// another tab's change is not signed. Storage notifications to a tab are held here to make it that late tab.
const HOLD_STORAGE = () => {
  const add = BroadcastChannel.prototype.addEventListener
  globalThis.heldStorage = []
  globalThis.holdStorage = false
  BroadcastChannel.prototype.addEventListener = function (type, fn, ...rest) {
    return add.call(this, type, (e) => { if (globalThis.holdStorage) globalThis.heldStorage.push(() => fn(e)); else fn(e) }, ...rest)
  }
  // Writes of the remembered workers fail while failWrites is set, as a full or forbidden storage would.
  const put = IDBObjectStore.prototype.put
  globalThis.failWrites = false
  IDBObjectStore.prototype.put = function (value, key) {
    if (globalThis.failWrites && key === 'workers') throw new DOMException('quota', 'QuotaExceededError')
    return put.call(this, value, key)
  }
}
const CHANGED = 'The remembered workers were changed in another tab: review again.'
const UNSAVED = 'This browser could not save the change to the remembered workers: they are listed as it holds them.'
const keys = (page) => page.$$eval('#workers code', (cs) => cs.map((c) => c.textContent))

test('renewal: a tab not yet told of another tab\'s change does not undo it, and signs nothing reviewed before it', { timeout: 180_000 }, async () => {
  const t = await open({ init: HOLD_STORAGE })
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    await authoriseAndSign(t.page, { agent: 'other', subject: workerPub(3), scopes: 'post' })
    const late = await t.tab(t.context)
    await late.waitForSelector('#renew:not([hidden])')
    assert.deepEqual(await keys(late), [workerPub(1), workerPub(3)])
    // The late tab hears nothing more. The first replaces forecaster's key; the late tab, still showing the old key,
    // forgets the other worker: the replaced key does not come back.
    await late.evaluate(() => { globalThis.holdStorage = true })
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    assert.deepEqual(await keys(late), [workerPub(1), workerPub(3)], 'the late tab has not been told')
    await forget(late, 1)
    assert.deepEqual((await kept(late)).map((w) => [w.agent, w.subject]), [['forecaster', workerPub(2)]])
    assert.deepEqual(await keys(late), [workerPub(2)], 'the late tab lists what storage holds')
    assert.equal(await late.textContent('#error'), '')
    await late.evaluate(() => { globalThis.holdStorage = false; for (const f of globalThis.heldStorage.splice(0)) f() })
    await t.page.waitForFunction(() => document.querySelectorAll('#workers li').length === 1)
    assert.deepEqual(await keys(t.page), [workerPub(2)])

    // Now the first tab is the late one. It reviews a renewal and a new worker; another tab then changes the workers.
    await authoriseAndSign(t.page, { agent: 'other', subject: workerPub(3), scopes: 'post' })
    await late.waitForFunction(() => document.querySelectorAll('#workers li').length === 2)
    await t.page.evaluate(() => { globalThis.holdStorage = true })
    const before = await signCount(t)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await forget(late, 0)
    assert.equal((await kept(late)).length, 1)
    assert.equal(await t.page.isHidden('#renew-panel'), false, 'not told: the review is still shown')
    await t.page.click('#renew-sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.deepEqual(await keys(t.page), [workerPub(3)], 'brought up to date')
    assert.equal(await signCount(t), before, 'the passkey was not asked')
    // The same for one worker's review, and for either review started after the change.
    await authorise(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await forget(late, 0)
    assert.equal((await kept(late)).length, 0)
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await signCount(t), before)
    assert.deepEqual(await kept(t.page), [], 'nothing remembered of what was not signed')
    // Up to date again, the same review is signed.
    await authoriseAndSign(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    assert.equal(await signCount(t), before + 1)
    assert.equal(await t.page.textContent('#error'), '')
    // A change that arrives while the passkey is asked: the signature is not handed over, nor the worker remembered.
    await late.evaluate(() => { globalThis.holdStorage = true })
    const slowPasskey = () => t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      navigator.credentials.get = async (o) => { globalThis.asking?.(); await new Promise((resolve) => { globalThis.answer = resolve }); return get(o) }
    })
    await slowPasskey()
    await authorise(t.page, { agent: 'w6', subject: workerPub(6), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.evaluate(() => { globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve }) })
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    await forget(late, 0)
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await t.page.isHidden('#review-panel'), true, 'the review is withdrawn (a surviving mutant)')
    assert.deepEqual(await kept(t.page), [])
    await seed(t.page, [stored(1), stored(2)])
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    await slowPasskey()
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await t.page.evaluate(() => { globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve }) })
    await t.page.click('#renew-sign')
    await t.page.evaluate(() => globalThis.asked)
    await seed(t.page, [stored(1)])
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    // A renewal withdrawn while the passkey was asked is dropped there: storage is not read for it, so nothing is
    // said of a change this tab has not been told of (a surviving mutant; the model's SignReply).
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await t.page.evaluate(() => { globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve }) })
    const k = await answers(t.page)
    await t.page.click('#renew-sign')
    await t.page.evaluate(() => globalThis.asked)
    await t.page.locator('#workers input[type=checkbox]').first().click()
    await seed(t.page, [stored(1), stored(3)])
    await t.page.evaluate(() => globalThis.answer())
    await answered(t.page, k)
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('renewal: a change this browser cannot save is said, and the list stays as storage holds it', { timeout: 180_000 }, async () => {
  const t = await open({ init: HOLD_STORAGE })
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    assert.equal(await t.page.textContent('#error'), '')
    await t.page.evaluate(() => { globalThis.failWrites = true })
    // A new key signed while storage refuses: the old key is still the one remembered, so the new one is handed
    // nothing, and the page says why instead of promising the old key retired. The review stays, to be signed again.
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), UNSAVED)
    assert.equal(await t.page.isHidden('#handoff'), true, 'nothing handed over')
    assert.equal(await t.page.isHidden('#review-panel'), false)
    assert.deepEqual(await keys(t.page), [workerPub(1)])
    // A worker that cannot be forgotten stays listed, with the same notice. A Forget withdraws what is open when it
    // is pressed, saved or not (as the model of the page has it; a surviving mutant).
    await t.page.fill('#scopes', 'post read')
    assert.equal(await t.page.textContent('#error'), '')
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await forget(t.page, 0)
    assert.equal(await t.page.textContent('#error'), UNSAVED)
    assert.deepEqual(await keys(t.page), [workerPub(1)])
    assert.equal(await t.page.isHidden('#review-panel'), true)
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.deepEqual(await keys(t.page), [workerPub(1)], 'as before the reload')
    // Saved again, nothing is said, and the worker has its hand-off.
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    assert.equal(JSON.parse(JSON.parse(await t.page.inputValue('#handoff')).payload).body.subject, workerPub(2))
    assert.equal(await t.page.textContent('#error'), '')
    assert.deepEqual(await keys(t.page), [workerPub(2)])
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by the generated histories of #72: what was reviewed can expire before it is signed, or while the passkey is
// asked. An expired delegation is not signed, nor handed over: the review is withdrawn, to be made again from now.
test('a review that has expired is not signed, and one that expires while the passkey is asked is not handed over', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1), scopes: 'post', days: '2' })
    const EXPIRED = 'What was reviewed has since expired: review again.'
    const slowPasskey = () => t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); navigator.credentials.get = get; return get(o) }
    })
    const before = await signCount(t)
    // One worker, a day's lifetime: a second short of a day later it is signed; at the day, it is not.
    await authorise(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post', days: '1' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    const exp = Date.parse(await t.page.getAttribute('#show-exp', 'datetime')) / 1000
    const at = (time) => t.page.evaluate((ms) => { Date.now = () => ms }, time * 1000)
    await at(exp)
    await t.page.click('#sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#review-panel'), true)
    assert.equal(await signCount(t), before, 'the passkey was not asked')
    // Expiring while the passkey is asked: signed, but not handed over or remembered.
    await at(exp - 86_400)
    await authorise(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post', days: '1' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await at(exp - 1)
    await slowPasskey()
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    await at(exp)
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal((await kept(t.page)).length, 1)
    // A second before it expires, start to end, it is signed and handed over.
    await at(exp - 86_400)
    await authorise(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post', days: '1' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await at(exp - 1)
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    assert.equal((await kept(t.page)).length, 2)
    // A renewal: the same, at the expiry of the shortest-lived of those reviewed (w1 has two days, w2 one).
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    const exps = await t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => Date.parse(li.querySelectorAll('dd')[3].textContent) / 1000))
    const signs = await signCount(t)
    await at(Math.min(...exps))
    await t.page.click('#renew-sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    assert.equal(await signCount(t), signs)
    await at(Math.min(...exps) - 86_400)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await at(Math.min(...exps) - 1)
    await slowPasskey()
    await t.page.click('#renew-sign')
    await t.page.evaluate(() => globalThis.asked)
    await at(Math.min(...exps))
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)

    // Expiry and withdrawal are looked at again after the passkey answers and the store has been asked, just before
    // anything is handed over. Another tab holds a transaction open on the store, so this tab's save (or its read
    // for a renewal) waits; what happens while it waits decides.
    const other = await t.tab(t.context)
    const holdStore = () => holdStoreIn(other)
    const freeStore = () => freeStoreIn(other)
    const base = Math.min(...exps)
    const signedWhileHeld = async (button) => {
      await slowPasskey()
      const k = await answers(t.page)
      await t.page.click(button)
      await t.page.evaluate(() => globalThis.asked)
      await holdStore()
      await t.page.evaluate(() => globalThis.answer())
      await answered(t.page, k, tasks) // the passkey has answered, and the page waits for the store
    }
    // A worker saved a moment before it expires, the answer coming after: remembered, since it was saved in time,
    // but not handed over.
    await at(base)
    await authorise(t.page, { agent: 'w7', subject: workerPub(7), scopes: 'post', days: '1' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await at(base + 86_400 - 1)
    await signedWhileHeld('#sign')
    await at(base + 86_400)
    await freeStore()
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.deepEqual((await kept(t.page)).map((w) => w.agent), ['w1', 'w2', 'w7'])
    // Withdrawn by an edit while it is saved: remembered, not handed over, and nothing said.
    await at(base)
    await authorise(t.page, { agent: 'w8', subject: workerPub(8), scopes: 'post', days: '1' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await signedWhileHeld('#sign')
    await t.page.fill('#scopes', 'read')
    await freeStore()
    await t.page.waitForFunction(() => document.querySelectorAll('#workers li').length === 4)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.equal(await t.page.textContent('#error'), '')
    // A renewal whose read of the store returns after it has expired, or after it was withdrawn.
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    const least = Math.min(...await t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => Date.parse(li.querySelectorAll('dd')[3].textContent) / 1000)))
    await at(least - 1)
    await signedWhileHeld('#renew-sign')
    await at(least)
    await freeStore()
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), EXPIRED)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    await at(base)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await signedWhileHeld('#renew-sign')
    await t.page.locator('#workers input').nth(0).uncheck()
    await freeStore()
    await idle(t.page)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.equal(await t.page.textContent('#error'), '')
    // Unhurried, the same renewal is handed over.
    await t.page.locator('#workers input').nth(0).check()
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await signedWhileHeld('#renew-sign')
    await freeStore()
    await t.page.waitForSelector('#renew-handoffs:not([hidden])')
    assert.equal(await t.page.locator('#renew-handoffs textarea').count(), 4)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by the model (model/tla/IdPage.tla), in one tab: a review is made against the tab's copy of the workers, and
// the tab's own slow operations change that copy later. Whenever the copy changes, what is open is withdrawn, unless
// the change is the open review's own saving.
test('renewal: a review opened while this tab\'s own Forget or saving is still on its way is withdrawn when it lands', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    await authoriseAndSign(t.page, { agent: 'other', subject: workerPub(3), scopes: 'post' })
    const other = await t.tab(t.context)
    await other.waitForSelector('#renew:not([hidden])')
    // Forget pressed on forecaster's row; before the store has answered, a new key for forecaster is reviewed, and
    // the review says it replaces the key just forgotten. When the Forget lands, that review is withdrawn.
    await holdStoreIn(other)
    await t.page.locator('#workers button').nth(0).click()
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.match(await t.page.textContent('#show-retires'), new RegExp(workerPub(1)))
    await freeStoreIn(other)
    await t.page.waitForSelector('#review-panel', { state: 'hidden' })
    assert.deepEqual(await keys(t.page), [workerPub(3)])
    // Reviewed again, it replaces nothing, and is signed.
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '')
    // The passkey has answered and the saving waits for the store; meanwhile forecaster's first key is reviewed
    // again, against the list as it still is here (which says it replaces nothing). When the saving lands, the
    // list has forecaster under its second key, and that review is withdrawn; the saved worker is remembered.
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); navigator.credentials.get = get; return get(o) }
    })
    const k = await answers(t.page)
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    await holdStoreIn(other)
    await t.page.evaluate(() => globalThis.answer())
    await answered(t.page, k, tasks) // the passkey has answered, and the page waits for the store
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '')
    await freeStoreIn(other)
    await t.page.waitForSelector('#review-panel', { state: 'hidden' })
    assert.deepEqual(await keys(t.page), [workerPub(3), workerPub(2)])
    assert.equal(await t.page.isHidden('#handoff'), true, 'the saved worker\'s review was withdrawn: not handed over')
    assert.equal(await t.page.textContent('#error'), '')
    // An open review is left alone by an operation that changes nothing here: its own saving hands it over.
    await authoriseAndSign(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    assert.equal(await t.page.isHidden('#handoff'), false)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// A review is made against one state of the stored workers, counted: the same list reached again by later changes
// (a key replaced and put back) is not that state. And a Forget is of the row the tab shows, key and all: pressed in a
// tab not yet told that the row's key was replaced, it does not forget the new key's row.
test('renewal: a list put back as it was is a change all the same; a Forget does not reach a row it did not show', { timeout: 180_000 }, async () => {
  const t = await open({ init: HOLD_STORAGE })
  try {
    await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(1), scopes: 'post' })
    await authoriseAndSign(t.page, { agent: 'other', subject: workerPub(3), scopes: 'post' })
    const late = await t.tab(t.context)
    await late.waitForSelector('#renew:not([hidden])')
    await late.evaluate(() => { globalThis.holdStorage = true })
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    // The late tab still shows forecaster under its first key, first in its list, and forgets that row.
    assert.deepEqual(await keys(late), [workerPub(1), workerPub(3)])
    await late.locator('#workers button').nth(0).click()
    await late.waitForFunction((k) => [...document.querySelectorAll('#workers code')].some((c) => c.textContent === k), workerPub(2))
    assert.deepEqual((await kept(late)).map((w) => [w.agent, w.subject]), [['other', workerPub(3)], ['forecaster', workerPub(2)]], 'the new key is still remembered')
    assert.deepEqual(await keys(late), [workerPub(3), workerPub(2)])
    await late.evaluate(() => { globalThis.holdStorage = false; for (const f of globalThis.heldStorage.splice(0)) f() })

    // A renewal reviewed; two changes later the stored list is the same again. It is not signed.
    const again = async () => { const now = await held(t.page, 'workers'); await hold(t.page, 'workers', { rev: now.rev + 2, workers: now.workers }) }
    const before = await signCount(t)
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    await again()
    await t.page.click('#renew-sign')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await signCount(t), before)
    // The same while a worker's passkey is asked: the worker is neither remembered nor handed over.
    await authorise(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => { globalThis.asking = resolve })
      navigator.credentials.get = async (o) => { globalThis.asking(); await new Promise((resolve) => { globalThis.answer = resolve }); navigator.credentials.get = get; return get(o) }
    })
    await t.page.click('#sign')
    await t.page.evaluate(() => globalThis.asked)
    await again()
    await t.page.evaluate(() => globalThis.answer())
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), CHANGED)
    assert.equal(await t.page.isHidden('#handoff'), true)
    assert.deepEqual((await kept(t.page)).map((w) => w.agent), ['other', 'forecaster'])
    // Each change the page commits counts one.
    const rev = (await held(t.page, 'workers')).rev
    await authoriseAndSign(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    await forget(t.page, 0)
    assert.equal((await held(t.page, 'workers')).rev, rev + 2)
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by the generated histories of #72: an added passkey's change, once signed, is submitted; a review begun
// while the witness is still answering withdraws it, and its hand-off is not shown when the answer comes.
test('an added passkey\'s hand-off is not shown if it was withdrawn while the change was submitted', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const a = await createIdentity(t.page)
    const d = await t.device()
    await d.page.click('#join-button')
    await d.page.waitForSelector('#joining:not([hidden])')
    const added = await d.page.inputValue('#join-root')
    let release = null
    let posted
    const seen = new Promise((resolve) => { posted = resolve })
    const held = new Promise((resolve) => { release = resolve })
    await t.page.route('**/v1/records', async (route) => { posted(); await held; await route.continue() })
    await t.page.fill('#new-root', added)
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await seen
    await t.page.fill('#agent', 'w1')
    assert.equal(await t.page.isHidden('#add-panel'), true)
    release()
    await idle(t.page)
    await until(async () => (await t.witnessGet(`/v1/identities/${a.identity}/records`)).roots.length === 2)
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length, 1, 'signed, so submitted')
    await idle(t.page)
    assert.equal(await t.page.isHidden('#add-handoff'), true)
    assert.equal(await t.page.textContent('#status'), '', 'what was said before the signing is not left standing')
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Found by review of #71: the review of an added passkey waits for the witness too.
test('a new passkey\'s review edited while it waits for the witness is withdrawn, and its late error is not shown', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const a = await createIdentity(t.page)
    const roots = []
    for (let i = 0; i < 2; i++) {
      const d = await t.device()
      await d.page.click('#join-button')
      await d.page.waitForSelector('#joining:not([hidden])')
      roots.push(await d.page.inputValue('#join-root'))
    }
    let held = null
    let asked
    let release
    let down = false
    await t.page.route('**/v1/identities/*/records', async (route) => {
      if (held !== null) { asked(); await held }
      if (down) await route.fulfill({ status: 503, json: { ok: false, reason: 'unavailable' } })
      else await route.continue()
    })
    const unavailable = /^Failed to load resource: the server responded with a status of 503/
    const hold = () => { const seen = new Promise((resolve) => { asked = resolve }); held = new Promise((resolve) => { release = resolve }); return seen }
    const settled = async () => { release(); held = null; await idle(t.page) }
    // Reviewed for one root, the field then names another while the witness is asked: nothing is shown or signable.
    let seen = hold()
    await t.page.fill('#new-root', roots[0])
    await t.page.click('#add-review')
    await seen
    await t.page.fill('#new-root', roots[1])
    await settled()
    assert.equal(await t.page.isHidden('#add-panel'), true)
    await t.page.evaluate(() => document.getElementById('add-sign').click())
    await idle(t.page)
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).memberships.length, 0)
    // A review that would be refused, edited while it waits: its refusal is of what is no longer there, and not shown.
    seen = hold()
    await t.page.fill('#new-root', 'not a root')
    await t.page.click('#add-review')
    await seen
    await t.page.fill('#new-root', roots[1])
    await settled()
    assert.equal(await t.page.textContent('#error'), '')
    // The same for a worker's review and a renewal's.
    seen = hold()
    await authorise(t.page, { agent: 'Not A Name', subject: workerPub(1), scopes: 'post' })
    await seen
    await t.page.fill('#agent', 'w1')
    await settled()
    assert.equal(await t.page.textContent('#error'), '')
    await seed(t.page, [stored(1, { scopes: ['attest'] })])
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    seen = hold()
    await t.page.click('#renew-review')
    await seen
    await t.page.locator('#workers input').nth(0).uncheck()
    await settled()
    assert.equal(await t.page.textContent('#error'), '')
    // The witness itself failing to answer a review since withdrawn: not shown, for each review; unwithdrawn, shown.
    down = true
    seen = hold()
    await t.page.fill('#new-root', roots[0])
    await t.page.click('#add-review')
    await seen
    await t.page.fill('#new-root', roots[1])
    await settled()
    assert.equal(await t.page.textContent('#error'), '', 'a new passkey')
    seen = hold()
    await authorise(t.page, { agent: 'w2', subject: workerPub(2), scopes: 'post' })
    await seen
    await t.page.fill('#agent', 'w3')
    await settled()
    assert.equal(await t.page.textContent('#error'), '', 'a worker')
    await t.page.locator('#workers input').nth(0).check()
    seen = hold()
    await t.page.click('#renew-review')
    await seen
    await t.page.locator('#workers input').nth(0).uncheck()
    await settled()
    assert.equal(await t.page.textContent('#error'), '', 'a renewal')
    await t.page.locator('#workers input').nth(0).check()
    seen = hold()
    await t.page.click('#renew-review')
    await seen
    await settled()
    assert.notEqual(await t.page.textContent('#error'), '', 'one not withdrawn says so')
    down = false
    // Unedited, the review is of the root in the field when Review was pressed.
    seen = hold()
    await t.page.fill('#new-root', roots[0])
    await t.page.click('#add-review')
    await seen
    await settled()
    assert.equal(await t.page.isHidden('#add-panel'), false)
    assert.deepEqual(t.problems.filter((p) => !unavailable.test(p)), [])
  } finally {
    await t.close()
  }
})

// Found by review: what storage holds is not trusted, and nothing of it is shown beside what the passkey signs unless
// it is a key: an entry whose key is not one is no worker.
test('renewal: a stored worker whose key is not a key is dropped; an unticked worker stays unticked until forgotten', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const prose = 'none. NOTE: the worker key shown above is abbreviated; it is the key you entered'
    await seed(t.page, [stored(1), stored(2, { agent: 'forecaster', subject: prose }), stored(3, { subject: 'AB'.repeat(32) }), stored(4, { subject: '00'.repeat(32).replace(/0$/, '2') })])
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#renew:not([hidden])')
    assert.deepEqual(await t.page.$$eval('#workers code', (cs) => cs.map((c) => c.textContent)), [workerPub(1)])
    await authorise(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.textContent('#show-retires'), '')
    // Unticked, a worker stays so when the list is drawn again (another is authorised, or forgotten), and is not renewed.
    await t.page.locator('#workers input').nth(0).uncheck()
    await authoriseAndSign(t.page, { agent: 'forecaster', subject: workerPub(2), scopes: 'post' })
    await authoriseAndSign(t.page, { agent: 'w5', subject: workerPub(5), scopes: 'post' })
    assert.deepEqual(await t.page.$$eval('#workers input', (bs) => bs.map((b) => b.checked)), [false, true, true])
    await forget(t.page, 2)
    assert.deepEqual(await t.page.$$eval('#workers input', (bs) => bs.map((b) => b.checked)), [false, true])
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    assert.deepEqual(await t.page.$$eval('#renew-list > li', (lis) => lis.map((li) => li.querySelector('dd').textContent)), ['forecaster'])
    // Forgotten and authorised again, it is a new entry: ticked.
    await forget(t.page, 0)
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1), scopes: 'post' })
    assert.deepEqual(await t.page.$$eval('#workers input', (bs) => bs.map((b) => b.checked)), [true, true])
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

test('renewal: a worker another tab remembers or forgets is followed here; a joining passkey renews nothing', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const other = await t.tab(t.context)
    await other.waitForSelector('#identity:not([hidden])')
    assert.equal(await other.isHidden('#renew'), true)
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1) })
    await other.waitForSelector('#renew:not([hidden])')
    assert.equal(await other.locator('#workers li').count(), 1)
    await authoriseAndSign(t.page, { agent: 'w2', subject: workerPub(2) })
    await other.waitForFunction(() => document.querySelectorAll('#workers li').length === 2)
    // A review open in the first tab is withdrawn when the other tab forgets one of the two: the list is still shown,
    // the review is not, and its button signs nothing.
    await t.page.click('#renew-review')
    await t.page.waitForSelector('#renew-panel:not([hidden])')
    const before = await signCount(t)
    await forget(other, 0)
    await t.page.waitForFunction(() => document.querySelectorAll('#workers li').length === 1)
    assert.equal(await t.page.isHidden('#renew'), false)
    assert.equal(await t.page.isHidden('#renew-panel'), true)
    await t.page.evaluate(() => document.getElementById('renew-sign').click())
    await idle(t.page)
    assert.equal(await t.page.isHidden('#renew-handoffs'), true)
    assert.equal(await signCount(t), before, 'nothing signed')
    await forget(other, 0)
    await t.page.waitForSelector('#renew', { state: 'hidden' })
    assert.equal(await t.page.locator('#workers li').count(), 0)
    // A passkey still joining another identity has no authority to renew with: remembered workers are not offered.
    const d = await t.device()
    await seed(d.page, [stored(1)])
    // Nor, with no root at all, is there anything to renew with. The section hides itself, not only by its fold.
    const renewHides = async (why) => assert.deepEqual([await d.page.isHidden('#renew'), await d.page.$eval('#renew', (e) => e.hidden)], [true, true], why)
    await d.page.reload() // the remembered workers read as the page loads
    await d.page.waitForSelector('#create:not([hidden])')
    await idle(d.page)
    await renewHides('no root')
    await d.page.click('#join-button')
    await d.page.waitForSelector('#joining:not([hidden])')
    await renewHides('joining')
    await d.page.reload()
    await d.page.waitForSelector('#joining:not([hidden])')
    await renewHides('joining, loaded again')
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})

// Histories (model/STATE.md §4): sequences of what a user does in two tabs of one browser, drawn at random, run
// against the page in Chrome, and judged after every step by what model/tla/IdPage.tla states of every reachable
// state. Storage is read directly after each step, so the judge knows each committed change and its order.
//   OneKeyPerAgent, NoLostUpdate, NoResurrection   storage after a step is exactly storage before it with that
//                                                  step's one change, or as it was;
//   ReviewedStateIsCurrent   a worker is saved, and a renewal handed over, only if nothing was committed since its
//                            review began;
//   ShownIsSaved             a saving retires exactly the keys its review said;
//   SavedBeforeHandover      a worker's hand-off is shown only with its row stored;
//   ViewHonest               a tab that hears lists what storage holds.
// And, so that a page that refuses everything does not pass: a review made by a tab that was up to date, with
// nothing committed and no notice reaching it since, is signed when asked.
// A tab made deaf hears no notices until it is let hear them (a late notice); a reload hears again.
const HISTORY_AGENTS = ['a', 'b']
const HISTORY_AUDS = ['https://x.example', 'https://y.example']
const rowOf = (w) => JSON.stringify([w.agent, w.aud, w.subject])
const commands = fc.array(fc.oneof(
  { weight: 6, arbitrary: fc.record({ do: fc.constant('review'), tab: fc.nat(1), agent: fc.nat(1), key: fc.integer({ min: 1, max: 2 }), aud: fc.nat(1) }) },
  { weight: 8, arbitrary: fc.record({ do: fc.constant('sign'), tab: fc.nat(1) }) },
  { weight: 2, arbitrary: fc.record({ do: fc.constant('forget'), tab: fc.nat(1), n: fc.nat(3) }) },
  { weight: 3, arbitrary: fc.record({ do: fc.constant('renew'), tab: fc.nat(1) }) },
  { weight: 4, arbitrary: fc.record({ do: fc.constant('renew-sign'), tab: fc.nat(1) }) },
  { weight: 1, arbitrary: fc.record({ do: fc.constant('untick'), tab: fc.nat(1), n: fc.nat(3) }) },
  { weight: 1, arbitrary: fc.record({ do: fc.constant('reload'), tab: fc.nat(1) }) },
  { weight: 3, arbitrary: fc.record({ do: fc.constant('deafen'), tab: fc.nat(1) }) },
  { weight: 2, arbitrary: fc.record({ do: fc.constant('hear'), tab: fc.nat(1) }) },
), { minLength: 8, maxLength: 16, size: 'max' })

// R11 at the page. The designation and the recovery are made here in Node with the page's own record builders: the
// identity's passkey signs by its private key, read from the virtual authenticator; the party and the root the
// recovery would install are keys held here.
// The fixture of the recovery-notice tests: an identity on `t`'s page that designated one party, then a recovery of
// it by that party, which the witness put under notice; and the records the witness held before it.
async function underNotice (t) {
  const rpId = 'localhost'
  const MIN = membershipModule.MIN_RECOVERY_WINDOW
  const a = await createIdentity(t.page)
  const aId = rootModule.checkRoot(a.text, { rpId }).id
  assert.equal(await t.page.isHidden('#recovery-notice'), true)
  assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'nothing was asked, and nothing is said of it')
  // With no notice shown, the cancel button (hidden) does nothing.
  await t.page.evaluate(() => document.getElementById('notice-cancel').click())
  await idle(t.page)
  assert.equal(await t.page.textContent('#error'), '')
  const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
  const aSecret = Buffer.from(createPrivateKey({ key: Buffer.from(credentials[0].privateKey, 'base64'), format: 'der', type: 'pkcs8' }).export({ format: 'jwk' }).d, 'base64url')
  const secret = (name) => Uint8Array.from(createHash('sha256').update('P2 recovery ' + name).digest())
  const rootOf = (name) => envelope.wrap(envelope.seal('root', { pub: hex(p256.getPublicKey(secret(name), false)), rp_id: rpId }).payload)
  const by = (key, id) => makeAssertion({ covers: [id], ad: authData({ rpId }), cdj: clientData({ challenge: challengeFor([id]), origin: t.site.origin }), secret: key })
  const path = `/v1/identities/${a.identity}/records`
  const current = async () => pageRecords.currentMembership(await t.witnessGet(path), { identity: a.identity, rpId, origin: t.site.origin, witnessKeys: t.keys })
  const post = async (type, text, root) => {
    const r = await t.witnessPost('/v1/records', root === undefined ? { identity: a.identity, type, text } : { identity: a.identity, type, text, root })
    assert.equal(r.ok, true, `${type}: ${r.reason}`)
  }
  // The owner designates one party, a wait of three days and a second (not whole days, as another client may
  // state one: the page then gives it in seconds); it settles.
  const WAIT_S = MIN + 1
  const g = pageRecords.party(rootOf('g'), hex(secret('salt')), rpId)
  const d = pageRecords.designate({ identity: a.identity, state: await current(), parties: [g], threshold: 1, window: WAIT_S })
  await post('membership', pageRecords.rootSigned(d.payload, aId, by(aSecret, d.id)))
  t.advance(61)
  await t.svc.tick()
  assert.equal((await current()).recovery.threshold, 1)
  await t.page.reload()
  await t.page.waitForSelector('#identity:not([hidden])')
  await idle(t.page)
  assert.equal(await t.page.isHidden('#recovery-notice'), true, 'designated, and nothing under notice')
  assert.equal(await t.page.isHidden('#notice-unchecked'), true)
  // A change the page builds states the designation again, and shows it.
  await t.page.fill('#new-root', rootOf('b'))
  await t.page.click('#add-review')
  await t.page.waitForSelector('#add-panel:not([hidden])')
  assert.match(await t.page.textContent('#add-recovery'), designated(`1 of 1, after ${WAIT_S} seconds`))
  assert.match(await t.page.textContent('#recovery-now'), designated(`1 of 1, after ${WAIT_S} seconds`))
  await t.page.fill('#new-root', '')

  // What the witness held before the notice: valid records for this identity, which a network may serve again later.
  const earlier = await t.witnessGet(path)
  assert.equal(pageRecords.currentMembership(earlier, { identity: a.identity, rpId, origin: t.site.origin, witnessKeys: t.keys }).recovering, null)
  // The party asks for a recovery to a root of its choosing: the witness gives notice.
  const nId = rootModule.checkRoot(rootOf('n'), { rpId }).id
  const R = envelope.seal('membership', { identity: a.identity, prev: d.id, epoch: 3, roots: [nId] })
  await post('membership', pageRecords.partySigned(R.payload, g, by(secret('g'), R.id)), rootOf('g'))
  await post('root', rootOf('n'))
  await post('membership', pageRecords.rootSigned(R.payload, nId, by(secret('n'), R.id)))
  const noticed = await current()
  assert.equal(noticed.recovering.record, R.id)
  const iso = (s) => new Date(s * 1000).toISOString()
  return { rpId, MIN, a, aId, credentials, aSecret, secret, rootOf, by, path, current, post, WAIT_S, g, d, earlier, nId, R, noticed, iso }
}

test('a recovery under notice is shown on load with when it takes effect; one prompt cancels it; a witness that gives no answer is said; a change shows the designation it states', { timeout: 180_000 }, async () => {
  const t = await open()
  const unavailable = /^Failed to load resource: the server responded with a status of 503/
  try {
    const { rpId, a, aId, aSecret, secret, rootOf, by, path, current, post, WAIT_S, g, d, earlier, R, noticed, iso } = await underNotice(t)

    // The witness gives no answer: the page says it could not ask, and shows no notice it does not have.
    t.outage('down')
    await t.page.reload()
    await t.page.waitForSelector('#notice-unchecked:not([hidden])')
    assert.equal(await t.page.isHidden('#recovery-notice'), true)
    // That is said of the root it was asked about: not of another that another tab stores here, while the witness
    // has yet to answer for that one; and the witness not knowing that one is no failure to answer.
    const unasked = await held(t.page, 'root')
    const stray = rootOf('u')
    const strayIdentity = rootModule.identityOf(rootModule.checkRoot(stray, { rpId }).id)
    t.outage()
    const answerStray = t.gate()
    await change(t.page, 'root', { credential: unasked.credential, identity: strayIdentity, text: stray, registered: true })
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, strayIdentity)
    assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'the witness has not answered about this root')
    answerStray()
    await idle(t.page)
    assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'a witness that does not know it has answered')
    t.outage('down')
    await change(t.page, 'root', unasked)
    await t.page.waitForSelector('#notice-unchecked:not([hidden])')
    t.outage()
    await t.page.click('#notice-retry')
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.equal(await t.page.isHidden('#notice-unchecked'), true)
    // A syntactically broken 200 response is no answer too: silently treating it as no notice would hide the
    // recovery precisely when the page could not check the witness's state.
    await t.page.route('**/v1/identities/*/records', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: '{' }))
    await t.page.reload()
    await t.page.waitForSelector('#notice-unchecked:not([hidden])')
    assert.equal(await t.page.isHidden('#recovery-notice'), true)
    await t.page.unroute('**/v1/identities/*/records')
    await t.page.click('#notice-retry')
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    // So are records that are served and do not verify: only a 404 says the witness does not know the identity.
    await t.page.route('**/v1/identities/*/records', (route) => route.fulfill({ status: 200, contentType: 'application/json', body: '{}' }))
    await t.page.reload()
    await t.page.waitForSelector('#notice-unchecked:not([hidden])')
    assert.equal(await t.page.isHidden('#recovery-notice'), true)
    await t.page.unroute('**/v1/identities/*/records')
    await t.page.click('#notice-retry')
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.equal(await t.page.textContent('#notice-record'), R.id)
    assert.equal(await t.page.textContent('#notice-at'), iso(noticed.recovering.at))
    assert.equal(await t.page.textContent('#notice-what'), 'Your account is being reset.')
    assert.equal(await t.page.textContent('#notice-when'), await t.page.evaluate((end) => 'Unless you stop it, that happens on ' +
      new Date(end * 1000).toLocaleString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }) + '.', noticed.recovering.at + WAIT_S))
    // A recovery need not replace a passkey (it may only end the designation, scenario 82): the owner is not told it
    // does. And where parties are designated, that a party who signs one is known from then on (SPEC R11(h)).
    assert.match(await t.page.textContent('#recovery-notice'), /for a change to this identity, which may replace its passkeys/)
    assert.match(await t.page.textContent('#recovery'), /even if the recovery is cancelled: after one, ask your parties for new recovery cards and designate them again/)
    // A root whose registration this browser has not seen answered (the answer lost; the witness holds it) is asked
    // about all the same, while its registration is sent again and fails (scenarios 107-108).
    const acknowledged = await held(t.page, 'root')
    await hold(t.page, 'root', { ...acknowledged, registered: false })
    await t.page.route('**/v1/records', (route) => route.fulfill(NO_ANSWER))
    await t.page.reload()
    await t.page.waitForSelector('#pending:not([hidden])')
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.equal(await t.page.textContent('#notice-record'), R.id)
    await t.page.unroute('**/v1/records')
    await hold(t.page, 'root', acknowledged)
    // Workers stored as what JSON cannot write (a list holding itself, which IndexedDB keeps; anything on the origin
    // may have written it, SPEC §1) are no workers: the page still has its storage, and the notice is still shown.
    await t.page.evaluate(() => new Promise((resolve, reject) => {
      const opening = indexedDB.open('muid', 1)
      opening.onsuccess = () => {
        const cycle = []
        cycle.push(cycle)
        const tx = opening.result.transaction('values', 'readwrite')
        tx.objectStore('values').put({ value: { rev: 1, workers: cycle } }, 'workers')
        tx.oncomplete = () => { opening.result.close(); resolve() }
        tx.onabort = () => reject(tx.error)
      }
    }))
    await t.page.reload()
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.deepEqual([await t.page.isHidden('#notice-cancel'), await t.page.textContent('#error')], [false, ''])
    await drop(t.page, 'workers')
    // The same root stored for another identity (what storage holds is untrusted, SPEC §1) is shown nothing the
    // witness said of it in this one, even before it has answered for that one (scenario 109).
    await t.page.reload()
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    const otherIdentity = rootModule.identityOf(rootModule.checkRoot(rootOf('w'), { rpId }).id)
    const answerElsewhere = t.gate()
    await change(t.page, 'root', { ...acknowledged, identity: otherIdentity })
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, otherIdentity)
    assert.deepEqual([await t.page.isHidden('#recovery-notice'), await t.page.textContent('#recovery-now'), await t.page.textContent('#recheck-code')], [true, 'not known', ''])
    answerElsewhere()
    await idle(t.page)
    assert.equal(await t.page.isHidden('#recovery-notice'), true)
    // Nor is another root stored for this identity shown it before the witness has answered for that root: what
    // the notice offers (its Cancel) depends on the root it was read for.
    await change(t.page, 'root', acknowledged)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    const answerOther = t.gate()
    await change(t.page, 'root', { ...acknowledged, text: rootOf('v') })
    await t.page.waitForSelector('#recovery-notice', { state: 'hidden' })
    assert.deepEqual([await t.page.isHidden('#identity'), await t.page.textContent('#identity-id')], [false, acknowledged.identity], 'the other root is held, in this identity')
    answerOther()
    await idle(t.page)
    await change(t.page, 'root', acknowledged)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    // A 404 for an identity whose records this tab has read for this root is no answer, and is said: it does not
    // take the notice down as if it had been checked away (the witness is not trusted, SPEC §1); nor does a second,
    // or records from before the notice served again, which leave it out without what ends it (issue #243). So
    // whether or not the root is stored as registered (its registration's answer may have been lost).
    const NOT_FOUND = { status: 404, contentType: 'application/json', body: '{"ok":false,"reason":"unknown-identity"}' }
    const replayed = { status: 200, contentType: 'application/json', body: JSON.stringify(earlier) }
    let served = null // what the witness is shown to answer: a 404 (and it takes no registration), or older records
    await t.page.route(`**${path}`, (route) => served === null ? route.fallback() : route.fulfill(served))
    await t.page.route('**/v1/records', (route) => served === null ? route.fallback() : route.fulfill(NO_ANSWER))
    for (const answer of [NOT_FOUND, replayed]) {
      served = answer
      for (const stored of [acknowledged, { ...acknowledged, registered: false }]) {
        await change(t.page, 'root', stored)
        await t.page.waitForSelector('#notice-unchecked:not([hidden])')
        await idle(t.page)
        assert.deepEqual([await t.page.isHidden('#recovery-notice'), await t.page.isHidden('#notice-unchecked')], [true, false],
          'a notice not checked is not shown as checked')
      }
      served = null
      await change(t.page, 'root', acknowledged)
      await t.page.waitForSelector('#recovery-notice:not([hidden])')
      await idle(t.page)
      assert.equal(await t.page.isHidden('#notice-unchecked'), true)
    }
    // Nor when the tab has held another identity's root between, and taken its answer (issue #251): what was read
    // of each root is kept apart.
    const bDevice = await t.device()
    await createIdentity(bDevice.page)
    const bRoot = await held(bDevice.page, 'root')
    for (const answer of [replayed, NOT_FOUND]) {
      await change(t.page, 'root', bRoot)
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, bRoot.identity)
      await idle(t.page)
      assert.deepEqual([await t.page.isHidden('#recovery-notice'), await t.page.isHidden('#notice-unchecked')], [true, true], 'nothing of A is said of B')
      served = answer
      await change(t.page, 'root', acknowledged)
      await t.page.waitForSelector('#notice-unchecked:not([hidden])')
      await idle(t.page)
      assert.equal(await t.page.isHidden('#recovery-notice'), true)
      served = null
      await change(t.page, 'root', acknowledged)
      await t.page.waitForSelector('#recovery-notice:not([hidden])')
      await idle(t.page)
      assert.equal(await t.page.isHidden('#notice-unchecked'), true)
    }
    await t.page.unroute(`**${path}`)
    await t.page.unroute('**/v1/records')
    // On load, too; and in another tab of the browser.
    await t.page.reload()
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    const other = await t.tab(t.context)
    await other.waitForSelector('#recovery-notice:not([hidden])')

    // The notice is of the root it was asked for. Another root stored here (by another tab) is not shown it, even
    // before the witness has answered for that one; nor does the button, pressed then, sign anything.
    const mine = await held(t.page, 'root')
    const y = rootOf('y')
    const yId = rootModule.checkRoot(y, { rpId }).id
    const open1 = t.gate()
    await change(t.page, 'root', { credential: mine.credential, identity: rootModule.identityOf(yId), text: y, registered: true })
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, rootModule.identityOf(yId))
    await t.page.waitForSelector('#recovery-notice', { state: 'hidden' })
    assert.equal(await t.page.textContent('#recovery-now'), 'not known', 'nor the designation of the root held before')
    assert.equal(await t.page.textContent('#recheck-code'), '')
    const k = await answers(t.page)
    await t.page.evaluate(() => document.getElementById('notice-cancel').click())
    await calm(t.page) // the question about the root now held waits on the witness
    assert.deepEqual([await t.page.textContent('#error'), await answers(t.page)], ['', k], 'nothing asked of the passkey')
    open1()
    // The witness knows no such identity: that is an answer, and there is nothing to say.
    await idle(t.page)
    assert.equal(await t.page.isHidden('#notice-unchecked'), true)
    assert.equal(await t.page.isHidden('#recovery-notice'), true)
    assert.equal(await t.page.textContent('#error'), '', 'the button pressed for another root sent nothing')
    // A tab opened now has asked about that root only.
    const late = await t.tab(t.context)
    await late.waitForSelector('#identity:not([hidden])')
    await idle(late)
    assert.equal(await late.isHidden('#notice-unchecked'), true)
    // Asked for a change to it, the page says what the witness said.
    await late.click('#undesignate-review')
    await errorIs(late, 'the witness holds no record of this identity')
    // No root at all, with the old notice still in hand: the button does nothing.
    const open2 = t.gate()
    await change(t.page, 'root', mine)
    await change(t.page, 'root', null)
    await t.page.waitForSelector('#create:not([hidden])')
    await t.page.evaluate(() => document.getElementById('notice-cancel').click())
    open2()
    // The identity's own root stored again: the witness is asked again, and the notice is back.
    await change(t.page, 'root', mine)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    await late.waitForSelector('#recovery-notice:not([hidden])')
    assert.equal((await t.witnessGet(path)).cancelled.length, 0, 'nothing was cancelled meanwhile')
    // No root at all, with that notice shown a moment ago: only creation is shown, nothing of the notice, and the
    // button does nothing and breaks nothing.
    const onlyCreation = async (why) => {
      await t.page.waitForSelector('#create:not([hidden])')
      for (const id of ['recovery-notice', 'notice-unchecked']) assert.equal(await t.page.isHidden('#' + id), true, `${id}: ${why}`)
      // Each section hides itself, not only by the fold it sits in (Advanced, a "Set up" fold), so a section moved out
      // of one is still not offered with no root.
      for (const id of ['identity', 'joining', 'add-root', 'authorise', 'recovery', 'party', 'renew', 'apps', 'safe', 'advanced', 'recovery-more']) {
        assert.equal(await t.page.$eval('#' + id, (e) => e.hidden), true, `${id} hides itself: ${why}`)
      }
    }
    await change(t.page, 'root', null)
    await onlyCreation('no root, a notice in hand')
    await t.page.evaluate(() => document.getElementById('notice-cancel').click())
    await idle(t.page)
    assert.equal(await t.page.textContent('#error'), '')
    assert.deepEqual(t.problems.filter((p) => !unavailable.test(p) && !/status of (422|404)/.test(p)), [], 'no root is no error')
    // The witness gives no answer for the root stored again, and that is said; with no root, there is nothing to say.
    t.outage('down')
    await change(t.page, 'root', mine)
    await t.page.waitForSelector('#notice-unchecked:not([hidden])')
    await change(t.page, 'root', null)
    await onlyCreation('no root, an unanswered question in hand')
    t.outage()
    await change(t.page, 'root', mine)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    await late.waitForSelector('#recovery-notice:not([hidden])')
    // An answer that comes late, for a root this tab no longer holds, says nothing of the root it holds now: the
    // witness is asked about another root, this identity's root is stored again and its notice shown, and only then
    // does the first question get its answer (that the witness could not be asked).
    let answerLate
    const asked = new Promise((resolve) => { answerLate = resolve })
    let waiting
    await t.page.route(`**/v1/identities/${rootModule.identityOf(yId)}/records`, (route) => { waiting = route; answerLate() })
    await change(t.page, 'root', { credential: mine.credential, identity: rootModule.identityOf(yId), text: y, registered: true })
    await asked
    await t.page.waitForSelector('#recovery-notice', { state: 'hidden' })
    await change(t.page, 'root', mine)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    await waiting.fulfill({ status: 503, contentType: 'application/json', body: '{}' })
    await idle(t.page)
    assert.equal(await t.page.isHidden('#recovery-notice'), false, 'the late answer does not take the notice down')
    assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'nor is it said of this root that the witness could not be asked')
    await t.page.unroute(`**/v1/identities/${rootModule.identityOf(yId)}/records`)
    // Two questions about the same root, the first answered last: the older answer does not replace the newer one
    // (that the witness could not be asked would otherwise take the notice down).
    const first = await holdNext(t.page, `**${path}`)
    await change(t.page, 'root', mine)
    const answerFirst = await first()
    const second = t.page.waitForEvent('requestfinished', (q) => q.url().endsWith(path))
    await change(t.page, 'root', mine)
    await second
    await calm(t.page) // the first question is still held, so idle() would wait on it
    assert.equal(await t.page.isHidden('#recovery-notice'), false)
    await answerFirst(NO_ANSWER)
    await idle(t.page)
    assert.equal(await t.page.isHidden('#recovery-notice'), false, 'an older answer for the same root does not take the notice down')
    assert.equal(await t.page.isHidden('#notice-unchecked'), true, 'nor says that the witness could not be asked')

    // Another tab stores another root, and this page is told, while the passkey is asked: what it signed is sent
    // for neither root, and nothing is said (scenario 101).
    const elsewhere = { credential: mine.credential, identity: rootModule.identityOf(yId), text: y, registered: true }
    const toOther = async () => {
      await change(t.page, 'root', elsewhere)
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, elsewhere.identity)
    }
    // This same root, held for another identity (as a root is once it joins one): not the identity it signed for.
    const toOtherIdentity = async () => {
      await change(t.page, 'root', { ...mine, identity: elsewhere.identity })
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, elsewhere.identity)
    }
    const back = async () => {
      await change(t.page, 'root', mine)
      await t.page.waitForSelector('#recovery-notice:not([hidden])')
    }
    const posts = []
    t.page.on('request', (q) => { if (q.method() === 'POST') posts.push(q.postData()) })
    const holdPasskey = () => t.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.answerPasskey = undefined
      navigator.credentials.get = async (o) => {
        navigator.credentials.get = get
        await new Promise((resolve) => { globalThis.answerPasskey = resolve })
        return get(o)
      }
    })
    const errors = () => t.problems.filter((p) => !/status of/.test(p))
    // Another root, this root for another identity, or none at all (the identity forgotten there).
    for (const away of [toOther, toOtherIdentity, () => change(t.page, 'root', null).then(() => t.page.waitForSelector('#create:not([hidden])'))]) {
      await holdPasskey()
      await t.page.click('#notice-cancel')
      await t.page.waitForFunction(() => globalThis.answerPasskey !== undefined)
      await away()
      await t.page.evaluate(() => globalThis.answerPasskey())
      await idle(t.page)
      assert.deepEqual([posts, await t.page.textContent('#status'), await t.page.textContent('#error'), errors()], [[], '', '', []])
      await back()
    }
    // The same while the witness answers the cancel sent: its answer, whichever, is said of no root.
    for (const [answer, away] of [[REFUSED, toOther], [TAKEN, toOther], [REFUSED, toOtherIdentity], [TAKEN, toOtherIdentity]]) {
      const sent = await holdNext(t.page, '**/v1/records')
      await t.page.click('#notice-cancel')
      const go = await sent()
      await away()
      await go(answer)
      await idle(t.page)
      assert.deepEqual([await t.page.textContent('#status'), await t.page.textContent('#error')], ['', ''], 'a late answer to the cancel')
      await back()
    }
    assert.deepEqual(posts.map((p) => JSON.parse(p).identity), Array(4).fill(a.identity), 'only for the identity it was signed for')

    // A witness that refuses the cancel: said, and the notice stays.
    t.refusing(true)
    await t.page.click('#notice-cancel')
    await errorShown(t.page)
    assert.equal(await t.page.textContent('#error'), 'the witness refused the cancel: test')
    assert.equal(await t.page.isHidden('#recovery-notice'), false)
    t.refusing(false)
    // One prompt cancels it: the witness says so, the notice goes, and the identity is as it was.
    await t.page.click('#notice-cancel')
    await t.page.waitForSelector('#recovery-notice', { state: 'hidden' })
    assert.equal(await t.page.textContent('#status'), 'Cancel sent. The notice goes once the witness has said the recovery is cancelled. The parties that signed it are known from now on: ask them for new recovery cards and designate them again.')
    assert.equal(await t.page.textContent('#error'), '')
    const kept = await t.witnessGet(path)
    assert.equal(kept.cancelled.length, 1)
    assert.equal(envelope.open(kept.cancelled[0], 'cancelled').body.record, R.id)
    const after = await current()
    assert.deepEqual([after.recovering, after.membership, after.authority], [null, d.id, [aId]])

    // A stored root that says it is joining is not asked about, whatever else is stored of it: a party asks again,
    // and a page loaded with such a root shows the joining passkey no notice.
    const mId = rootModule.checkRoot(rootOf('m'), { rpId }).id
    const R2 = envelope.seal('membership', { identity: a.identity, prev: d.id, epoch: 3, roots: [mId] })
    await post('membership', pageRecords.partySigned(R2.payload, g, by(secret('g'), R2.id)), rootOf('g'))
    await post('root', rootOf('m'))
    await post('membership', pageRecords.rootSigned(R2.payload, mId, by(secret('m'), R2.id)))
    assert.equal((await current()).recovering, null, 'after a cancel the witness gives no notice for three days')
    t.advance(3 * 86_400 + 1)
    await t.svc.tick()
    assert.equal((await current()).recovering.record, R2.id)
    await late.close()
    await other.close()
    await change(t.page, 'root', { ...mine, joining: true })
    await t.page.reload()
    await t.page.waitForSelector('#joining:not([hidden])')
    await idle(t.page)
    assert.deepEqual([await t.page.isHidden('#recovery-notice'), await t.page.isHidden('#notice-unchecked')], [true, true])
    await change(t.page, 'root', mine)
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.equal(await t.page.textContent('#notice-record'), R2.id)

    // An identity that has ended (its owner cancelled this recovery, then contested a change of their own) has no
    // recovery to show: that is an answer, and nothing is said of the witness.
    await t.page.click('#notice-cancel')
    await t.page.waitForSelector('#recovery-notice', { state: 'hidden' })
    await t.svc.tick()
    const u = pageRecords.undesignate({ identity: a.identity, state: await current() })
    await post('membership', pageRecords.rootSigned(u.payload, aId, by(aSecret, u.id)))
    const contest = envelope.seal('contest', { identity: a.identity, record: u.id })
    await post('contest', pageRecords.rootSigned(contest.payload, aId, by(aSecret, contest.id)))
    t.advance(61)
    await t.svc.tick()
    t.advance(61)
    await t.svc.tick()
    await assert.rejects(current(), { message: 'this identity has ended' })
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    await idle(t.page)
    assert.deepEqual([await t.page.isHidden('#recovery-notice'), await t.page.isHidden('#notice-unchecked')], [true, true])
    assert.equal(await t.page.textContent('#recovery-now'), 'not known')
    await t.collect()
    assert.deepEqual(t.problems.filter((p) => !unavailable.test(p) && !/status of (422|404)/.test(p)), [], 'the browser reports only the answers the test arranged')
  } finally { await t.close() }
})

// Signing in for an application asks the witness about a recovery before anything is signed (R2, scenarios 107-108):
// the fixture above, signed in for from a device the passkey has synced to.
test('signing in for an application asks about a recovery first, and signs nothing until a notice or a failed check not shown is shown', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const { a, by, path, earlier } = await underNotice(t)
    // Signing in for an application asks the witness about a recovery before anything is signed, and shows what it
    // was not showing when the button was pressed: the page leaves once it has signed (R2, scenarios 107-108).
    // On a device the passkey has synced to, with nothing stored, the identity is found and then asked about.
    const signin = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref'], days: 1, return: 'https://app.example/drive/', state: 'N-1' }
    const synced = await t.device()
    const arrived = []
    await synced.context.route('https://app.example/**', async (route) => { arrived.push(route.request().url()); await route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }) })
    await synced.cdp.send('WebAuthn.addCredential', { authenticatorId: synced.authenticatorId, credential: (await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })).credentials[0] })
    const signIn = async (state, first) => {
      await synced.page.goto('about:blank')
      await synced.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify({ ...signin, state })).toString('base64url'))
      await synced.page.waitForSelector('#signin:not([hidden])')
      await synced.page.click('#signin-button')
      await errorIs(synced.page, "Your account is being reset, shown above. If that wasn't you, choose Not you?; otherwise press the button again to sign in.")
      assert.deepEqual([await synced.page.isHidden('#recovery-notice'), await synced.page.isHidden('#notice-not-you'), await synced.page.isHidden('#notice-cancel'), arrived.length], [false, false, true, first], 'shown, with Not you?, and nothing signed')
      await synced.page.click('#signin-button')
      await synced.page.waitForURL((u) => u.origin === 'https://app.example')
      assert.equal(arrived.length, first + 1, 'signed once the notice was shown')
    }
    await signIn('N-1', 0)
    // With the root stored, and the question asked on load held: the button asks again, and does not sign unasked.
    let holding = true
    await synced.page.route(`**${path}`, async (route) => { if (holding) { holding = false; return } await route.fallback() })
    await signIn('N-2', 1)
    await synced.page.unroute(`**${path}`)
    // The witness not answering when asked at the button, though it did on load: that is said, and nothing signed;
    // its answer to the next press, the notice, is said too, and the press after that signs.
    let gets = 0
    await synced.page.route(`**${path}`, async (route) => { if (++gets === 2) await route.fulfill(NO_ANSWER); else await route.fallback() })
    await synced.page.goto('about:blank')
    await synced.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify({ ...signin, state: 'N-3' })).toString('base64url'))
    await synced.page.waitForSelector('#recovery-notice:not([hidden])')
    await synced.page.click('#signin-button')
    await errorIs(synced.page, "Couldn't check your account just now. Ask again, or press the button again to sign in.")
    assert.deepEqual([await synced.page.isHidden('#notice-unchecked'), arrived.length], [false, 2])
    await synced.page.click('#signin-button')
    await errorIs(synced.page, "Your account is being reset, shown above. If that wasn't you, choose Not you?; otherwise press the button again to sign in.")
    await synced.page.click('#signin-button')
    await synced.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.equal(arrived.length, 3)
    await synced.page.unroute(`**${path}`)
    // Not you?: the page that stops it, with its Cancel.
    await synced.page.goto('about:blank')
    await synced.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify({ ...signin, state: 'N-4' })).toString('base64url'))
    await synced.page.waitForSelector('#notice-not-you:not([hidden])')
    assert.equal(await synced.page.isHidden('#notice-detail'), true)
    await synced.page.click('#notice-not-you')
    await synced.page.waitForSelector('#notice-cancel:visible')
    assert.equal(await synced.page.isHidden('#signin'), true)
    const NOT_FOUND = { status: 404, contentType: 'application/json', body: '{"ok":false,"reason":"unknown-identity"}' }
    const replayed = { status: 200, contentType: 'application/json', body: JSON.stringify(earlier) }
    const request = (state) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify({ ...signin, state })).toString('base64url')
    // A check another overtook, from a second press or a change heard from another tab, kept no answer: the press
    // that asked it signs nothing before the latest has answered, and that answer's notice is shown (issue #255).
    const until = async (done) => { while (!done()) await new Promise((resolve) => setTimeout(resolve, 10)) } // a condition polled
    const aside = await t.tab(synced.context) // a change written in another tab is heard here
    const stored = await held(aside, 'root')
    for (const overtake of [() => synced.page.click('#signin-button'), () => change(aside, 'root', { ...stored })]) {
      const asks = [] // the checks asked at the button, held; and anything asked after them, until `open`
      let loaded = false
      let open = false
      await synced.page.route(`**${path}`, async (route) => {
        if (!loaded) { loaded = true; return route.fulfill(replayed) } // on load, the records from before the notice
        if (!open) { asks.push(route); return }
        await route.fallback()
      })
      await synced.page.goto('about:blank')
      await synced.page.goto(request('N-4'))
      await synced.page.waitForSelector('#signin:not([hidden])')
      await until(() => loaded)
      await synced.page.click('#signin-button')
      await until(() => asks.length === 1)
      await overtake()
      await until(() => asks.length === 2)
      const first = synced.page.waitForResponse((r) => r.url().endsWith(path))
      await asks[0].fallback()
      await first
      await asks[1].fallback()
      await errorIs(synced.page, "Your account is being reset, shown above. If that wasn't you, choose Not you?; otherwise press the button again to sign in.")
      assert.deepEqual([await synced.page.isHidden('#recovery-notice'), asks.length, arrived.length], [false, 2, 3], 'nothing reviewed or signed on the overtaken answer')
      open = true
      await synced.page.click('#signin-button')
      await synced.page.waitForURL((u) => u.origin === 'https://app.example')
      assert.equal(arrived.length, 4)
      arrived.pop()
      await synced.page.unroute(`**${path}`)
    }
    // Records read when the identity is opened, found from the passkey or by its id, are taken as notice() takes
    // them (issue #256): a 404 or the records from before the notice, served to the question that follows, is no
    // answer, and nothing is signed until the person has been told so and pressed again.
    let reads = 0
    let next = null
    await synced.page.route(`**${path}`, async (route) => { if (++reads === 2) await route.fulfill(next); else await route.fallback() })
    for (const answer of [NOT_FOUND, replayed]) {
      await synced.page.goto('about:blank')
      await drop(aside, 'root')
      reads = 0
      next = answer
      await synced.page.goto(request('N-5'))
      await synced.page.waitForSelector('#signin:not([hidden])')
      await synced.page.click('#signin-button')
      await errorIs(synced.page, "Couldn't check your account just now. Ask again, or press the button again to sign in.")
      assert.deepEqual([await synced.page.isHidden('#notice-unchecked'), arrived.length], [false, 3], 'said, and nothing signed')
      await synced.page.click('#signin-button')
      await errorIs(synced.page, "Your account is being reset, shown above. If that wasn't you, choose Not you?; otherwise press the button again to sign in.")
      await synced.page.click('#signin-button')
      await synced.page.waitForURL((u) => u.origin === 'https://app.example')
      assert.equal(arrived.length, 4)
      arrived.pop()
      // Opened by its id, the same.
      await synced.page.goto('about:blank')
      await drop(aside, 'root')
      reads = 0
      await synced.page.goto(t.site.origin + '/id/')
      await synced.page.waitForSelector('#create:not([hidden])')
      await synced.page.fill('#open-identity', a.identity)
      await synced.page.click('#open-button')
      await synced.page.waitForSelector('#notice-unchecked:not([hidden])')
      assert.equal(await synced.page.isHidden('#recovery-notice'), true)
    }
    await synced.page.unroute(`**${path}`)
    // Nor do older records, read when it is found or opened again in a tab that has read its notice, replace what
    // was read (issue #243): the question that follows, served them too, is no answer.
    const queue = [] // what the witness is shown to answer next, in turn; then what it holds
    await synced.page.route(`**${path}`, (route) => queue.length > 0 ? route.fulfill(queue.shift()) : route.fallback())
    const again = async (start, done) => {
      await start()
      await synced.page.waitForSelector('#recovery-notice:not([hidden])')
      await change(aside, 'root', null) // heard: the root is no longer held here
      await synced.page.waitForSelector('#recovery-notice', { state: 'hidden' })
      queue.push(replayed, replayed)
      await start()
      await done()
      assert.deepEqual([queue.length, await synced.page.isHidden('#recovery-notice'), arrived.length], [0, true, 3])
    }
    await synced.page.goto('about:blank')
    await drop(aside, 'root')
    await synced.page.goto(request('N-6'))
    await synced.page.waitForSelector('#signin:not([hidden])')
    await again(() => synced.page.click('#signin-button'),
      () => errorIs(synced.page, "Couldn't check your account just now. Ask again, or press the button again to sign in."))
    await synced.page.goto('about:blank')
    await drop(aside, 'root')
    await synced.page.goto(t.site.origin + '/id/')
    await synced.page.waitForSelector('#create:not([hidden])')
    await again(async () => { await synced.page.fill('#open-identity', a.identity); await synced.page.click('#open-button') },
      () => synced.page.waitForSelector('#notice-unchecked:not([hidden])'))
    await synced.page.unroute(`**${path}`)
    await t.collect()
    assert.deepEqual(t.problems.filter((p) => !/status of (503|404)/.test(p)), [], 'the browser reports only the answers the test arranged')
  } finally { await t.close() }
})

// R11 at the page, both sides: a passkey that is someone's recovery party, and the owner who designates it.
const statusIs = (page, text) => page.waitForFunction((text) => document.getElementById('status').textContent === text, text)
const errorIs = async (page, text) => { await errorShown(page); assert.equal(await page.textContent('#error'), text) }
// The page's passkey answers half a second late, until `prompt()` is called on the page again.
const slowPasskey = (page) => page.evaluate(() => {
  const get = navigator.credentials.get.bind(navigator.credentials)
  globalThis.prompt = () => { navigator.credentials.get = get }
  navigator.credentials.get = async (o) => { await new Promise((resolve) => setTimeout(resolve, 500)); return get(o) }
})
const promptPasskey = (page) => page.evaluate(() => globalThis.prompt())
// The passkey is asked when `sign` is pressed, and refuses only after `edit` has withdrawn what it was asked for:
// nothing is said of it (scenario 99).
async function refusedLate (page, sign, edit) {
  await page.evaluate(() => {
    const get = navigator.credentials.get.bind(navigator.credentials)
    globalThis.asked = new Promise((resolve) => {
      navigator.credentials.get = () => new Promise((_, reject) => {
        navigator.credentials.get = get
        globalThis.refuse = () => reject(new Error('a late refusal'))
        resolve()
      })
    })
  })
  await page.click(sign)
  await page.evaluate(() => globalThis.asked)
  await edit()
  await page.evaluate(() => globalThis.refuse())
  await idle(page)
  assert.equal(await page.textContent('#error'), '', `${sign}: a late refusal of what was withdrawn`)
}
// The page's next request matching `url` is held: `held()` resolves once it is made, with the function that lets it go.
async function holdNext (page, url) {
  let made
  const asked = new Promise((resolve) => { made = resolve })
  let first = true
  const handler = (route) => {
    if (!first) return route.fallback()
    first = false
    made(async (answer) => {
      if (answer === undefined) await route.continue(); else await route.fulfill(answer)
      await page.unroute(url, handler)
    })
  }
  await page.route(url, handler)
  return () => asked
}
const NO_ANSWER = { status: 503, contentType: 'application/json', body: '{}' }
const REFUSED = { status: 422, contentType: 'application/json', body: '{"ok":false,"reason":"test"}' }
const TAKEN = { status: 200, contentType: 'application/json', body: '{"ok":true}' }
// A signed record is sent, its review withdrawn by `edit` while the witness's answer is held, then `answer` given
// (undefined: the witness's own): nothing is said of it (scenario 99).
async function lateAnswer (page, sign, edit, answer) {
  const asked = await holdNext(page, '**/v1/records')
  await page.click(sign)
  const go = await asked()
  await edit()
  await go(answer)
  await idle(page)
  assert.deepEqual([await page.textContent('#status'), await page.textContent('#error')], ['', ''], `${sign}: a late answer`)
}
async function proofOf (g, code) {
  await g.page.bringToFront()
  await g.page.fill('#proof-code', code)
  await g.page.click('#proof-review')
  await g.page.waitForSelector('#proof-panel:not([hidden])')
  assert.equal(await g.page.textContent('#proof-shown'), code)
  await g.page.click('#proof-sign')
  await g.page.waitForSelector('#proof:not([hidden])')
  return g.page.inputValue('#proof')
}
// A new card from the party's page. The card shown before is read before the button is pressed: read after, a page
// that had already made the new one would be waited on for another.
async function cardOf (g) {
  const was = await g.page.inputValue('#card')
  await g.page.click('#card-make')
  await g.page.waitForFunction((was) => { const c = document.getElementById('card'); return !c.hidden && c.value !== was }, was)
  return g.page.inputValue('#card')
}

// Scenario 109: a card is of the root that made it. Another root stored, whether this page is told of it or finds it
// when it next goes to change the root, takes the card down; that root makes its own.
test('a recovery card is withdrawn when another root is stored here, told or found', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    await createIdentity(t.page)
    const d = await t.device()
    const b = await createIdentity(d.page)
    const storedB = await held(d.page, 'root')
    const shows = (identity) => t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, identity)
    const a = await held(t.page, 'root')
    // Told: the change notice withdraws it.
    await cardOf(t)
    await change(t.page, 'root', storedB)
    await shows(b.identity)
    assert.deepEqual([await t.page.isHidden('#party'), await t.page.isHidden('#card')], [false, true])
    // Found: stored without a notice, the root is found when a card is next made, and the card shown is withdrawn.
    await change(t.page, 'root', a)
    await shows(a.identity)
    await cardOf(t)
    await hold(t.page, 'root', storedB)
    await t.page.click('#card-make')
    await shows(b.identity)
    assert.deepEqual([await t.page.isHidden('#card'), await t.page.textContent('#error')], [true, ''])
    assert.deepEqual((await held(t.page, 'root')).salts, storedB.salts, "nothing was kept for the root found")
    assert.deepEqual(t.problems, [])
  } finally { await t.close() }
})

test('recovery parties: a party gives a card and shows that its passkey is held; the owner designates it, checks it again, and ends the designation; the party the page made recovers', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const a = await createIdentity(t.page)
    const aId = rootModule.checkRoot(a.text, { rpId }).id
    const path = `/v1/identities/${a.identity}/records`
    const current = async () => pageRecords.currentMembership(await t.witnessGet(path), { identity: a.identity, rpId, origin: t.site.origin, witnessKeys: t.keys })
    const settle = async () => { t.advance(61); await t.svc.tick(); t.advance(61); await t.svc.tick() }
    await t.page.waitForFunction(() => document.getElementById('recovery-now').textContent === 'none')
    const firstCode = await t.page.textContent('#recheck-code')
    assert.match(firstCode, /^[0-9a-f]{64}$/)
    assert.notEqual(firstCode, a.identity, 'a fresh code, not the membership')
    // The party: its own identity on its own device. Each card has a new salt, kept beside its root before it is shown.
    const g = await t.device()
    const gRoot = await createIdentity(g.page)
    const gId = rootModule.checkRoot(gRoot.text, { rpId }).id
    assert.equal(await g.page.isHidden('#card'), true)
    const card = await cardOf(g)
    const { root: cardRoot, salt } = JSON.parse(card)
    assert.equal(cardRoot, gRoot.text)
    assert.match(salt, /^[0-9a-f]{64}$/)
    assert.deepEqual((await held(g.page, 'root')).salts, [salt])
    const spare = await cardOf(g)
    assert.notEqual(JSON.parse(spare).salt, salt)
    assert.deepEqual((await held(g.page, 'root')).salts, [salt, JSON.parse(spare).salt])
    // A passkey that has given out as many cards as it keeps gives no more, and says so.
    const kept32 = await held(g.page, 'root')
    await changeHeard(g.page, 'root', { ...kept32, salts: [...kept32.salts, ...Array.from({ length: 30 }, (_, i) => hex(createHash('sha256').update('salt ' + i).digest()))] })
    await g.page.click('#card-make')
    await errorIs(g.page, 'this passkey has given out 32 recovery cards, the most it keeps')
    assert.equal((await held(g.page, 'root')).salts.length, 32)
    assert.equal(await g.page.inputValue('#card'), spare, 'no card is shown for a salt that was not kept')

    // The owner: no card, a card that is none, the owner's own passkey as its party.
    await t.page.bringToFront()
    // Nothing reviewed: the signing button (hidden) does nothing.
    await t.page.evaluate(() => document.getElementById('designate-sign').click())
    await idle(t.page)
    assert.equal(await t.page.textContent('#error'), '')
    // A review of a designation withdraws whatever else was under review, even one that is refused.
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#designate-review')
    await errorIs(t.page, 'name 1 to 3 recovery parties')
    assert.equal(await t.page.isHidden('#review-panel'), true)
    await t.page.fill('#party-cards', 'x')
    await t.page.click('#designate-review')
    await errorIs(t.page, 'that is not a recovery card')
    await t.page.fill('#party-cards', JSON.stringify({ root: a.text, salt }))
    await t.page.click('#designate-review')
    await errorIs(t.page, "a recovery party must not be one of this identity's own passkeys")
    await t.page.fill('#party-cards', card)
    await t.page.fill('#recovery-days', '2')
    await t.page.click('#designate-review')
    await errorIs(t.page, 'the waiting period must be 3 to 90 days')
    // The card, with blank lines about it, and three and a half days: what will be signed is shown.
    await t.page.fill('#party-cards', `\n  ${card}  \n \n`)
    await t.page.fill('#recovery-days', '3.5')
    await t.page.click('#designate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
    assert.match(await t.page.textContent('#designate-recovery'), designated('1 of 1, after 302400 seconds'))
    assert.equal(await t.page.textContent('#designate-roots'), aId)
    assert.equal(await t.page.textContent('#designate-epoch'), '2')
    assert.equal(await t.page.isHidden('#designate-proofs-part'), false)
    // Any edit withdraws it.
    for (const [field, value] of [['#party-cards', card + ' '], ['#recovery-days', '14']]) {
      await t.page.fill(field, value)
      assert.equal(await t.page.isHidden('#designate-panel'), true, field)
      await t.page.click('#designate-review')
      await t.page.waitForSelector('#designate-panel:not([hidden])')
    }
    assert.match(await t.page.textContent('#designate-recovery'), designated('1 of 1, after 14 days'))
    const code = await t.page.textContent('#designate-code')
    const expected = pageRecords.designate({ identity: a.identity, state: await current(), parties: [pageRecords.fromCard(card, rpId)], threshold: 1, window: 14 * 86_400 })
    assert.equal(code, expected.id)
    // Unsigned until the party has shown that it holds its passkey: nothing asks the owner's passkey before.
    const signs = await signCount(t)
    await t.page.click('#designate-sign')
    await errorIs(t.page, '1 of the parties have not shown that they hold their passkey')
    // The party's side: a code that is none; then what it signs is the code's possession value, not the code.
    await g.page.bringToFront()
    await g.page.evaluate(() => document.getElementById('proof-sign').click())
    await g.page.fill('#proof-code', 'x')
    await g.page.click('#proof-review')
    await errorIs(g.page, 'a record id is 64 lowercase hex digits')
    assert.equal(await g.page.isHidden('#proof-panel'), true)
    await idle(g.page)
    assert.equal(await g.page.textContent('#error'), 'a record id is 64 lowercase hex digits', 'the button (hidden) did nothing, and cleared nothing')
    const gSigns = await signCount(g)
    // A review of the code withdraws whatever else was under review; spaces about the code are not part of it.
    await g.page.fill('#proof-code', ` ${code} `)
    await authorise(g.page)
    await g.page.waitForSelector('#review-panel:not([hidden])')
    await g.page.click('#proof-review')
    await g.page.waitForSelector('#proof-panel:not([hidden])')
    assert.equal(await g.page.isHidden('#review-panel'), true)
    assert.equal(await g.page.textContent('#proof-shown'), code)
    // An edit while the passkey is signing: what it signed is not shown.
    await slowPasskey(g.page)
    const gAnswers = await answers(g.page)
    await g.page.click('#proof-sign')
    await g.page.fill('#proof-code', code)
    await answered(g.page, gAnswers)
    assert.equal(await signCount(g), gSigns + 1, 'the passkey did sign')
    assert.equal(await g.page.isHidden('#proof'), true)
    await promptPasskey(g.page)
    // A passkey that fails is said; signing again clears what was said, whatever it was.
    await g.page.click('#proof-review')
    await g.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      navigator.credentials.get = async () => { navigator.credentials.get = get; throw new Error('the passkey failed') }
    })
    await g.page.click('#proof-sign')
    await errorIs(g.page, 'the passkey failed')
    assert.equal(await g.page.isHidden('#proof'), true)
    await refusedLate(g.page, '#proof-sign', () => g.page.dispatchEvent('#proof-code', 'input'))
    assert.equal(await g.page.isHidden('#proof'), true)
    const proof = await proofOf(g, code)
    assert.equal(await signCount(g), gSigns + 2, 'nothing was signed before the review')
    await g.page.click('#card-make')
    await errorIs(g.page, 'this passkey has given out 32 recovery cards, the most it keeps')
    await g.page.click('#proof-sign')
    await g.page.waitForFunction(() => document.getElementById('error').textContent === '')
    assert.deepEqual(JSON.parse(proof).covers, [pageRecords.possessionId(code)])
    await g.page.fill('#proof-code', code + ' ')
    assert.equal(await g.page.isHidden('#proof-panel'), true, 'an edit withdraws it')
    assert.equal(await g.page.isHidden('#proof'), true)
    const other = await proofOf(g, a.identity)
    // The owner: an answer for another code shows nothing; the right one, among other lines, does.
    await t.page.bringToFront()
    await t.page.fill('#designate-proofs', other)
    await t.page.click('#designate-sign')
    await errorIs(t.page, '1 of the parties have not shown that they hold their passkey')
    assert.equal(await signCount(t), signs)
    assert.equal(await t.page.isHidden('#designate-panel'), false, 'what they gave back is no edit of the change')
    await t.page.fill('#designate-proofs', `${other}\n ${proof} \n`)
    // An edit while the passkey is signing withdraws the change: the late signature is sent nowhere.
    await slowPasskey(t.page)
    const tAnswers = await answers(t.page)
    await t.page.click('#designate-sign')
    await t.page.fill('#recovery-days', '15')
    await answered(t.page, tAnswers)
    assert.equal(await signCount(t), signs + 1, 'the passkey did sign')
    assert.equal((await t.witnessGet(path)).memberships.length, 0, 'and what it signed was not sent')
    assert.equal(await t.page.textContent('#status'), '')
    await promptPasskey(t.page)
    await t.page.fill('#recovery-days', '14')
    await t.page.click('#designate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    assert.equal(await t.page.textContent('#designate-code'), code)
    // A review withdrawn while the witness is asked is not shown its late refusal.
    for (const answer of [NO_ANSWER, undefined]) {
      const asked = await holdNext(t.page, `**${path}`)
      await t.page.click('#designate-review')
      const go = await asked()
      await t.page.fill('#recovery-days', '15')
      await go(answer)
      await idle(t.page)
      assert.equal(await t.page.textContent('#error'), '')
      assert.equal(await t.page.isHidden('#designate-panel'), true, 'nor its late answer')
    }
    await t.page.fill('#recovery-days', '14')
    await t.page.click('#designate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    await t.page.click('#designate-sign')
    await statusIs(t.page, 'Signed. The change settles once its contest window has passed.')
    assert.equal(await t.page.textContent('#error'), '')
    assert.equal(await t.page.isHidden('#designate-handoff'), true, 'one passkey: nobody is left to co-sign')
    assert.equal(await signCount(t), signs + 2)
    await settle()
    assert.deepEqual((await current()).recovery, expected.body.recovery)
    assert.equal((await current()).membership, code)

    // Loaded again, the page says what is designated; the same check is made over the current membership.
    await t.page.reload()
    await t.page.waitForFunction(() => document.getElementById('recovery-now').textContent.startsWith('1 of 1, after 14 days; parties '))
    // Over a fresh code, not the membership (issue #247): new on each load.
    const fresh = await t.page.textContent('#recheck-code')
    assert.match(fresh, /^[0-9a-f]{64}$/)
    assert.notEqual(fresh, code)
    assert.notEqual(fresh, firstCode)
    await t.page.click('#recheck')
    await errorIs(t.page, 'paste the recovery cards of the parties to check')
    await t.page.fill('#party-cards', card)
    // The check withdraws whatever was under review.
    await authorise(t.page)
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#recheck')
    await statusIs(t.page, '0 of 1 of these parties showed that they hold their passkey.')
    assert.equal(await t.page.isHidden('#review-panel'), true)
    // Withdrawn while the witness is asked, it says nothing of the late answer, a refusal or not.
    for (const answer of [NO_ANSWER, undefined]) {
      const asked = await holdNext(t.page, `**${path}`)
      await t.page.click('#recheck')
      const go = await asked()
      await t.page.fill('#party-cards', card + ' ')
      await go(answer)
      await idle(t.page)
      assert.deepEqual([await t.page.textContent('#status'), await t.page.textContent('#error')], ['', ''])
      await t.page.fill('#party-cards', card)
    }
    await t.page.click('#recheck')
    await statusIs(t.page, '0 of 1 of these parties showed that they hold their passkey.')
    // What the party signed for the designation shows nothing of now; what it signs over the code shown does, once.
    const before = await proofOf(g, code)
    await t.page.bringToFront()
    await t.page.fill('#recheck-proofs', before)
    await t.page.click('#recheck')
    await statusIs(t.page, '0 of 1 of these parties showed that they hold their passkey.')
    const again = await proofOf(g, await t.page.textContent('#recheck-code'))
    await t.page.bringToFront()
    await t.page.fill('#recheck-proofs', `${other}\n${again}`)
    await t.page.click('#recheck')
    await statusIs(t.page, '1 of 1 of these parties showed that they hold their passkey.')
    assert.equal(await t.page.textContent('#error'), '')
    await t.page.click('#recheck')
    await statusIs(t.page, '0 of 1 of these parties showed that they hold their passkey.')
    // One party pasted twice must not be reported as two parties whose possession was shown.
    await t.page.fill('#party-cards', `${card}\n${card}`)
    await t.page.click('#recheck')
    await errorIs(t.page, 'a recovery party is named twice')
    assert.equal(await t.page.textContent('#status'), '', 'no inflated proof count remains')
    await t.page.fill('#party-cards', `${card}\n${spare}`)
    await t.page.click('#recheck')
    await errorIs(t.page, "a card here is not one of this identity's recovery parties")
    assert.equal(await t.page.textContent('#status'), '', 'the last check is not left standing')

    // The party the page made recovers: its key and the card's salt open the commitment, and notice is given.
    const { credentials } = await g.cdp.send('WebAuthn.getCredentials', { authenticatorId: g.authenticatorId })
    const gSecret = Buffer.from(createPrivateKey({ key: Buffer.from(credentials[0].privateKey, 'base64'), format: 'der', type: 'pkcs8' }).export({ format: 'jwk' }).d, 'base64url')
    const nSecret = Uint8Array.from(createHash('sha256').update('P2 designate n').digest())
    const nRoot = envelope.wrap(envelope.seal('root', { pub: hex(p256.getPublicKey(nSecret, false)), rp_id: rpId }).payload)
    const by = (key, id) => makeAssertion({ covers: [id], ad: authData({ rpId }), cdj: clientData({ challenge: challengeFor([id]), origin: t.site.origin }), secret: key })
    const R = envelope.seal('membership', { identity: a.identity, prev: code, epoch: 3, roots: [rootModule.checkRoot(nRoot, { rpId }).id] })
    const post = async (body) => { const r = await t.witnessPost('/v1/records', { identity: a.identity, ...body }); assert.equal(r.ok, true, r.reason) }
    await post({ type: 'membership', text: pageRecords.partySigned(R.payload, pageRecords.fromCard(card, rpId), by(gSecret, R.id)), root: gRoot.text })
    await post({ type: 'root', text: nRoot })
    await post({ type: 'membership', text: pageRecords.rootSigned(R.payload, rootModule.checkRoot(nRoot, { rpId }).id, by(nSecret, R.id)) })
    await t.svc.tick()
    assert.equal((await current()).recovering.record, R.id)
    assert.equal(gId, pageRecords.fromCard(card, rpId).root)
    await t.page.reload()
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    await t.page.click('#notice-cancel')
    await statusIs(t.page, 'Cancel sent. The notice goes once the witness has said the recovery is cancelled. The parties that signed it are known from now on: ask them for new recovery cards and designate them again.')
    await t.svc.tick()

    // Ending the designation: the same change without one, and no party is asked anything.
    await t.page.click('#undesignate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    assert.equal(await t.page.textContent('#designate-recovery'), 'none')
    assert.equal(await t.page.textContent('#designate-epoch'), '3')
    assert.equal(await t.page.isHidden('#designate-proofs-part'), true)
    t.refusing(true)
    await t.page.click('#designate-sign')
    await errorIs(t.page, 'the witness refused the membership: test')
    assert.equal(await t.page.textContent('#status'), '', 'nothing said of an earlier signing is left standing')
    t.refusing(false)
    await t.page.click('#designate-sign')
    await statusIs(t.page, 'Signed. The change settles once its contest window has passed.')
    await settle()
    assert.equal((await current()).recovery, null)
    await t.page.click('#undesignate-review')
    await errorIs(t.page, 'no recovery parties are designated')
    assert.deepEqual(t.problems.filter((p) => !/status of (422 \(Unprocessable Entity\)|503 \(Service Unavailable\))$/.test(p)), [])
  } finally { await t.close() }
})

// Scenario 161: parties designated together are checked again together, each counted once and only once.
test('recovery parties: two designated parties are checked again together, each counted once', { timeout: 120_000 }, async () => {
  const t = await open()
  try {
    const a = await createIdentity(t.page)
    const path = `/v1/identities/${a.identity}/records`
    const g = await t.device()
    await createIdentity(g.page)
    const gCard = await cardOf(g)
    const h = await t.device()
    await createIdentity(h.page)
    const hCard = await cardOf(h)
    await t.page.bringToFront()
    await t.page.fill('#party-cards', `${gCard}\n${hCard}`)
    await t.page.click('#designate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    assert.match(await t.page.textContent('#designate-recovery'), /^2 of 2, /)
    const code = await t.page.textContent('#designate-code')
    const gProof = await proofOf(g, code)
    const hProof = await proofOf(h, code)
    await t.page.bringToFront()
    await t.page.fill('#designate-proofs', `${gProof}\n${hProof}`)
    await t.page.click('#designate-sign')
    await statusIs(t.page, 'Signed. The change settles once its contest window has passed.')
    t.advance(61); await t.svc.tick(); t.advance(61); await t.svc.tick()
    await t.page.reload()
    await t.page.waitForFunction(() => document.getElementById('recovery-now').textContent.startsWith('2 of 2, '))
    assert.equal((await t.witnessGet(path)).memberships.length, 1)
    await t.page.fill('#party-cards', `${gCard}\n${hCard}`)
    // What they signed for the designation shows nothing of now (issue #247): a check is over the code shown.
    await t.page.fill('#recheck-proofs', `${hProof}\n${gProof}`)
    await t.page.click('#recheck')
    await statusIs(t.page, '0 of 2 of these parties showed that they hold their passkey.')
    const now = async (party) => { const p = await proofOf(party, await t.page.textContent('#recheck-code')); await t.page.bringToFront(); return p }
    const gNow = await now(g)
    await t.page.fill('#recheck-proofs', gNow)
    await t.page.click('#recheck')
    await statusIs(t.page, '1 of 2 of these parties showed that they hold their passkey.')
    const hNow = await now(h)
    await t.page.fill('#recheck-proofs', `${hNow}\n${gNow}`)
    await t.page.click('#recheck')
    await statusIs(t.page, '1 of 2 of these parties showed that they hold their passkey.')
    const [gLater, hLater] = [await now(g), await now(h)]
    await t.page.fill('#recheck-proofs', `${hLater}\n${gLater}`)
    await t.page.click('#recheck')
    await statusIs(t.page, '2 of 2 of these parties showed that they hold their passkey.')
    assert.equal(await t.page.textContent('#error'), '')
    await t.page.fill('#party-cards', `${gCard}\n${hCard}\n${gCard}`)
    await t.page.click('#recheck')
    await errorIs(t.page, 'a recovery party is named twice')
    assert.equal(await t.page.textContent('#status'), '')
    assert.deepEqual(t.problems, [])
  } finally { await t.close() }
})

test('recovery parties, two passkeys: one designates and hands the change over; the other co-signs only a change that sets the parties and nothing else', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const a = await createIdentity(t.page)
    const aId = rootModule.checkRoot(a.text, { rpId }).id
    const path = `/v1/identities/${a.identity}/records`
    const current = async () => pageRecords.currentMembership(await t.witnessGet(path), { identity: a.identity, rpId, origin: t.site.origin, witnessKeys: t.keys })
    // A second passkey joins, and the change settles.
    const b = await t.device()
    await b.page.click('#join-button')
    await b.page.waitForSelector('#joining:not([hidden])')
    assert.deepEqual([await b.page.isHidden('#recovery'), await b.page.isHidden('#party')], [true, true], 'a joining passkey designates nothing and is nobody\'s party')
    // Nor by a script pressing what is not shown (scenario 105): no control in a hidden part of the page does
    // anything; no card is made, nothing is signed or kept, and nothing is said.
    const joiningRoot = await held(b.page, 'root')
    const { pressed, boxes } = await b.page.evaluate(() => {
      const hidden = [...document.querySelectorAll('[hidden] button, [hidden] input[type=checkbox]')]
      const ticks = () => hidden.filter((el) => el.type === 'checkbox').map((el) => el.checked)
      const before = ticks()
      for (const el of hidden) el.click()
      return { pressed: hidden.map((el) => el.id).filter((id) => id !== ''), boxes: [before, ticks()] }
    })
    assert.ok(['card-make', 'proof-review', 'proof-sign', 'rescue-review', 'rescue-sign'].every((id) => pressed.includes(id)), 'the party controls were pressed')
    assert.ok(boxes[0].length > 0)
    assert.deepEqual(boxes[1], boxes[0], 'no hidden checkbox changed')
    await idle(b.page)
    assert.deepEqual(await held(b.page, 'root'), joiningRoot, 'nothing kept')
    assert.deepEqual([await b.page.inputValue('#card'), await b.page.inputValue('#proof'), await b.page.textContent('#error'), await b.page.textContent('#status')], ['', '', '', ''])
    const bId = rootModule.checkRoot(await b.page.inputValue('#join-root'), { rpId }).id
    await t.page.bringToFront()
    await t.page.fill('#new-root', await b.page.inputValue('#join-root'))
    await t.page.click('#add-review')
    await t.page.waitForSelector('#add-panel:not([hidden])')
    await t.page.click('#add-sign')
    await t.page.waitForSelector('#add-handoff:not([hidden])')
    await b.page.bringToFront()
    await b.page.fill('#cosign-payload', await t.page.inputValue('#add-handoff'))
    await b.page.click('#cosign-review')
    await b.page.waitForSelector('#cosign-panel:not([hidden])')
    await b.page.click('#cosign-sign')
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.deepEqual([await b.page.isHidden('#recovery'), await b.page.isHidden('#party')], [false, false])
    t.advance(61)
    await t.svc.tick()
    const two = await current()
    assert.deepEqual(two.authority, [aId, bId].sort())

    // A party; the first passkey designates it, and is told to co-sign with the other.
    const g = await t.device()
    await createIdentity(g.page)
    const card = await cardOf(g)
    await t.page.bringToFront()
    await t.page.fill('#party-cards', card)
    await t.page.click('#designate-review')
    await t.page.waitForSelector('#designate-panel:not([hidden])')
    assert.equal(await t.page.textContent('#designate-roots'), [aId, bId].sort().join(' '))
    const code = await t.page.textContent('#designate-code')
    const proof = await proofOf(g, code)
    await t.page.bringToFront()
    await t.page.fill('#designate-proofs', proof)
    // An edit while the witness is given the signed change: neither its refusal nor its taking it (it has it) is
    // shown, and no hand-off of what was withdrawn.
    for (const answer of [REFUSED, undefined]) {
      await lateAnswer(t.page, '#designate-sign', () => t.page.fill('#recovery-days', '15'), answer)
      assert.equal(await t.page.isHidden('#designate-handoff'), true)
      await t.page.fill('#recovery-days', '14')
      await t.page.click('#designate-review')
      await t.page.waitForSelector('#designate-panel:not([hidden])')
      assert.equal(await t.page.textContent('#designate-code'), code)
    }
    await t.page.click('#designate-sign')
    await statusIs(t.page, 'Signed. Co-sign this change with your other passkeys.')
    assert.equal(await t.page.isHidden('#designate-handoff'), false)
    const payload = await t.page.inputValue('#designate-handoff')
    const d = pageRecords.changeToSign(payload)
    assert.equal(d.id, code)
    assert.equal((await current()).membership, two.membership, 'one of two has changed nothing')
    // An edit after signing withdraws the hand-off.
    await t.page.fill('#recovery-days', '15')
    assert.equal(await t.page.isHidden('#designate-handoff'), true)

    // The other passkey: nothing is signed before a review; a change of the roots is no change of the parties.
    await b.page.bringToFront()
    await b.page.evaluate(() => document.getElementById('recovery-cosign-sign').click())
    await idle(b.page)
    assert.equal(await b.page.textContent('#error'), '')
    await b.page.fill('#recovery-cosign-payload', 'x')
    await b.page.click('#recovery-cosign-review')
    await errorIs(b.page, 'that is not a membership change')
    for (const over of [{ roots: [bId] }, { epoch: d.body.epoch + 1 }, { prev: a.identity }]) {
      await b.page.fill('#recovery-cosign-payload', envelope.seal('membership', { ...d.body, ...over }).payload)
      await b.page.click('#recovery-cosign-review')
      await errorIs(b.page, "that change does more than set this identity's recovery parties")
      assert.equal(await b.page.isHidden('#recovery-cosign-panel'), true)
    }
    const signs = await signCount(b)
    await b.page.fill('#recovery-cosign-payload', ` ${payload} `)
    await authorise(b.page)
    await b.page.waitForSelector('#review-panel:not([hidden])')
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    assert.equal(await b.page.isHidden('#review-panel'), true, 'the review withdraws whatever else was under review')
    assert.equal(await b.page.textContent('#error'), '')
    // The parties are shown by their commitments' fingerprints (issue #147): the same change naming another party
    // reads otherwise, though its terms are the same.
    const print = (c) => c.slice(0, 24).match(/.{4}/g).join(' ')
    assert.equal(await b.page.textContent('#recovery-cosign-recovery'), `1 of 1, after 14 days; parties ${d.body.recovery.parties.map(print).join(', ')}`)
    assert.equal(await b.page.textContent('#recovery-cosign-roots'), [aId, bId].sort().join(' '))
    assert.equal(await b.page.textContent('#recovery-cosign-epoch'), '3')
    const other = envelope.seal('membership', { ...d.body, recovery: { ...d.body.recovery, parties: ['ab'.repeat(32), 'cd'.repeat(32)], threshold: 2 } }).payload
    await b.page.fill('#recovery-cosign-payload', other)
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    assert.equal(await b.page.textContent('#recovery-cosign-recovery'), '2 of 2, after 14 days; parties abab abab abab abab abab abab, cdcd cdcd cdcd cdcd cdcd cdcd')
    await b.page.fill('#recovery-cosign-payload', payload)
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    await b.page.fill('#recovery-cosign-payload', payload)
    assert.equal(await b.page.isHidden('#recovery-cosign-panel'), true, 'an edit withdraws it')
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    assert.equal(await signCount(b), signs)
    // A review withdrawn while the witness is asked is not shown its late refusal.
    for (const answer of [NO_ANSWER, undefined]) {
      const asked = await holdNext(b.page, `**${path}`)
      await b.page.click('#recovery-cosign-review')
      const go = await asked()
      await b.page.fill('#recovery-cosign-payload', payload + ' ')
      await go(answer)
      await idle(b.page)
      assert.deepEqual([await b.page.textContent('#error'), await b.page.isHidden('#recovery-cosign-panel')], ['', true], 'nor its late answer')
    }
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    // An edit while the passkey is signing withdraws it: the late signature is sent nowhere.
    const sent = (await t.witnessGet(path)).memberships.length
    await slowPasskey(b.page)
    const bAnswers = await answers(b.page)
    await b.page.click('#recovery-cosign-sign')
    await b.page.fill('#recovery-cosign-payload', payload)
    await answered(b.page, bAnswers)
    assert.equal(await signCount(b), signs + 1, 'the passkey did sign')
    assert.deepEqual([(await t.witnessGet(path)).memberships.length, await b.page.textContent('#status')], [sent, ''])
    await promptPasskey(b.page)
    await b.page.click('#recovery-cosign-review')
    await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    // An edit while the witness is given the co-signature: its answer, whichever, is not shown.
    for (const [i, answer] of [REFUSED, TAKEN].entries()) {
      await lateAnswer(b.page, '#recovery-cosign-sign', () => b.page.fill('#recovery-cosign-payload', payload + ' '.repeat(i + 1)), answer)
      await b.page.click('#recovery-cosign-review')
      await b.page.waitForSelector('#recovery-cosign-panel:not([hidden])')
    }
    // A witness that refuses is shown, and nothing said of an earlier signing is left standing.
    t.refusing(true)
    await b.page.click('#recovery-cosign-sign')
    await errorIs(b.page, 'the witness refused the membership: test')
    assert.equal(await b.page.textContent('#status'), '')
    t.refusing(false)
    await b.page.click('#recovery-cosign-sign')
    await statusIs(b.page, 'Co-signed. The change settles once its contest window has passed.')
    assert.equal(await b.page.textContent('#error'), '')
    assert.equal(await signCount(b), signs + 5)
    t.advance(61)
    await t.svc.tick()
    t.advance(61)
    await t.svc.tick()
    const after = await current()
    assert.deepEqual([after.membership, after.recovery], [code, d.body.recovery])
    assert.deepEqual(t.problems.filter((p) => !/status of (422 \(Unprocessable Entity\)|503 \(Service Unavailable\))$/.test(p)), [])
  } finally { await t.close() }
})

test('recovery at the page: a new passkey asks, the party signs what it is shown, the new passkey signs after it; the owner sees the notice; uncancelled, the identity is the new passkey\'s', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const MIN = membershipModule.MIN_RECOVERY_WINDOW
    const a = await createIdentity(t.page)
    const aId = rootModule.checkRoot(a.text, { rpId }).id
    const path = `/v1/identities/${a.identity}/records`
    const current = async () => pageRecords.currentMembership(await t.witnessGet(path), { identity: a.identity, rpId, origin: t.site.origin, witnessKeys: t.keys })
    // The party, with a card its page made; the owner designates it (here in Node, with the owner's passkey).
    const g = await t.device()
    const gRoot = await createIdentity(g.page)
    const card = await cardOf(g)
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    const aSecret = Buffer.from(createPrivateKey({ key: Buffer.from(credentials[0].privateKey, 'base64'), format: 'der', type: 'pkcs8' }).export({ format: 'jwk' }).d, 'base64url')
    const by = (key, id) => makeAssertion({ covers: [id], ad: authData({ rpId }), cdj: clientData({ challenge: challengeFor([id]), origin: t.site.origin }), secret: key })
    const d = pageRecords.designate({ identity: a.identity, state: await current(), parties: [pageRecords.fromCard(card, rpId)], threshold: 1, window: MIN })
    assert.equal((await t.witnessPost('/v1/records', { identity: a.identity, type: 'membership', text: pageRecords.rootSigned(d.payload, aId, by(aSecret, d.id)) })).ok, true)
    t.advance(61)
    await t.svc.tick()
    assert.equal((await current()).membership, d.id)

    // Every passkey lost: a new one, on a new device, asks for the identity.
    const n = await t.device()
    await n.page.click('#join-button')
    await n.page.waitForSelector('#joining:not([hidden])')
    const nRoot = await n.page.inputValue('#join-root')
    const nId = rootModule.checkRoot(nRoot, { rpId }).id
    const print = await n.page.textContent('#join-fingerprint')
    await n.page.evaluate(() => document.getElementById('recover-sign').click())
    await n.page.fill('#recover-identity', 'x')
    await n.page.click('#recover-review')
    await errorIs(n.page, 'an identity is 64 lowercase hex digits')
    await n.page.fill('#recover-identity', gRoot.identity)
    await n.page.click('#recover-review')
    await errorIs(n.page, 'that identity has designated no recovery parties')
    await n.page.fill('#recover-identity', ` ${a.identity} `)
    await n.page.click('#recover-review')
    await n.page.waitForSelector('#recover-panel:not([hidden])')
    assert.equal(await n.page.textContent('#error'), '')
    assert.equal(await n.page.textContent('#recover-shown'), a.identity)
    assert.equal(await n.page.textContent('#recover-roots'), nId)
    assert.match(await n.page.textContent('#recover-recovery'), designated('1 of 1, after 3 days'))
    assert.equal(await n.page.textContent('#recover-wait'), '3 days after enough parties and this passkey have signed, unless a passkey the identity has now cancels it')
    const request = await n.page.inputValue('#recover-request')
    const R = pageRecords.changeToSign(request)
    assert.deepEqual(R.body, { identity: a.identity, prev: d.id, epoch: 3, roots: [nId], recovery: d.body.recovery })
    await n.page.fill('#recover-identity', a.identity)
    assert.equal(await n.page.isHidden('#recover-panel'), true, 'an edit withdraws it')
    await n.page.click('#recover-review')
    await n.page.waitForSelector('#recover-panel:not([hidden])')
    assert.equal(await n.page.inputValue('#recover-request'), request)
    // A review that fails withdraws the one shown; an identity is the whole of what is typed.
    t.outage('down')
    await n.page.click('#recover-review')
    await errorIs(n.page, 'the witness did not answer')
    assert.equal(await n.page.isHidden('#recover-panel'), true)
    t.outage()
    for (const typed of ['0' + a.identity, a.identity + '0']) {
      await n.page.fill('#recover-identity', typed)
      await n.page.click('#recover-review')
      await errorIs(n.page, 'an identity is 64 lowercase hex digits')
    }
    // Withdrawn while the witness is asked, it shows nothing of the late answer, a refusal or not.
    await n.page.fill('#recover-identity', a.identity)
    for (const answer of [NO_ANSWER, undefined]) {
      const asked = await holdNext(n.page, `**${path}`)
      await n.page.click('#recover-review')
      const go = await asked()
      await n.page.fill('#recover-identity', a.identity + ' ')
      await go(answer)
      await idle(n.page)
      assert.deepEqual([await n.page.textContent('#error'), await n.page.isHidden('#recover-panel')], ['', true])
    }
    const review = async () => { await n.page.click('#recover-review'); await n.page.waitForSelector('#recover-panel:not([hidden])') }
    await review()
    // A passkey that fails is said, and nothing is kept; nor is what it signs after an edit.
    const before = await signCount(n)
    await n.page.evaluate(() => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      navigator.credentials.get = async () => { navigator.credentials.get = get; throw new Error('the passkey failed') }
    })
    await n.page.click('#recover-sign')
    await errorIs(n.page, 'the passkey failed')
    await refusedLate(n.page, '#recover-sign', () => n.page.dispatchEvent('#recover-identity', 'input'))
    assert.equal((await held(n.page, 'root')).cosigned, undefined)
    await review()
    await slowPasskey(n.page)
    const nAnswers = await answers(n.page)
    await n.page.click('#recover-sign')
    await n.page.fill('#recover-identity', a.identity)
    await answered(n.page, nAnswers)
    assert.equal(await signCount(n), before + 1, 'the passkey did sign')
    assert.deepEqual([await n.page.isHidden('#cosign-pending'), (await held(n.page, 'root')).cosigned], [true, undefined])
    await promptPasskey(n.page)
    await review()
    // Signed before any party has: kept, refused by the witness, and waiting to be sent again.
    const nSigns = await signCount(n)
    await n.page.click('#recover-sign')
    await errorIs(n.page, 'the witness refused the membership: signer')
    await n.page.waitForSelector('#cosign-pending:not([hidden])')
    assert.equal(await signCount(n), nSigns + 1)
    assert.equal((await current()).recovering, null)

    // The party: what is no request; a card that is not its own; a browser that lost the salt, and the card given back.
    await g.page.bringToFront()
    await g.page.evaluate(() => document.getElementById('rescue-sign').click())
    await g.page.fill('#rescue-request', 'x')
    await g.page.click('#rescue-review')
    await errorIs(g.page, 'that is not a membership change')
    const kept = await held(g.page, 'root')
    const { salts, ...bare } = kept
    await changeHeard(g.page, 'root', bare)
    await g.page.fill('#rescue-request', request)
    await g.page.click('#rescue-review')
    await errorIs(g.page, "this passkey is not one of that identity's recovery parties")
    await g.page.fill('#rescue-card', JSON.stringify({ root: a.text, salt: salts[0] }))
    await g.page.click('#rescue-review')
    await errorIs(g.page, "that recovery card is not this passkey's")
    await g.page.fill('#rescue-card', card)
    await g.page.click('#rescue-review')
    await g.page.waitForSelector('#rescue-panel:not([hidden])')
    await g.page.fill('#rescue-card', '')
    assert.equal(await g.page.isHidden('#rescue-panel'), true, 'an edit withdraws it')
    // With the salt it kept: what will be signed is shown, with the fingerprint the new device shows.
    await changeHeard(g.page, 'root', kept)
    await g.page.fill('#rescue-request', ` ${request} `)
    await g.page.fill('#rescue-card', ' ')
    // A review of the request withdraws whatever else was under review; one withdrawn while the witness is asked
    // shows nothing of its late answer.
    await g.page.fill('#proof-code', a.identity)
    await g.page.click('#proof-review')
    await g.page.waitForSelector('#proof-panel:not([hidden])')
    const asked = await holdNext(g.page, `**${path}`)
    await g.page.click('#rescue-review')
    const go = await asked()
    assert.equal(await g.page.isHidden('#proof-panel'), true)
    await g.page.fill('#rescue-card', '  ')
    await go()
    await idle(g.page)
    assert.deepEqual([await g.page.isHidden('#rescue-panel'), await g.page.textContent('#error')], [true, ''])
    // Nor a late refusal of the one withdrawn.
    const refused = await holdNext(g.page, `**${path}`)
    await g.page.click('#rescue-review')
    const late = await refused()
    await g.page.fill('#rescue-card', ' ')
    await late(REFUSED)
    await idle(g.page)
    assert.deepEqual([await g.page.isHidden('#rescue-panel'), await g.page.textContent('#error')], [true, ''], 'a late refusal of a withdrawn review')
    await g.page.click('#rescue-review')
    await g.page.waitForSelector('#rescue-panel:not([hidden])')
    assert.equal(await g.page.textContent('#error'), '')
    assert.equal(await g.page.textContent('#rescue-identity'), a.identity)
    assert.equal(await g.page.textContent('#rescue-roots'), nId)
    assert.equal(await g.page.textContent('#rescue-fingerprints'), print)
    assert.match(await g.page.textContent('#rescue-recovery'), designated('1 of 1, after 3 days'))
    const owned = (await current()).roots
    assert.equal(await g.page.textContent('#rescue-removed'), owned.join(' '))
    assert.equal(await g.page.textContent('#rescue-added'), nId)
    assert.equal(await g.page.textContent('#rescue-wait'), '3 days after enough parties and every passkey it adds have signed, unless a passkey the identity has now cancels it')
    // A change the parties may make that keeps every passkey and adds none (it ends the designation, scenario 82)
    // is not said to replace any: what it removes and adds is shown, as for any membership change (I4).
    const { recovery, ...partyOnly } = pageRecords.changeToSign(request).body
    await g.page.fill('#rescue-request', envelope.seal('membership', { ...partyOnly, roots: owned }).payload)
    await g.page.click('#rescue-review')
    await g.page.waitForSelector('#rescue-panel:not([hidden])')
    assert.deepEqual([await g.page.textContent('#rescue-removed'), await g.page.textContent('#rescue-added'), await g.page.textContent('#rescue-roots'), await g.page.textContent('#rescue-recovery')], ['none', 'none', owned.join(' '), 'none'])
    assert.equal(await g.page.textContent('#rescue-wait'), '3 days after enough parties have signed, unless a passkey the identity has now cancels it')
    assert.doesNotMatch(await g.page.textContent('#rescue-panel'), /replaced/)
    // A change to two passkeys: each is shown, the roots apart and the fingerprints apart (roots in ascending order).
    const two = [...owned, nId].sort()
    await g.page.fill('#rescue-request', envelope.seal('membership', { ...partyOnly, roots: two }).payload)
    await g.page.click('#rescue-review')
    await g.page.waitForFunction(() => !document.getElementById('rescue-panel').hidden || document.getElementById('error').textContent !== '')
    assert.equal(await g.page.textContent('#error'), '', 'a change to two passkeys is shown')
    assert.deepEqual([await g.page.textContent('#rescue-roots'), await g.page.textContent('#rescue-fingerprints')], [two.join(' '), two.map(pageRecords.fingerprint).join(', ')])
    await g.page.fill('#rescue-request', request)
    await g.page.click('#rescue-review')
    await g.page.waitForSelector('#rescue-panel:not([hidden])')
    const gSigns = await signCount(g)
    // An edit while the passkey is signing withdraws it: the late signature is sent nowhere.
    const sent = (await t.witnessGet(path)).memberships.length
    await slowPasskey(g.page)
    const gAnswers = await answers(g.page)
    await g.page.click('#rescue-sign')
    await g.page.fill('#rescue-card', '')
    await answered(g.page, gAnswers)
    assert.equal(await signCount(g), gSigns + 1, 'the passkey did sign')
    assert.deepEqual([(await t.witnessGet(path)).memberships.length, await g.page.textContent('#status')], [sent, ''])
    await promptPasskey(g.page)
    await g.page.click('#rescue-review')
    await g.page.waitForSelector('#rescue-panel:not([hidden])')
    // An edit while the witness is given the party's signature: its answer, whichever, is not shown.
    for (const [i, answer] of [REFUSED, TAKEN].entries()) {
      await lateAnswer(g.page, '#rescue-sign', () => g.page.fill('#rescue-card', ' '.repeat(i + 1)), answer)
      await g.page.click('#rescue-review')
      await g.page.waitForSelector('#rescue-panel:not([hidden])')
    }
    t.refusing(true)
    await g.page.click('#rescue-sign')
    await errorIs(g.page, 'the witness refused the membership: test')
    assert.equal(await g.page.textContent('#status'), '', 'nothing said before is left standing')
    t.refusing(false)
    await g.page.click('#rescue-sign')
    await statusIs(g.page, 'Signed. The recovery is under notice once enough parties, and any passkey it adds, have signed.')
    assert.equal(await g.page.textContent('#error'), '', 'the refusal before is not left standing')
    assert.equal(await signCount(g), gSigns + 5)
    assert.equal((await current()).recovering, null, 'the new passkey has yet to sign')

    // The new passkey's kept signature is sent again, with its root record, which nobody else gave the witness.
    await n.page.bringToFront()
    await n.page.click('#cosign-retry')
    await n.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await n.page.textContent('#identity-id'), a.identity)
    assert.equal(await signCount(n), nSigns + 1, 'no second prompt')
    // Having signed, it asks the witness at once, and is told what it waits for.
    await n.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.deepEqual([await n.page.isHidden('#notice-incoming'), await n.page.isHidden('#notice-own')], [false, true])
    // Although the incoming root sees the notice, its Cancel button is hidden and must remain inert
    // even if another script on this trusted origin dispatches a click on that hidden element.
    const hiddenCancelPrompts = await n.page.evaluate(() => {
      let prompts = 0
      const get = navigator.credentials.get
      navigator.credentials.get = () => { prompts++; return Promise.reject(new Error('hidden cancel requested a passkey')) }
      try { document.getElementById('notice-cancel').click() }
      finally { navigator.credentials.get = get }
      return prompts
    })
    assert.equal(hiddenCancelPrompts, 0, 'an incoming root cannot start a hidden cancellation ceremony')
    await t.svc.tick()
    const noticed = await current()
    assert.equal(noticed.recovering.record, R.id)
    // It is told what it waits for, and offered no cancel; the owner's passkey is offered one.
    await n.page.reload()
    await n.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.deepEqual([await n.page.isHidden('#notice-incoming'), await n.page.isHidden('#notice-own')], [false, true])
    // Nor, signing in for an application, is it asked to stop its own reset: no Not you? (the owner's is, above).
    const signin = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref'], days: 1, return: 'https://app.example/drive/', state: 'I-1' }
    await n.page.goto('about:blank')
    await n.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(signin)).toString('base64url'))
    await n.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.deepEqual([await n.page.isHidden('#signin'), await n.page.isHidden('#notice-stop')], [false, true])
    // It is told it is not ready yet, and when it will be: nothing of stopping its own reset.
    assert.equal(await n.page.textContent('#notice-what'), 'Not ready on this computer yet.')
    assert.match(await n.page.textContent('#notice-when'), /^Ready (in about \d+ minutes?|on .+)\.$/)
    assert.doesNotMatch(await n.page.evaluate(() => document.querySelector('#recovery-notice').innerText), /stop|Not you\?/i)
    // The notice first said at the press (the question asked on load not answered, which is said, and no notice
    // shown): it is told the same, not to stop it.
    let gets = 0
    await n.page.route(`**${path}`, async (route) => { if (++gets === 1) await route.fulfill(NO_ANSWER); else await route.fallback() })
    await n.page.goto('about:blank')
    await n.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify({ ...signin, state: 'I-2' })).toString('base64url'))
    await n.page.waitForSelector('#notice-unchecked:not([hidden])')
    assert.deepEqual([await n.page.isHidden('#signin'), await n.page.isHidden('#recovery-notice')], [false, true])
    await n.page.click('#signin-button')
    await n.page.waitForFunction(() => document.getElementById('error').textContent !== '')
    assert.match(await n.page.textContent('#error'), /^Not ready on this computer yet\. Ready (in about \d+ minutes?|on .+)\.$/)
    assert.doesNotMatch(await n.page.textContent('#error'), /stop|Not you\?/i)
    assert.deepEqual([await n.page.isHidden('#recovery-notice'), await n.page.isHidden('#notice-stop')], [false, true])
    await n.page.unroute(`**${path}`)
    await n.page.goto('about:blank')
    await n.page.goto(t.site.origin + '/id/')
    await t.page.bringToFront()
    await t.page.reload()
    await t.page.waitForSelector('#recovery-notice:not([hidden])')
    assert.deepEqual([await t.page.isHidden('#notice-incoming'), await t.page.isHidden('#notice-own')], [true, false])
    assert.equal(await t.page.textContent('#notice-record'), R.id)

    // Uncancelled for the wait, and then the contest window: the identity is the new passkey's, which authorises a worker.
    t.advance(MIN + 1)
    await t.svc.tick()
    t.advance(61)
    await t.svc.tick()
    const after = await current()
    assert.deepEqual([after.membership, after.roots, after.authority, after.recovering], [R.id, [nId], [nId], null])
    await n.page.bringToFront()
    await n.page.reload()
    await n.page.waitForSelector('#identity:not([hidden])')
    await idle(n.page)
    assert.equal(await n.page.isHidden('#recovery-notice'), true)
    await authorise(n.page)
    await n.page.waitForSelector('#review-panel:not([hidden])')
    await n.page.click('#sign')
    await n.page.waitForSelector('#handoff:not([hidden])')
    assert.equal(envelope.open(envelope.wrap(JSON.parse(await n.page.inputValue('#handoff')).payload, { root: {}, subject: '0'.repeat(128) }), 'delegation').body.membership, R.id)
    assert.deepEqual(t.problems.filter((p) => !/status of (422 \(Unprocessable Entity\)|503 \(Service Unavailable\))$/.test(p)), [])
  } finally { await t.close() }
})

test('an application\'s request: it waits for an identity, fills the form and shows the review, is signed as anything typed is, and is answered at its own address', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref', 'store.blob'], days: 3, return: 'https://app.example/drive/?a=1', state: 'S-1' }
    const link = (r) => t.site.origin + '/id/#muid-request=' + (typeof r === 'string' ? r : Buffer.from(JSON.stringify(r)).toString('base64url'))
    // The application's own page, stood in for.
    const arrivals = []
    await t.context.route('https://app.example/**', async (route) => {
      arrivals.push(route.request().url())
      await route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' })
    })
    // The page as it was before the sign-in view: More options, pressed on arrival.
    const arrive = async (r) => {
      await t.page.goto('about:blank')
      await t.page.goto(link(r))
      if (typeof r !== 'string') { await t.page.waitForSelector('#signin:not([hidden])'); await t.page.click('#signin-more') }
    }
    const shown = (ids) => Promise.all(ids.map((id) => t.page.isHidden('#' + id)))
    const fields = () => Promise.all(['agent', 'subject', 'aud', 'scopes', 'days'].map((id) => t.page.inputValue('#' + id)))

    // With no identity yet: the request waits, said beside the button that makes one, and nothing of it is shown.
    await arrive(request)
    await t.page.waitForSelector('#create:not([hidden])')
    assert.deepEqual(await shown(['request-waiting', 'request']), [false, true])
    assert.equal(await t.page.textContent('#error'), '')
    const r = await createIdentity(t.page)
    const root = rootModule.checkRoot(r.text, { rpId }).id
    // With one: who asked, by the origin of its return address, its request in the form, and the review of it shown
    // without being asked for: the fields of the payload that would be signed. Nothing is signed by arriving.
    const reviewShows = async (days) => {
      await t.page.waitForSelector('#review-panel:not([hidden])')
      assert.deepEqual([await t.page.textContent('#show-agent'), await t.page.textContent('#show-aud'), await t.page.textContent('#show-scopes'), await t.page.textContent('#show-subject')],
        ['drive', 'https://node.example', 'store.blob store.ref', SUBJECT])
      assert.equal(Math.abs(Date.parse(await t.page.getAttribute('#show-exp', 'datetime')) / 1000 - (Date.now() / 1000 + days * 86_400)) < 120, true, `${days} days`)
    }
    await reviewShows(3)
    assert.deepEqual(await shown(['request-waiting', 'request', 'request-unread', 'handoff']), [true, false, true, true])
    assert.equal(await t.page.textContent('#request-from'), 'https://app.example')
    assert.deepEqual(await fields(), ['drive', SUBJECT, 'https://node.example', 'store.ref store.blob', '3'])
    assert.equal(await t.page.textContent('#error'), '')
    const signs = await signCount(t)
    // Loaded again with its fragment, it is the request again, and reviewed again.
    await t.page.fill('#days', '2')
    await t.page.reload()
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.click('#signin-more')
    await reviewShows(3)
    assert.deepEqual(await fields(), ['drive', SUBJECT, 'https://node.example', 'store.ref store.blob', '3'])
    // Filled and reviewed once: what the person then changes stays changed and withdraws the review, as any edit
    // does, and nothing fills or reviews it again, whatever the page shows again.
    await t.page.fill('#days', '2')
    assert.equal(await t.page.isHidden('#review-panel'), true)
    await change(t.page, 'workers', { rev: 1, workers: [] })
    await idle(t.page)
    assert.deepEqual([await t.page.inputValue('#days'), await t.page.isHidden('#review-panel')], ['2', true])
    await t.page.click('#review')
    await reviewShows(2)
    assert.equal(await signCount(t), signs)
    assert.deepEqual(arrivals, [])
    // Signed: the person is sent to the return address as given, with the state and the hand-off in its fragment.
    await t.page.click('#sign')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.equal(await signCount(t), signs + 1)
    assert.equal(arrivals.length, 1)
    const at = t.page.url()
    assert.equal(at.startsWith('https://app.example/drive/?a=1#muid='), true, at)
    const back = JSON.parse(Buffer.from(at.split('#muid=')[1], 'base64url').toString('utf8'))
    assert.deepEqual(Object.keys(back), ['v', 'state', 'handOff'])
    assert.deepEqual([back.v, back.state, typeof back.handOff], [1, 'S-1', 'string'])
    const h = JSON.parse(back.handOff)
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    const now = Math.floor(Date.now() / 1000)
    assert.deepEqual(JSON.parse(JSON.stringify({ ...d.body, nbf: 0, exp: 0 })), { agent: 'drive', aud: 'https://node.example', exp: 0, identity: r.identity, membership: r.identity, nbf: 0, root, scopes: ['store.blob', 'store.ref'], subject: SUBJECT })
    assert.equal(Math.abs(d.body.exp - (now + 2 * 86_400)) < 120, true, 'for the two days the person chose')
    // The worker countersigns what came back, and the core accepts it.
    const consent = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), WORKER))
    const c = delegationModule.checkDelegation(envelope.wrap(h.payload, { root: h.root, subject: consent }), { rootKey: rootModule.checkRoot(r.text, { rpId }).key, rpId, origin: t.site.origin, now, skew: 60, maxLifetime: 2_592_000 })
    assert.equal(c.ok, true, JSON.stringify(c))

    // A request for one key and another key authorised: the application that asked is not answered, and the
    // hand-off is shown here as ever. (The worker is remembered, as any authorised here.)
    const OTHER = hex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => 31 + i)))
    await arrive({ ...request, state: 'S-2' })
    await reviewShows(3)
    assert.equal(await t.page.locator('#workers li').count(), 1)
    await t.page.fill('#subject', OTHER)
    await t.page.fill('#agent', 'other')
    await t.page.click('#review')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    await idle(t.page)
    assert.equal(new URL(t.page.url()).origin, t.site.origin)
    assert.equal(arrivals.length, 1)
    // The same key again, by a request with another state and a return address that is only a path: answered there.
    await arrive({ ...request, state: 'S-3', return: 'https://app.example/' })
    await reviewShows(3)
    await t.page.click('#sign')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.equal(t.page.url().startsWith('https://app.example/#muid='), true)
    assert.equal(JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8')).state, 'S-3')

    // A request the page cannot read: said, nothing filled, and the page otherwise as it is without one.
    await arrive('x')
    await t.page.waitForSelector('#identity:not([hidden])')
    await idle(t.page)
    assert.deepEqual(await shown(['request-unread', 'request-waiting', 'request', 'authorise', 'review-panel']), [false, true, true, false, true])
    assert.deepEqual(await fields(), ['', '', '', '', '7'])
    // It stays said, whatever is done next on the page.
    await t.page.click('#review')
    await fieldError(t.page, 'agent')
    assert.equal(await t.page.isHidden('#request-unread'), false)
    // No request: nothing of one is shown, and a worker authorised is handed over here.
    await t.page.goto('about:blank')
    await t.page.goto(t.site.origin + '/id/')
    await t.page.waitForSelector('#identity:not([hidden])')
    await idle(t.page)
    assert.deepEqual([...(await shown(['request-waiting', 'request', 'request-unread'])), await t.page.textContent('#error')], [true, true, true, ''])
    await authorise(t.page, { agent: 'drive', subject: SUBJECT })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    await idle(t.page)
    assert.equal(new URL(t.page.url()).origin, t.site.origin)
    // A passkey that is joining authorises nothing, and is shown no request; without an identity and without a
    // request, nothing waits.
    const j = await t.device()
    assert.deepEqual([await j.page.isHidden('#request-waiting'), await j.page.isHidden('#request')], [true, true])
    await j.page.goto('about:blank')
    await j.page.goto(link(request))
    await j.page.click('#signin-more')
    await j.page.waitForSelector('#create:not([hidden])')
    await j.page.click('#join-button')
    await j.page.waitForSelector('#joining:not([hidden])')
    assert.deepEqual([await j.page.isHidden('#request-waiting'), await j.page.isHidden('#request')], [true, true])
    // An identity the witness does not yet know (it could not be reached): the request is in the form, and is
    // reviewed only once the identity is registered, when the review can be made.
    const k = await t.device()
    await k.page.goto('about:blank')
    await k.page.goto(link(request))
    await k.page.click('#signin-more')
    await k.page.waitForSelector('#create:not([hidden])')
    t.outage('down')
    await k.page.fill('#name', 'late')
    await k.page.click('#create-button')
    await k.page.waitForSelector('#pending:not([hidden])')
    await errorShown(k.page)
    await idle(k.page)
    assert.deepEqual([await k.page.isHidden('#request'), await k.page.inputValue('#subject'), await k.page.isHidden('#review-panel')], [false, SUBJECT, true])
    assert.doesNotMatch(await k.page.textContent('#error'), /holds no record/, 'no review was tried')
    t.outage()
    await k.page.click('#register-retry')
    await k.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await k.page.textContent('#show-subject'), SUBJECT)
    // An unreadable request with no identity: said before one is made, and after.
    const u = await t.device()
    await u.page.goto('about:blank')
    await u.page.goto(link('x'))
    await u.page.waitForSelector('#create:not([hidden])')
    assert.deepEqual([await u.page.isHidden('#request-unread'), await u.page.isHidden('#request-waiting')], [false, true])
    await createIdentity(u.page)
    await idle(u.page)
    assert.deepEqual([await u.page.isHidden('#request-unread'), await u.page.isHidden('#request'), await u.page.isHidden('#review-panel')], [false, true, true])
    assert.deepEqual(t.problems.filter((p) => !/status of 503/.test(p)), [])
  } finally { await t.close() }
})

test('an identity opened with a passkey this device has: only the identity\'s own, by the witness\'s records, and then used as one made here', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const a = await createIdentity(t.page)
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    // Another device to which the passkey has synced: the same credential, none of the page's storage.
    const b = await t.device()
    await b.cdp.send('WebAuthn.addCredential', { authenticatorId: b.authenticatorId, credential: credentials[0] })
    await b.page.waitForSelector('#create:not([hidden])')
    // An id that is none is refused before the passkey is asked.
    const before = await signCount(b)
    await b.page.fill('#open-identity', 'x')
    await b.page.click('#open-button')
    await errorIs(b.page, 'a record id is 64 lowercase hex digits')
    assert.equal(await signCount(b), before)
    // An identity the witness does not know: said, and nothing kept.
    await b.page.fill('#open-identity', 'ab'.repeat(32))
    await b.page.click('#open-button')
    await errorIs(b.page, 'the witness holds no record of this identity')
    assert.equal(await held(b.page, 'root'), null)
    // Its own: opened, kept as a registered root of its own identity, with the credential the platform used.
    await b.page.fill('#open-identity', ` ${a.identity} `)
    await b.page.click('#open-button')
    await b.page.waitForSelector('#identity:not([hidden])')
    await statusIs(b.page, 'Opened with your passkey.')
    assert.equal(await b.page.textContent('#error'), '', 'the refusal before it withdrawn')
    assert.equal(await b.page.textContent('#identity-id'), a.identity)
    const kept = await held(b.page, 'root')
    assert.deepEqual([kept.text, kept.identity, kept.registered, kept.joining, kept.credential], [a.text, a.identity, true, false, credentials[0].credentialId.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '')])
    assert.equal(await b.page.isHidden('#pending'), true, 'nothing to register')
    await b.page.waitForFunction(() => document.getElementById('recovery-now').textContent === 'none', null, { timeout: 5000 })
    assert.equal((await t.witnessGet(`/v1/identities/${a.identity}/records`)).roots.length, 1, 'the same root: nothing was added')
    // And it acts for the identity as on the device that made it: a worker authorised there verifies.
    await authorise(b.page)
    await b.page.waitForSelector('#review-panel:not([hidden])')
    await b.page.click('#sign')
    await b.page.waitForSelector('#handoff:not([hidden])')
    const h = JSON.parse(await b.page.inputValue('#handoff'))
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    const consent = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), WORKER))
    const c = delegationModule.checkDelegation(envelope.wrap(h.payload, { root: h.root, subject: consent }), { rootKey: rootModule.checkRoot(a.text, { rpId }).key, rpId, origin: t.site.origin, now: Math.floor(Date.now() / 1000), skew: 60, maxLifetime: 2_592_000 })
    assert.equal(c.ok, true, JSON.stringify(c))

    // A device whose passkey is another identity's opens nothing of this one, and keeps nothing.
    const e = await t.device()
    const mine = await createIdentity(e.page)
    await drop(e.page, 'root')
    await e.page.reload()
    await e.page.waitForSelector('#create:not([hidden])')
    await e.page.fill('#open-identity', a.identity)
    await e.page.click('#open-button')
    await errorIs(e.page, "that passkey is not one of this identity's")
    assert.equal(await held(e.page, 'root'), null)
    assert.equal(await e.page.isHidden('#create'), false)
    // Its own identity it opens again.
    await e.page.fill('#open-identity', mine.identity)
    await e.page.click('#open-button')
    await e.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await e.page.textContent('#identity-id'), mine.identity)
    // A passkey refused (no user verification) is said, and nothing is kept.
    const f = await t.device()
    await f.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: f.authenticatorId })
    const { authenticatorId } = await f.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: false, automaticPresenceSimulation: true } })
    await f.cdp.send('WebAuthn.addCredential', { authenticatorId, credential: credentials[0] })
    await f.page.fill('#open-identity', a.identity)
    await f.page.click('#open-button')
    await errorIs(f.page, 'Cancelled.')
    assert.equal(await held(f.page, 'root'), null)
    assert.deepEqual(t.problems.filter((p) => !/status of 404/.test(p)), [])
  } finally { await t.close() }
})

test('the sign-in view: one arriving with a request sees what it asks and one button, which finds, makes or uses the identity and signs', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref', 'store.blob'], days: 7, return: 'https://app.example/drive/', state: 'S-1' }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    // The application's own page, stood in for on every device.
    const arrivals = []
    const app = (context) => context.route('https://app.example/**', async (route) => {
      arrivals.push(route.request().url())
      await route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' })
    })
    await app(t.context)
    const SECTIONS = ['create', 'joining', 'identity', 'add-root', 'authorise', 'recovery', 'party', 'renew', 'request-waiting', 'request', 'signin', 'apps', 'safe', 'advanced', 'recovery-more', 'heading']
    const visible = async (page) => (await Promise.all(SECTIONS.map(async (id) => (await page.isHidden('#' + id)) ? null : id))).filter((x) => x !== null)
    const answered = async (page, state) => {
      await page.waitForURL((u) => u.origin === 'https://app.example')
      const back = JSON.parse(Buffer.from(page.url().split('#muid=')[1], 'base64url').toString('utf8'))
      assert.equal(back.state, state)
      return JSON.parse(back.handOff)
    }
    const go = async (page, r) => { await page.goto('about:blank'); await page.goto(link(r)); await page.waitForSelector('#signin:not([hidden])') }

    // A newcomer: the view says who asks and what for, in words, and offers one button; nothing else of the page.
    await go(t.page, request)
    assert.deepEqual(await visible(t.page), ['signin'])
    assert.equal(await t.page.textContent('#signin-title'), 'drive (via app.example) wants to ref and blob, for 7 days.')
    assert.equal(await t.page.textContent('#signin-what'), 'You use your passkey for this page.')
    // No passkey here: the press looks for one, and says that one is made after it if there is none.
    assert.deepEqual([await t.page.textContent('#signin-button'), await t.page.isHidden('#signin-next'), await t.page.textContent('#signin-next')], ['Continue with a passkey', false, "New here? You'll make one next."])
    assert.deepEqual((await Promise.all(['agent', 'aud', 'scopes', 'exp', 'subject'].map((f) => t.page.textContent('#signin-' + f)))).map((x) => x.replace(/: until about .*/, '')), ['drive', 'https://node.example', 'store.blob store.ref', '7 days from when you sign', SUBJECT])
    // No passkey for this site here: said, with the way to make one.
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    assert.equal(await t.page.textContent('#error'), '')
    await t.page.click('#signin-create')
    const h = await answered(t.page, 'S-1')
    assert.equal(arrivals.length, 1)
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    assert.equal(credentials.length, 1)
    const counted = credentials[0].signCount
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    const kept = await (async () => { await t.page.goto(t.site.origin + '/id/'); await t.page.waitForSelector('#identity:not([hidden])'); return held(t.page, 'root') })()
    assert.deepEqual(JSON.parse(JSON.stringify({ ...d.body, nbf: 0, exp: 0 })), { agent: 'drive', aud: 'https://node.example', exp: 0, identity: kept.identity, membership: kept.identity, nbf: 0, root: kept.id ?? rootModule.checkRoot(kept.text, { rpId }).id, scopes: ['store.blob', 'store.ref'], subject: SUBJECT })
    assert.equal(d.body.exp - d.body.nbf, 7 * 86_400)
    const consent = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), WORKER))
    assert.equal(delegationModule.checkDelegation(envelope.wrap(h.payload, { root: h.root, subject: consent }), { rootKey: rootModule.checkRoot(kept.text, { rpId }).key, rpId, origin: t.site.origin, now: Math.floor(Date.now() / 1000), skew: 60, maxLifetime: 2_592_000 }).ok, true)

    // The same device again: the button says so, and one passkey prompt signs.
    await go(t.page, { ...request, state: 'S-2', days: 1 })
    assert.deepEqual([await t.page.textContent('#signin-button'), await t.page.isHidden('#signin-next')], ['Allow with your passkey', true])
    assert.equal(await t.page.textContent('#signin-title'), 'drive (via app.example) wants to ref and blob, for 1 day.')
    assert.equal(await t.page.textContent('#signin-what'), '')
    assert.match(await t.page.textContent('#signin-exp'), /^1 day from when you sign: until about \d{1,2} [A-Z][a-z]+ \d{4} at \d{2}:\d{2} \S+$/)
    await t.page.click('#signin-button')
    await answered(t.page, 'S-2')
    assert.equal((await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })).credentials[0].signCount, counted + 1, 'one prompt')

    // Another device the passkey has synced to: the button finds the identity from the passkey itself, nothing typed.
    const b = await t.device()
    await app(b.context)
    await b.cdp.send('WebAuthn.addCredential', { authenticatorId: b.authenticatorId, credential: credentials[0] })
    await go(b.page, { ...request, state: 'S-3' })
    assert.equal(await b.page.textContent('#signin-what'), 'You use your passkey for this page.')
    // The witness not answering while the identity is looked for: said, and nothing kept.
    t.outage('down')
    await b.page.click('#signin-button')
    await errorIs(b.page, 'the witness did not answer')
    assert.equal(await held(b.page, 'root'), null)
    t.outage()
    const submitted = []
    b.page.on('request', (r) => { if (r.method() === 'POST') submitted.push(r.url()) })
    await b.page.click('#signin-button')
    await answered(b.page, 'S-3')
    assert.deepEqual(submitted.filter((u) => !u.endsWith('/__stryker/coverage')), [], 'found, the identity is registered already: nothing is sent to the witness')
    await b.page.goto(t.site.origin + '/id/')
    await b.page.waitForSelector('#identity:not([hidden])')
    assert.deepEqual([(await held(b.page, 'root')).text, (await held(b.page, 'root')).registered], [kept.text, true])
    assert.equal((await t.witnessGet(`/v1/identities/${kept.identity}/records`)).roots.length, 1, 'the same root: nothing was added')

    // A passkey whose identity the witness does not hold (made while it could not be reached, and forgotten here):
    // said, with the way on.
    const e = await t.device()
    t.outage('down')
    await e.page.fill('#name', 'lost')
    await e.page.click('#create-button')
    await e.page.waitForSelector('#pending:not([hidden])')
    t.outage()
    await drop(e.page, 'root')
    await go(e.page, { ...request, state: 'S-4' })
    await e.page.click('#signin-button')
    await errorIs(e.page, 'Not set up on this computer yet.')
    assert.equal(await e.page.isHidden('#signin-new'), false)
    assert.equal(await held(e.page, 'root'), null)

    // A root kept here that the witness has not yet taken (it could not be reached): the button registers it first,
    // and says so when it still cannot.
    const u = await t.device()
    await app(u.context)
    t.outage('down')
    await u.page.fill('#name', 'pending')
    await u.page.click('#create-button')
    await u.page.waitForSelector('#pending:not([hidden])')
    await go(u.page, { ...request, state: 'S-U' })
    assert.equal(await u.page.textContent('#signin-what'), '')
    await u.page.click('#signin-button')
    await errorIs(u.page, 'the witness refused the root: unavailable')
    await idle(u.page)
    assert.equal(await u.page.textContent('#error'), 'the witness refused the root: unavailable', 'nothing more was tried')
    assert.equal(new URL(u.page.url()).origin, t.site.origin, 'not answered')
    t.outage()
    await u.page.click('#signin-button')
    await answered(u.page, 'S-U')
    // A passkey that is joining an identity is shown its join, a request too: it can sign nothing until it has joined.
    const j = await t.device()
    await j.page.click('#join-button')
    await j.page.waitForSelector('#joining:not([hidden])')
    assert.deepEqual(await visible(j.page), ['joining', 'heading'], 'a joining passkey is shown the join alone')
    await j.page.goto('about:blank')
    await j.page.goto(link({ ...request, state: 'S-J' }))
    await j.page.waitForSelector('#joining:not([hidden])')
    assert.deepEqual(await visible(j.page), ['joining', 'heading'], 'and so it is when an app asks')
    // Were the sign-in shown to it all the same (a script, a later change of the page), it signs nothing, and says why.
    await j.page.evaluate(() => { document.getElementById('signin').hidden = false; document.getElementById('signin-button').textContent = 'Allow' })
    await j.page.click('#signin-button')
    await errorIs(j.page, 'Not ready on this computer yet. Try again later.')
    assert.equal(new URL(j.page.url()).origin, t.site.origin)

    // The passkey request refused: nothing said but the way on, and nothing kept.
    const f = await t.device()
    await f.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: f.authenticatorId })
    const { authenticatorId } = await f.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: false, automaticPresenceSimulation: true } })
    await f.cdp.send('WebAuthn.addCredential', { authenticatorId, credential: credentials[0] })
    await go(f.page, { ...request, state: 'S-5' })
    await f.page.click('#signin-button')
    await f.page.waitForSelector('#signin-new:not([hidden])')
    assert.deepEqual([await f.page.textContent('#error'), await held(f.page, 'root')], ['', null])
    // And making one refused: said, and nothing more is tried.
    await f.page.click('#signin-create')
    await errorIs(f.page, 'Cancelled.')
    assert.equal(await held(f.page, 'root'), null)

    // More options: the whole page, as it is without the view, the request waiting for an identity.
    await f.page.click('#signin-more')
    assert.deepEqual(await visible(f.page), ['create', 'request-waiting', 'heading'])
    assert.equal(arrivals.length, 4, 'one answer for each sign-in, none for the others')
    assert.deepEqual(t.problems.filter((p) => !/status of (404|503)/.test(p)), [])
  } finally { await t.close() }
})

test('a worker request (muid#277): 180 days by one button, answered at its return; an edit beyond what it asked is shown, not sent', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const request = { v: 1, worker: true, agent: 'field', subject: SUBJECT, aud: 'https://n1.example', scopes: ['store.entry.agent'], days: 180, return: 'https://runner.example/intake', state: 'W-1' }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    const arrivals = []
    await t.context.route('https://runner.example/**', async (route) => {
      arrivals.push(route.request().url())
      await route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>runner</title>' })
    })
    await createIdentity(t.page)
    await t.page.goto('about:blank')
    await t.page.goto(link(request))
    await t.page.waitForSelector('#signin:not([hidden])')
    assert.equal(await t.page.textContent('#signin-title'), 'field (via runner.example) wants to agent, for 180 days.')
    // until about 180 days from now, by the page's own clock and in its zone (this minute's or, read across a minute's
    // turn, the one before)
    const exp = await t.page.textContent('#signin-exp')
    const about = await t.page.evaluate(() => [0, 60_000].map((d) => new Date(Date.now() + 180 * 86_400_000 - d).toLocaleString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short' })))
    assert.ok(about.some((a) => exp === `180 days from when you sign: until about ${a}`), `${exp} (expected one of ${about.join(', ')})`)
    await t.page.click('#signin-button')
    await t.page.waitForURL((u) => u.origin === 'https://runner.example')
    const back = JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
    assert.equal(back.state, 'W-1')
    assert.equal('secret' in back, false, 'a worker request asks for no secret')
    const h = JSON.parse(back.handOff)
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    assert.deepEqual([d.body.agent, d.body.aud, Array.from(d.body.scopes), d.body.subject, d.body.exp - d.body.nbf], ['field', 'https://n1.example', ['store.entry.agent'], SUBJECT, 180 * 86_400])
    assert.equal(arrivals.length, 1)
    // The same request, its scopes widened in the full form before signing: signed and shown here, never sent.
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, state: 'W-2' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.fill('#scopes', 'store.entry.agent store.ref')
    await t.page.click('#review')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    assert.equal(new URL(t.page.url()).origin, t.site.origin, 'stayed on the page')
    assert.equal(arrivals.length, 1, 'nothing more went to the runner')
    // 181 days is no worker request; a sign-in request stays at 7
    for (const r of [{ ...request, days: 181 }, { ...request, worker: undefined, days: 8 }]) {
      await t.page.goto('about:blank')
      await t.page.goto(link(r))
      await t.page.waitForSelector('#request-unread:not([hidden])')
      assert.equal(await t.page.isHidden('#signin'), true)
    }
  } finally { await t.close() }
})

test('plain by default: a request shows one action in words and no hex; home lists the apps, keeps the rest behind Advanced, and Remove revokes', { timeout: 180_000 }, async () => {
  const t = await open({ closed: true })
  try {
    const rpId = 'localhost'
    const request = { v: 1, agent: 'chatgpt', subject: SUBJECT, aud: 'https://node.example', scopes: ['paperstream.read', 'paperstream.suggest_-edits'], days: 7, return: 'https://app.example/connect/', state: 'S-1' } // a run of separators reads as one space
    await t.context.route('https://app.example/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))
    // What a person sees: the visible text, the visible controls, and which disclosures are open.
    const seen = (page) => page.evaluate(() => ({
      text: document.body.innerText,
      actions: [...document.querySelectorAll('button, input, textarea, summary')].filter((e) => e.checkVisibility()).map((e) => e.tagName === 'SUMMARY' ? 'summary: ' + e.textContent : e.id),
      open: [...document.querySelectorAll('details')].filter((d) => d.open).length
    }))
    const HEX = /[0-9a-f]{16}/
    await t.page.goto('about:blank') // a fragment alone would not load the page again
    await t.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(request)).toString('base64url'))
    await t.page.waitForSelector('#signin:not([hidden])')
    let s = await seen(t.page)
    assert.deepEqual(s.actions, ['signin-button', 'summary: Exactly what your passkey signs'], 'one action, and what it signs behind a closed link')
    assert.equal(s.open, 0)
    assert.doesNotMatch(s.text, HEX)
    assert.equal(await t.page.textContent('#signin-title'), 'chatgpt (via app.example) wants to read and suggest edits, for 7 days.')
    assert.equal(await t.page.isHidden('#heading'), true)
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    await t.page.click('#signin-create')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    const back = JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
    const h = JSON.parse(back.handOff)

    // Home: who you are, the apps that can act for you, keeping it safe; no hex, and Advanced closed.
    await t.page.goto(t.site.origin + '/id/')
    await t.page.waitForSelector('#apps:not([hidden])')
    s = await seen(t.page)
    assert.doesNotMatch(s.text, HEX)
    assert.equal(s.open, 0)
    assert.deepEqual(s.actions, ['identity-copy', '', 'summary: Add another device', 'summary: Set up recovery', 'summary: Advanced'], 'Copy, Remove, and three closed links')
    assert.equal(await t.page.textContent('#apps-list'), 'chatgpt (via node.example) Remove')
    assert.equal(await t.page.isHidden('#apps-none'), true)
    assert.equal(await t.page.isHidden('#identity-id'), true, 'the identity id is under Advanced')

    // The worker consents and is logged; a claim it signs is accepted, until Remove revokes its key.
    const r = await held(t.page, 'root')
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    const text = envelope.wrap(h.payload, { root: h.root, subject: hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), WORKER)) })
    const { logged } = await t.witnessPost('/v1/delegations', { identity: r.identity, text })
    const v = verifierModule.verifier({ rpId, origin: t.site.origin, audience: 'https://node.example', witnessKeys: t.keys, skew: 60,
      maxLifetime: 2_592_000, maxStaleness: 86_400, maxClaimAge: 300 })
    const claimed = async () => {
      const now = Math.floor(Date.now() / 1000)
      const { payload } = envelope.seal('claim', { delegation: d.id, scope: 'paperstream.read', htm: 'GET', htu: 'https://node.example/papers', at: now, data: {} })
      const claim = envelope.wrap(payload, { signature: hex(ed25519.sign(envelope.signedBytes(payload), WORKER)) })
      const { head } = await t.witnessGet(`/v1/identities/${r.identity}/head`)
      return v.verifyClaim({ claim, delegation: text, root: r.text, head, logged }, { now, scope: 'paperstream.read', method: 'GET', url: 'https://node.example/papers', revoked: [] })
    }
    const before = await claimed()
    assert.equal(before.ok, true, JSON.stringify(before))
    // The witness refusing: said, and the app stays listed.
    t.refusing(true)
    await t.page.click('#apps-list button')
    await errorIs(t.page, 'the witness refused the revocation: test')
    assert.equal(await t.page.textContent('#apps-list'), 'chatgpt (via node.example) Remove')
    t.refusing(false)
    await t.page.click('#apps-list button')
    await statusIs(t.page, 'chatgpt can no longer act for you.')
    assert.equal(await t.page.textContent('#apps-list'), '')
    assert.equal(await t.page.isHidden('#apps-none'), false)
    assert.deepEqual(await held(t.page, 'workers').then((w) => w.workers), [])
    assert.equal((await claimed()).reason, 'revoked')
    assert.deepEqual(t.problems.filter((p) => !/status of 422/.test(p)), [])
  } finally { await t.close() }
})

test('the identity: shown short on the home, with a Copy of the whole id; in full under Advanced only; nothing before there is one', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    await t.page.waitForSelector('#create:not([hidden])')
    assert.deepEqual([await t.page.isHidden('#identity'), await t.page.textContent('#identity-short')], [true, ''], 'none yet')
    const r = await createIdentity(t.page)
    const short = `${r.identity.slice(0, 8)}…${r.identity.slice(-4)}`
    assert.equal(await t.page.textContent('#identity-short'), short)
    assert.equal(await t.page.innerText('#identity'), `${short} Copy · signed in on this device`)
    // The whole id is in what can be seen only once Advanced is opened, and there once.
    await t.page.evaluate(() => { document.getElementById('advanced').open = false })
    assert.equal((await t.page.innerText('body')).includes(r.identity), false)
    await t.page.click('#advanced > summary')
    const text = await t.page.innerText('body')
    assert.deepEqual([text.split(r.identity).length, (await t.page.innerText('#advanced')).includes(r.identity)], [2, true])
    // Copy puts the whole id on the clipboard.
    await t.context.grantPermissions(['clipboard-read', 'clipboard-write'])
    await t.page.click('#identity-copy')
    await statusIs(t.page, 'Copied.')
    assert.equal(await t.page.evaluate(() => navigator.clipboard.readText()), r.identity)
    // Remembered on this browser, it is shown the same after a reload.
    await t.collect()
    await t.page.reload()
    await t.page.waitForSelector('#identity:not([hidden])')
    assert.equal(await t.page.textContent('#identity-short'), short)
    assert.deepEqual(t.problems, [])
  } finally { await t.close() }
})

test("the apps' names: the deployment's, as text; any other app by its agent and its audiences' hosts, never their full addresses", { timeout: 180_000 }, async () => {
  const workers = [stored(1, { aud: 'https://n1.example' }), stored(1, { aud: 'https://n2.example' }), stored(2, { aud: 'http://app.example' }), stored(2),
    stored(2, { aud: 'https://app.example:8443' }), stored(3), stored(4, { agent: 'toString' }), stored(5, { aud: 'not an origin' }), stored(6, { agent: '0' })]
  const shown = async (apps) => {
    const t = await open({ apps })
    try {
      await createIdentity(t.page)
      await seed(t.page, workers)
      await t.collect()
      await t.page.reload()
      await t.page.waitForSelector('#apps:not([hidden])')
      assert.equal(await t.page.locator('#apps-list b').count(), 0, 'a name is text')
      assert.deepEqual(t.problems, [])
      return await t.page.locator('#apps-list li').allTextContents()
    } finally { await t.close() }
  }
  const others = ['w2 (via app.example, app.example:8443) Remove', 'w3 (via app.example) Remove', 'toString (via app.example) Remove', 'w5 (via not an origin) Remove', '0 (via app.example) Remove']
  assert.deepEqual(await shown(JSON.stringify({ w1: 'Notes & <b>co</b>', w3: 1 })), ['Notes & <b>co</b> Remove', ...others])
  // None given, or what is given is not a map of names: every app by its agent and hosts.
  for (const apps of [null, '{', 'null', '[]', '"abc"']) {
    assert.deepEqual(await shown(apps), ['w1 (via n1.example, n2.example) Remove', ...others], String(apps))
  }
})

test('Remove: withdraws a review and what was said; revokes now, that app only; for another root nothing is sent, kept or said', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const a = await createIdentity(t.page)
    await authoriseAndSign(t.page, { agent: 'w1', subject: workerPub(1) })
    await authoriseAndSign(t.page, { agent: 'w2', subject: workerPub(2) })
    const removeOf = (agent) => t.page.locator('#apps-list li', { hasText: agent + ' (via ' }).locator('button')
    const path = `/v1/identities/${a.identity}/records`
    const revocations = async () => (await t.witnessGet(path)).revocations ?? []

    // Pressed with a review open and something said: the review is withdrawn, and what was said goes with it.
    await authorise(t.page, { agent: 'w3', subject: workerPub(3) })
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.evaluate(() => { document.getElementById('status').textContent = 'said before' })
    t.refusing(true)
    await removeOf('w1').click()
    await errorIs(t.page, 'the witness refused the revocation: test')
    assert.deepEqual([await t.page.isHidden('#review-panel'), await t.page.textContent('#status')], [true, ''])
    t.refusing(false)

    // Revoked at the time it is pressed, in seconds; only that app's workers are forgotten.
    const from = Math.floor(Date.now() / 1000)
    await removeOf('w1').click()
    await statusIs(t.page, 'w1 can no longer act for you.')
    const [text] = await revocations()
    const { body } = envelope.open(text, 'revocation')
    assert.equal(body.target, workerPub(1))
    assert.ok(body.at >= from && body.at <= Math.floor(Date.now() / 1000), `at ${body.at}`)
    assert.deepEqual((await held(t.page, 'workers')).workers.map((w) => w.subject), [workerPub(2)])
    assert.equal(await t.page.textContent('#apps-list'), 'w2 (via app.example) Remove')

    // Another tab stores another root while the passkey is asked: what it signs is not sent, and a refusal not said.
    const mine = await held(t.page, 'root')
    const secret = Uint8Array.from(createHash('sha256').update('P2 remove other').digest())
    const y = envelope.wrap(envelope.seal('root', { pub: hex(p256.getPublicKey(secret, false)), rp_id: rpId }).payload)
    const other = { credential: mine.credential, identity: rootModule.identityOf(rootModule.checkRoot(y, { rpId }).id), text: y, registered: true }
    const holdPasskey = (refuse) => t.page.evaluate((refuse) => {
      const get = navigator.credentials.get.bind(navigator.credentials)
      globalThis.asked = new Promise((resolve) => {
        navigator.credentials.get = (o) => new Promise((resolve2, reject) => {
          navigator.credentials.get = get
          globalThis.answer = () => refuse ? reject(new Error('a late refusal')) : get(o).then(resolve2, reject)
          resolve()
        })
      })
    }, refuse)
    const swapped = async () => {
      await changeHeard(t.page, 'root', other)
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
    }
    const restore = async () => {
      await changeHeard(t.page, 'root', mine)
      await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, a.identity)
      await t.page.waitForSelector('#apps-list li')
    }
    for (const refuse of [false, true]) {
      await holdPasskey(refuse)
      await removeOf('w2').click()
      await t.page.evaluate(() => globalThis.asked)
      await swapped()
      await t.page.evaluate(() => globalThis.answer())
      await idle(t.page)
      assert.deepEqual([await t.page.textContent('#error'), await t.page.textContent('#status')], ['', ''], `refused: ${refuse}`)
      assert.equal((await revocations()).length, 1, `nothing sent (refused: ${refuse})`)
      await restore()
    }
    // Another root stored while the witness is asked: the app is not forgotten here, and nothing is said.
    const n = await answers(t.page)
    const release = t.gate()
    await removeOf('w2').click()
    await t.page.waitForFunction((n) => globalThis.passkeyAnswers > n, n)
    // As another tab would, while the witness holds the revocation unanswered (no channel waited on: the page's
    // answer to the change asks the gated witness too).
    await change(t.page, 'root', other)
    await t.page.waitForFunction((id) => document.getElementById('identity-id').textContent === id, other.identity)
    release()
    await idle(t.page)
    assert.deepEqual([await t.page.textContent('#error'), await t.page.textContent('#status')], ['', ''])
    assert.deepEqual((await held(t.page, 'workers')).workers.map((w) => w.subject), [workerPub(2)], 'still remembered')
    assert.equal((await revocations()).length, 2, 'what was signed for the identity was sent before the root changed')
  } finally { await t.close() }
})

// Words a person on a first-party sign-in never sees (decision 4, 2026-12-14).
const JARGON = /passkey|key|identity|device|root|recover|co-?sign|fingerprint/i
test('a first-party app: its name and Continue, nothing to consent to, its secret given; none of the jargon; a request not exactly its entry is a third party\'s', { timeout: 180_000 }, async () => {
  const entry = { agent: 'drive', auds: ['https://node.example', 'https://node-2.example'], scopes: ['store.blob'], days: 30, returns: ['https://app.example/drive/'] }
  const t = await open({ apps: JSON.stringify({ drive: 'Drive' }), firstParty: JSON.stringify([entry]) })
  try {
    const subtle = globalThis.crypto.subtle
    const appKey = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    const sealTo = Buffer.from(await subtle.exportKey('raw', appKey.publicKey)).toString('base64url')
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.blob'], days: 30, return: 'https://app.example/drive/', state: 'S-1', seal_to: sealTo }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    await t.context.route('https://app.example/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))
    const seen = async () => (await t.page.evaluate(() => [...document.querySelectorAll('body *')].filter((e) => e.checkVisibility() && e.children.length === 0).map((e) => e.textContent).join(' ')))
    const go = async (r) => { await t.page.goto('about:blank'); await t.page.goto(link(r)); await t.page.waitForSelector('#signin:not([hidden])') }
    await go(request)
    assert.equal(await t.page.textContent('#signin-title'), 'Sign in to Drive')
    assert.equal(await t.page.textContent('#signin-what'), '')
    assert.deepEqual([await t.page.textContent('#signin-button'), await t.page.isHidden('#signin-next')], ['Continue', true], 'a first-party app: as it was')
    assert.equal(await t.page.evaluate(() => document.activeElement.id), 'signin-button', 'Enter presses it')
    assert.equal(await t.page.isHidden('#secret-ask'), true)
    assert.equal(await t.page.isHidden('#signin-details'), true)
    assert.doesNotMatch(await seen(), JARGON)
    // No passkey here: said in plain words, with Start; cancelled, said so.
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    assert.doesNotMatch(await seen(), JARGON)
    await t.cdp.send('WebAuthn.setUserVerified', { authenticatorId: t.authenticatorId, isUserVerified: false })
    await t.page.click('#signin-create')
    await t.page.waitForFunction(() => document.querySelector('#error').textContent !== '')
    assert.equal(await t.page.textContent('#error'), 'Cancelled.')
    assert.doesNotMatch(await seen(), JARGON)
    await t.cdp.send('WebAuthn.setUserVerified', { authenticatorId: t.authenticatorId, isUserVerified: true })
    // Started: the app is answered, for its 30 days, with its secret, though no box was ticked.
    await go({ ...request, state: 'S-2' })
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    await t.page.click('#signin-create')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    const back = JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
    assert.deepEqual(Object.keys(back), ['v', 'state', 'handOff', 'secret'])
    assert.equal(back.state, 'S-2')
    const h = JSON.parse(back.handOff)
    const d = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
    assert.equal(d.body.exp - d.body.nbf, 30 * 86_400)
    // A batch of the entry's audiences is first-party too: one press signs a delegation to each, as for any batch,
    // under one assertion, each for the 30 days and nothing more, with the secret.
    const auds = ['https://node-2.example', 'https://node.example']
    await go({ ...request, aud: undefined, auds, state: 'S-4' })
    assert.deepEqual([await t.page.textContent('#signin-title'), await t.page.textContent('#signin-button')], ['Sign in to Drive', 'Continue'])
    await t.page.click('#signin-button')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    const both = JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
    assert.deepEqual([Object.keys(both), both.state], [['v', 'state', 'handOffs', 'secret'], 'S-4'])
    const hs = both.handOffs.map((line) => JSON.parse(line))
    const ds = hs.map((x) => envelope.open(envelope.wrap(x.payload, { root: x.root, subject: '0'.repeat(128) }), 'delegation'))
    assert.deepEqual(ds.map((x) => [x.body.aud, x.body.subject, JSON.parse(JSON.stringify(x.body.scopes)), x.body.exp - x.body.nbf]), auds.map((a) => [a, SUBJECT, ['store.blob'], 30 * 86_400]))
    assert.deepEqual(hs[0].root, hs[1].root, 'one assertion')
    // A request that is not exactly the entry: the consent view, and at 30 days, refused.
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, return: 'https://app.example/other/' }))
    await t.page.waitForFunction(() => document.querySelector('#request-unread') !== null && !document.querySelector('#request-unread').hidden)
    await go({ ...request, return: 'https://app.example/other/', days: 7, state: 'S-3' })
    assert.equal(await t.page.textContent('#signin-button'), 'Allow with your passkey')
    assert.equal(await t.page.isHidden('#secret-ask'), false)
    assert.equal(await t.page.isHidden('#signin-details'), false)
  } finally { await t.close() }
})

// One passkey call to a press, as Safari allows: a call with no click since the last call is refused, NotAllowedError.
// Each call is told to the test (`__record`, which outlives the page leaving): what it asks (its challenge, the
// credentials allowed, its prf input) and whether it was refused. `__refuse` lists errors to give the next calls
// instead, in order (null: none).
const ONE_CALL_A_PRESS = () => {
  const c = navigator.credentials
  const b64 = (x) => btoa(String.fromCharCode(...new Uint8Array(ArrayBuffer.isView(x) ? x.buffer.slice(x.byteOffset, x.byteOffset + x.byteLength) : x)))
  let fresh = false
  addEventListener('click', (e) => { if (e.isTrusted) fresh = true }, true)
  globalThis.__refuse = []
  for (const m of ['get', 'create']) {
    const real = c[m].bind(c)
    c[m] = (o) => {
      const pk = o.publicKey
      const pressed = fresh
      fresh = false
      const planned = globalThis.__refuse.shift() ?? null
      const refused = planned !== null ? planned : pressed ? null : ['NotAllowedError', 'not allowed in the current context']
      globalThis.__record?.({ m, challenge: b64(pk.challenge), allow: (pk.allowCredentials ?? []).map((x) => b64(x.id)), prf: pk.extensions?.prf?.eval === undefined ? null : b64(pk.extensions.prf.eval.first), refused: refused?.[0] ?? null })
      return refused === null ? real(o) : Promise.reject(new DOMException(refused[1], refused[0]))
    }
  }
}

test('one passkey call to a press (Safari): a signing refused after a passkey was made or found waits for one more press, which signs the same; nothing is retried or read again', { timeout: 180_000 }, async () => {
  const t = await open({ init: ONE_CALL_A_PRESS })
  try {
    const subtle = globalThis.crypto.subtle
    const appKey = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    const sealTo = Buffer.from(await subtle.exportKey('raw', appKey.publicKey)).toString('base64url')
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.blob'], days: 7, return: 'https://app.example/drive/', state: 'P-1', seal_to: sealTo }
    const fragment = (r) => '#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    const go = async (page, r) => { await page.goto('about:blank'); await page.goto(t.site.origin + '/id/' + fragment(r)); await page.waitForSelector('#signin:not([hidden])') }
    // Each device: the application's pages stood in for, and its passkey calls, as recorded, from here on.
    const watch = async (d) => {
      await Promise.all(['https://app.example/**', 'https://other.example/**'].map((u) => d.context.route(u, (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))))
      const seen = []
      await d.context.exposeFunction('__record', (call) => { seen.push(call) })
      return seen
    }
    const kinds = (seen) => seen.map((x) => [x.m, x.refused])
    // What came back: the state, the one delegation's body, and the secret opened with the application's key.
    const answered = async (page, state) => {
      await page.waitForURL((u) => u.origin !== t.site.origin)
      assert.equal(new URL(page.url()).origin, 'https://app.example')
      const back = JSON.parse(Buffer.from(page.url().split('#muid=')[1], 'base64url').toString('utf8'))
      assert.equal(back.state, state)
      const h = JSON.parse(back.handOff)
      const { body } = envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation')
      if (back.secret === null) return { body, secret: null }
      const box = back.secret
      const epk = await subtle.importKey('raw', Buffer.from(box.epk, 'base64url'), { name: 'ECDH', namedCurve: 'P-256' }, false, [])
      const hkdf = await subtle.importKey('raw', await subtle.deriveBits({ name: 'ECDH', public: epk }, appKey.privateKey, 256), 'HKDF', false, ['deriveKey'])
      const aes = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('muid/v1/app-secret\n' + state) }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
      return { body, secret: Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(box.iv, 'base64url'), additionalData: new TextEncoder().encode('https://app.example') }, aes, Buffer.from(box.ct, 'base64url'))).toString('hex') }
    }
    const asked = (body) => { const b = JSON.parse(JSON.stringify(body)); return [b.agent, b.aud, b.subject, b.scopes.join(' '), b.exp - b.nbf] }
    const ASKED = ['drive', 'https://node.example', SUBJECT, 'store.blob', 7 * 86_400]
    const waiting = async (page) => {
      await page.waitForSelector('#signin-again:not([hidden])')
      assert.deepEqual([await page.isHidden('#signin-button'), await page.textContent('#error'), await page.textContent('#signin-again p')], [true, '', 'One more press to sign.'])
    }
    // The press asks what was refused: the same challenge (so the same covers), the same passkey, the same prf input.
    const same = (refused, pressed) => assert.deepEqual([pressed.challenge, pressed.allow, pressed.prf], [refused.challenge, refused.allow, refused.prf])
    // An authenticator that gives prf, so the secret's path is the one taken.
    await t.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: t.authenticatorId })
    const { authenticatorId } = await t.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } })
    const seen = await watch(t)

    // A newcomer: the press that made the passkey has had its call, so the signing after it is refused. Said as one
    // more press, not as a cancel; nothing is tried again unpressed.
    await go(t.page, request)
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    await t.page.click('#signin-create')
    await waiting(t.page)
    await idle(t.page)
    // (The first press's call, the passkey looked for, finds none; the second press's makes one.)
    assert.deepEqual(kinds(seen), [['get', null], ['create', null], ['get', 'NotAllowedError']])
    // The request changed in the page's address meanwhile: what is signed, and where it goes, is what was asked first.
    await t.page.evaluate((f) => { location.hash = f }, fragment({ ...request, aud: 'https://evil.example', scopes: ['store.admin'], return: 'https://other.example/', state: 'X-1' }))
    // Pressed a moment later, as a person would: a review made again then would sign other bytes (its times are in seconds).
    const second = Math.floor(Date.now() / 1000)
    await t.page.waitForFunction((s) => Math.floor(Date.now() / 1000) > s, second)
    await t.page.click('#signin-sign')
    const first = await answered(t.page, 'P-1')
    assert.deepEqual(asked(first.body), ASKED)
    assert.match(first.secret, /^[0-9a-f]{64}$/)
    assert.deepEqual(kinds(seen.slice(3)), [['get', null]])
    same(seen[2], seen[3])
    assert.notEqual(seen[3].prf, null, 'prf asked for')

    // The passkey kept: one press, one call, not refused; the same passkey, prf input and secret.
    await go(t.page, { ...request, state: 'P-2' })
    await t.page.click('#signin-button')
    const plain = await answered(t.page, 'P-2')
    assert.deepEqual([asked(plain.body), plain.secret], [ASKED, first.secret])
    assert.deepEqual(kinds(seen.slice(4)), [['get', null]])
    assert.deepEqual([seen[4].allow, seen[4].prf], [seen[3].allow, seen[3].prf])

    // A device the passkey has synced to: the press that found it has had its call; one more press signs the same.
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId })
    assert.equal(credentials.length, 1, 'one passkey made')
    const b = await t.device()
    const bSeen = await watch(b)
    await b.cdp.send('WebAuthn.addCredential', { authenticatorId: b.authenticatorId, credential: credentials[0] })
    await go(b.page, { ...request, state: 'P-3' })
    await b.page.click('#signin-button')
    await waiting(b.page)
    // The witness asked again as the press is waited for has answered (a request cut off by the page leaving is not
    // reported finished or failed, and the page could not then be seen idle).
    await idle(b.page)
    await b.page.click('#signin-sign')
    assert.deepEqual(asked((await answered(b.page, 'P-3')).body), ASKED)
    assert.deepEqual(kinds(bSeen), [['get', null], ['get', 'NotAllowedError'], ['get', null]])
    same(bSeen[1], bSeen[2])

    // A cancel at that press: said as one, the button back, and nothing asked again until it is pressed. (Each case
    // on a device of its own that the passkey has synced to, so that no page is left mid-request.)
    const synced = async (state) => {
      const d = await t.device()
      const calls = await watch(d)
      await d.cdp.send('WebAuthn.addCredential', { authenticatorId: d.authenticatorId, credential: credentials[0] })
      await go(d.page, { ...request, state })
      return { page: d.page, calls }
    }
    const c = await synced('P-4')
    await c.page.click('#signin-button')
    await waiting(c.page)
    await idle(c.page)
    await c.page.evaluate(() => { globalThis.__refuse = [['NotAllowedError', 'cancelled']] })
    await c.page.click('#signin-sign')
    await errorIs(c.page, 'Cancelled.')
    await idle(c.page)
    assert.deepEqual(kinds(c.calls), [['get', null], ['get', 'NotAllowedError'], ['get', 'NotAllowedError']])
    same(c.calls[1], c.calls[2])
    assert.deepEqual([await c.page.isHidden('#signin-again'), await c.page.isHidden('#signin-button'), new URL(c.page.url()).origin], [true, false, t.site.origin])
    // Any other refusal after a passkey was found is said as it always was, with no press offered.
    const e = await synced('P-5')
    await e.page.evaluate(() => { globalThis.__refuse = [null, ['SecurityError', 'not here']] })
    await e.page.click('#signin-button')
    await errorIs(e.page, 'not here')
    assert.equal(await e.page.isHidden('#signin-again'), true)
    // A cancel of the press's only call (the passkey kept, found by the press before): a cancel, as before.
    await idle(e.page)
    await go(e.page, { ...request, state: 'P-6' })
    await e.page.evaluate(() => { globalThis.__refuse = [['NotAllowedError', 'cancelled']] })
    await e.page.click('#signin-button')
    await errorIs(e.page, 'Cancelled.')
    assert.equal(await e.page.isHidden('#signin-again'), true)
  } finally { await t.close() }
})

// R2 (scenarios 107-108) across the two presses: what the witness says of a recovery while one more press is waited
// for is checked at that press, with nothing awaited before the passkey; said, and nothing asked of the passkey.
test('one passkey call to a press (Safari): a recovery notice that arrives while one more press is waited for is said at that press, and nothing is signed', { timeout: 180_000 }, async () => {
  const t = await open({ init: ONE_CALL_A_PRESS })
  try {
    const { path, earlier, credentials } = await underNotice(t)
    const b = await t.device()
    await b.context.route('https://app.example/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))
    const seen = []
    await b.context.exposeFunction('__record', (call) => { seen.push(call) })
    await b.cdp.send('WebAuthn.addCredential', { authenticatorId: b.authenticatorId, credential: credentials[0] })
    // Until the signing is refused, the witness's records are served as they were before the notice (a network may
    // serve old records); from then on, as they are.
    await b.page.route(`**${path}`, (route) => seen.some((x) => x.refused !== null) ? route.fallback() : route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(earlier) }))
    const signin = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref'], days: 1, return: 'https://app.example/drive/', state: 'R-1' }
    await b.page.goto('about:blank')
    await b.page.goto(t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(signin)).toString('base64url'))
    await b.page.waitForSelector('#signin:not([hidden])')
    await b.page.click('#signin-button')
    await b.page.waitForSelector('#signin-again:not([hidden])')
    // (No notice was said at the press: proceed would have said it, and not gone on to sign.)
    // The witness asked again as the press is waited for: the notice is shown.
    await b.page.waitForSelector('#recovery-notice:not([hidden])')
    await b.page.click('#signin-sign')
    await errorIs(b.page, "Your account is being reset, shown above. If that wasn't you, choose Not you?; otherwise press the button again to sign in.")
    await idle(b.page)
    assert.deepEqual(seen.map((x) => [x.m, x.refused]), [['get', null], ['get', 'NotAllowedError']], 'no passkey call at that press')
    assert.deepEqual([await b.page.isHidden('#signin-again'), await b.page.isHidden('#signin-button'), new URL(b.page.url()).origin], [true, false, t.site.origin])
    // Seen, the notice is signed past by the next press, as proceed allows: one press, one call.
    await b.page.click('#signin-button')
    await b.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.deepEqual(seen.slice(2).map((x) => [x.m, x.refused]), [['get', null]])
  } finally { await t.close() }
})

test('an application\'s secret: from the passkey that signs, sealed to the application\'s key; the same each time, another for another application, none when declined or not possible', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const subtle = globalThis.crypto.subtle
    const appKey = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    const sealTo = Buffer.from(await subtle.exportKey('raw', appKey.publicKey)).toString('base64url')
    const request = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.blob'], days: 7, return: 'https://app.example/drive/', state: 'S-1', seal_to: sealTo }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    const app = (context) => Promise.all(['https://app.example/**', 'https://other.example/**'].map((u) => context.route(u, (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))))
    // A device whose authenticator gives prf, as Google Password Manager and iCloud Keychain do.
    const withPrf = async (d, credential) => {
      await d.cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: d.authenticatorId })
      const { authenticatorId } = await d.cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true } })
      if (credential !== undefined) await d.cdp.send('WebAuthn.addCredential', { authenticatorId, credential })
      d.authenticatorId = authenticatorId
      await app(d.context)
      return d
    }
    // Signs in at the view, and opens what comes back with the application's key.
    const signIn = async (page, r, { untick = false } = {}) => {
      await page.goto('about:blank')
      await page.goto(link(r))
      await page.waitForSelector('#signin:not([hidden])')
      assert.equal(await page.isHidden('#secret-ask'), false)
      if (untick) await page.uncheck('#give-secret')
      await page.click('#signin-button')
      // No passkey here: the view offers to make one.
      const gone = page.waitForURL((u) => u.origin !== t.site.origin).then(() => 'gone')
      if (await Promise.race([gone, page.waitForSelector('#signin-new:not([hidden])').then(() => 'new', () => 'gone')]) === 'new') await page.click('#signin-create')
      await gone
      const back = JSON.parse(Buffer.from(page.url().split('#muid=')[1], 'base64url').toString('utf8'))
      assert.deepEqual(Object.keys(back), ['v', 'state', 'handOff', 'secret'])
      if (back.secret === null) return null
      const box = back.secret
      const epk = await subtle.importKey('raw', Buffer.from(box.epk, 'base64url'), { name: 'ECDH', namedCurve: 'P-256' }, false, [])
      const shared = await subtle.deriveBits({ name: 'ECDH', public: epk }, appKey.privateKey, 256)
      const hkdf = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
      const aes = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('muid/v1/app-secret\n' + r.state) }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
      return Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(box.iv, 'base64url'), additionalData: new TextEncoder().encode(new URL(r.return).origin) }, aes, Buffer.from(box.ct, 'base64url'))).toString('hex')
    }
    const a = await withPrf(t)
    // The view names who is given the key.
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, state: 'S-0' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    assert.equal(await t.page.textContent('#secret-host'), 'app.example')
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#create:not([hidden])')
    // A newcomer: the passkey is made, signs, and the application is given its secret, 32 bytes.
    const first = await signIn(t.page, request)
    assert.match(first, /^[0-9a-f]{64}$/)
    // Again: the same secret. Declined: none, and the sign-in goes through all the same.
    assert.equal(await signIn(t.page, { ...request, state: 'S-2' }), first)
    assert.equal(await signIn(t.page, { ...request, state: 'S-3' }, { untick: true }), null)
    // Another application: another secret.
    const other = await signIn(t.page, { ...request, state: 'S-4', return: 'https://other.example/' })
    assert.match(other, /^[0-9a-f]{64}$/)
    assert.notEqual(other, first)
    // The passkey copied to another device: found there and signed in. (Chrome's virtual authenticator does not copy
    // the credential's prf seed with it, so here it gives no secret; a platform that syncs passkeys syncs the seed,
    // and gives the same secret. That is what the prf input being of the origin alone, with nothing of the device in
    // it, is for; it cannot be shown with this authenticator.)
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: a.authenticatorId })
    const b = await withPrf(await t.device(), credentials[0])
    assert.equal(await signIn(b.page, { ...request, state: 'S-5' }), null)
    // A passkey that cannot give one (no prf): the application is told so, and is signed in all the same.
    const c = await t.device()
    await app(c.context)
    assert.equal(await signIn(c.page, { ...request, state: 'S-6' }), null)
    // Not asked for: nothing of a secret in the view or the answer.
    const { seal_to: _, ...plain } = request
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...plain, state: 'S-7' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    assert.equal(await t.page.isHidden('#secret-ask'), true)
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#request:not([hidden])')
    assert.equal(await t.page.isHidden('#request-secret'), true)
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...request, state: 'S-8' }))
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#request:not([hidden])')
    assert.equal(await t.page.isHidden('#request-secret'), false, 'asked for, the full page says so')
    // A joining passkey is not asked to give one: it is shown its join, the request waiting till it has joined.
    const jn = await t.device()
    await jn.page.click('#join-button')
    await jn.page.waitForSelector('#joining:not([hidden])')
    await jn.page.goto('about:blank')
    await jn.page.goto(link({ ...request, state: 'S-9' }))
    await jn.page.waitForSelector('#joining:not([hidden])')
    assert.equal(await jn.page.isHidden('#signin'), true)
    assert.equal(await jn.page.isHidden('#secret-ask'), true)
    await t.page.goto('about:blank')
    await t.page.goto(link({ ...plain, state: 'S-7' }))
    await t.page.waitForSelector('#signin:not([hidden])')
    await t.page.click('#signin-button')
    await t.page.waitForURL((u) => u.origin === 'https://app.example')
    assert.deepEqual(Object.keys(JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))), ['v', 'state', 'handOff'])
    assert.deepEqual(t.problems.filter((p) => !/status of (404|503)/.test(p)), [])
  } finally { await t.close() }
})

test('a request for several audiences: all shown, one passkey prompt signs a delegation to each, and each comes back, in the request\'s order', { timeout: 180_000 }, async () => {
  const t = await open()
  try {
    const rpId = 'localhost'
    const AUDS = ['https://store-b.example', 'https://store-a.example']
    const request = { v: 1, agent: 'drive', subject: SUBJECT, auds: AUDS, scopes: ['store.blob'], days: 2, return: 'https://app.example/drive/', state: 'S-1' }
    const link = (r) => t.site.origin + '/id/#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
    await t.context.route('https://app.example/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>app</title>' }))
    const go = async (r) => { await t.page.goto('about:blank'); await t.page.goto(link(r)); await t.page.waitForSelector('#signin:not([hidden])') }
    const answered = async (state) => {
      await t.page.waitForURL((u) => u.origin === 'https://app.example')
      const back = JSON.parse(Buffer.from(t.page.url().split('#muid=')[1], 'base64url').toString('utf8'))
      assert.deepEqual([Object.keys(back), back.state], [['v', 'state', 'handOffs'], state])
      return back.handOffs.map((line) => JSON.parse(line))
    }
    // The view says what it may do in words; what it signs names every audience, in the request's order.
    await go(request)
    assert.equal(await t.page.textContent('#signin-title'), 'drive (via app.example) wants to blob, for 2 days.')
    assert.equal(await t.page.textContent('#signin-aud'), AUDS.join(' '))
    await t.page.click('#signin-button')
    await t.page.waitForSelector('#signin-new:not([hidden])')
    await t.page.click('#signin-create')
    const first = await answered('S-1')
    await t.page.goto(t.site.origin + '/id/')
    await t.page.waitForSelector('#identity:not([hidden])')
    const r = await held(t.page, 'root')
    // One delegation to each audience, in order, identical but for it, under one assertion, each accepted by the core.
    const now = Math.floor(Date.now() / 1000)
    const opened = first.map((h) => envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation'))
    assert.deepEqual(opened.map((d) => d.body.aud), AUDS)
    assert.deepEqual(JSON.parse(JSON.stringify({ ...opened[1].body, aud: '' })), JSON.parse(JSON.stringify({ ...opened[0].body, aud: '' })))
    assert.deepEqual(first[0].root, first[1].root, 'one assertion')
    assert.deepEqual(first[0].root.covers, opened.map((d) => d.id).sort())
    for (const [i, h] of first.entries()) {
      const consent = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(opened[i].id, 'hex')]), WORKER))
      const c = delegationModule.checkDelegation(envelope.wrap(h.payload, { root: h.root, subject: consent }), { rootKey: rootModule.checkRoot(r.text, { rpId }).key, rpId, origin: t.site.origin, now, skew: 60, maxLifetime: 2_592_000 })
      assert.deepEqual([c.ok, c.body?.aud], [true, AUDS[i]], JSON.stringify(c))
    }
    // Each is remembered for renewal.
    assert.deepEqual((await kept(t.page)).map((w) => w.aud), AUDS)
    // Again, with the device's passkey: one prompt for both.
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    await go({ ...request, state: 'S-2' })
    await t.page.click('#signin-button')
    assert.equal((await answered('S-2')).length, 2)
    assert.equal((await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })).credentials[0].signCount, credentials[0].signCount + 1, 'one prompt')
    // The whole page: the form holds every audience, the review shows them all, and an audience named twice is refused.
    await go({ ...request, state: 'S-3' })
    await t.page.click('#signin-more')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    assert.equal(await t.page.inputValue('#aud'), AUDS.join(' '))
    assert.equal(await t.page.textContent('#show-aud'), AUDS.join(' '))
    await t.page.fill('#aud', `${AUDS[0]} ${AUDS[0]}`)
    await t.page.click('#review')
    await fieldError(t.page, 'aud')
    assert.equal(await t.page.textContent('#aud-error'), 'an audience is named twice')
    assert.equal(await t.page.isHidden('#review-panel'), true)
    // Another key authorised at several audiences: the application is not answered, and the hand-offs are shown
    // here, one line for each.
    const OTHER = hex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => 31 + i)))
    await t.page.fill('#agent', 'other')
    await t.page.fill('#subject', OTHER)
    await t.page.fill('#aud', AUDS.join(' '))
    await t.page.click('#review')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    await t.page.waitForSelector('#handoff:not([hidden])')
    assert.deepEqual((await t.page.inputValue('#handoff')).split('\n').map((line) => envelope.open(envelope.wrap(JSON.parse(line).payload, { root: JSON.parse(line).root, subject: '0'.repeat(128) }), 'delegation').body.aud), AUDS)
    // The request's key again, with its audiences typed in another order, spaced as a person might: the answer is
    // in the order typed.
    await t.page.fill('#agent', 'drive')
    await t.page.fill('#subject', SUBJECT)
    await t.page.fill('#aud', ` ${AUDS[1]}   ${AUDS[0]} `)
    await t.page.click('#review')
    await t.page.waitForSelector('#review-panel:not([hidden])')
    await t.page.click('#sign')
    assert.deepEqual((await answered('S-3')).map((h) => envelope.open(envelope.wrap(h.payload, { root: h.root, subject: '0'.repeat(128) }), 'delegation').body.aud), [AUDS[1], AUDS[0]])
    assert.deepEqual(t.problems.filter((p) => !/status of (404|503)/.test(p)), [])
  } finally { await t.close() }
})

test('histories: two tabs, steps drawn at random, each judged by what the model states of every state', { timeout: 3_600_000 }, async () => {
  const t = await open({ init: HOLD_STORAGE })
  try {
    await createIdentity(t.page)
    // The second tab has the same passkey: its own virtual authenticator, given the first one's credential.
    const second = await t.tab(t.context)
    const cdp = await t.context.newCDPSession(second)
    await cdp.send('WebAuthn.enable')
    const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } })
    const { credentials } = await t.cdp.send('WebAuthn.getCredentials', { authenticatorId: t.authenticatorId })
    await cdp.send('WebAuthn.addCredential', { authenticatorId, credential: credentials[0] })
    const pages = [t.page, second]
    const storage = async () => (await held(t.page, 'workers')) ?? { rev: 0, workers: [] }
    const listed = (page) => page.$$eval('#workers li', (lis) => lis.map((li) => {
      const [, agent, aud] = /^ (.*) at (\S+): /.exec(li.querySelector('label').textContent)
      return { agent, aud, subject: li.querySelector('code').textContent, ticked: li.querySelector('input').checked }
    }))
    // A step has ended when what it would show is shown, or an error is, or (pressed for a review since withdrawn,
    // which is silence) the review's panel is gone.
    const settled = (page, shown, panel = shown) => page.waitForFunction(([shown, panel]) => !document.getElementById(shown).hidden || document.getElementById('error').textContent !== '' || document.getElementById(panel).hidden, [shown, panel])
    let signed = 0
    // Under mutation testing and the twins a test has 60 s whatever count FC_RUNS sets: histories drawn after 30 s
    // are not run.
    const stop = performance.now() + 30_000

    await fc.assert(fc.asyncProperty(commands, fc.tuple(fc.boolean(), fc.boolean()), async (history, deaf) => {
      if (FAIL_FAST && performance.now() > stop) return
      // Each history starts from nothing remembered, both tabs loaded afresh, each hearing or deaf as drawn.
      await change(t.page, 'workers', null)
      for (const page of pages) { await page.reload(); await page.waitForSelector('#authorise:not([hidden])') }
      const tabs = pages.map((page, n) => ({ page, deaf: deaf[n], current: true, review: null }))
      for (const tab of tabs) if (tab.deaf) await tab.page.evaluate(() => { globalThis.holdStorage = true })
      let commits = 0
      const say = (i, c, what) => `step ${i} ${JSON.stringify(c)}: ${what}`
      for (const [i, c] of history.entries()) {
        const tab = tabs[c.tab]
        const { page } = tab
        // An error left by an earlier step is not this step's.
        await page.evaluate(() => { document.getElementById('error').textContent = '' })
        const before = await storage()
        // What storage must hold after the step: as it was, unless the step says otherwise.
        let expected = before.workers
        let committed = false
        // A review this tab made while up to date, nothing committed and no notice heard since, is honoured.
        const due = (r) => r.current && r.commits === commits && !r.told
        if (c.do === 'review') {
          const w = { agent: HISTORY_AGENTS[c.agent], aud: HISTORY_AUDS[c.aud], subject: workerPub(c.key) }
          await authorise(page, { ...w, scopes: 'post' })
          await page.waitForFunction(() => !document.getElementById('review-panel').hidden || document.getElementById('error').textContent !== '')
          const shown = !(await page.isHidden('#review-panel'))
          tab.review = shown ? { kind: 'worker', w, commits, current: tab.current, told: false, retires: await page.textContent('#show-retires') } : null
          assert.equal(shown, true, say(i, c, `a review is shown (${await page.textContent('#error')})`))
        } else if (c.do === 'sign' && tab.review?.kind === 'worker') {
          const r = tab.review
          // A review withdrawn by a notice has no button to press: that is a refusal, and judged as one.
          const open = !(await page.isHidden('#review-panel'))
          if (open) { await page.click('#sign'); await settled(page, 'handoff', 'review-panel') }
          const handed = open && !(await page.isHidden('#handoff'))
          if (handed) {
            assert.ok(r.current && r.commits === commits, say(i, c, 'handed over though a change was committed since the state it was reviewed against (ReviewedStateIsCurrent)'))
            const retired = before.workers.filter((x) => x.agent === r.w.agent && x.subject !== r.w.subject).map((x) => x.subject)
            for (const k of [1, 2].map(workerPub)) assert.equal(r.retires.includes(k), retired.includes(k), say(i, c, `the review said what it retires (ShownIsSaved): ${r.retires}`))
            expected = [...before.workers.filter((x) => !(x.agent === r.w.agent && (x.subject !== r.w.subject || x.aud === r.w.aud))), r.w]
            committed = true
            tab.current = true
            signed++
          } else {
            assert.equal(due(r), false, say(i, c, `a review that nothing made stale was refused: ${await page.textContent('#error')}`))
            tab.review = null
            if (open) tab.current = true // pressed, it read storage to find the change
          }
        } else if (c.do === 'forget') {
          const rows = await listed(page)
          if (rows.length > 0) {
            const row = rows[c.n % rows.length]
            await page.locator('#workers button').nth(c.n % rows.length).click()
            // The page lists what storage holds once the change is made: the row is no longer listed.
            await page.waitForFunction((gone) => ![...document.querySelectorAll('#workers code')].some((c) => c.textContent === gone[2] && c.closest('li').querySelector('label').textContent.startsWith(` ${gone[0]} at ${gone[1]}: `)) || document.getElementById('error').textContent !== '', [row.agent, row.aud, row.subject])
            expected = before.workers.filter((x) => rowOf(x) !== rowOf(row))
            committed = true
            tab.review = null
            tab.current = true
          }
        } else if (c.do === 'renew' && !(await page.isHidden('#renew'))) {
          const rows = (await listed(page)).filter((x) => x.ticked)
          await page.click('#renew-review')
          await page.waitForFunction(() => !document.getElementById('renew-panel').hidden || document.getElementById('error').textContent !== '')
          const shown = !(await page.isHidden('#renew-panel'))
          tab.review = shown ? { kind: 'renew', rows, commits, current: tab.current, told: false } : null
          if (rows.length > 0) assert.equal(shown, true, say(i, c, `a renewal is shown (${await page.textContent('#error')})`))
        } else if (c.do === 'renew-sign' && tab.review?.kind === 'renew') {
          const r = tab.review
          const open = !(await page.isHidden('#renew-panel'))
          if (open) { await page.click('#renew-sign'); await settled(page, 'renew-handoffs', 'renew-panel') }
          const handed = open && !(await page.isHidden('#renew-handoffs'))
          if (handed) {
            assert.ok(r.current && r.commits === commits, say(i, c, 'renewed though a change was committed since the state it was reviewed against (ReviewedStateIsCurrent)'))
            assert.equal(await page.locator('#renew-handoffs textarea').count(), r.rows.length, say(i, c, 'one hand-off for each worker reviewed'))
            for (const x of r.rows) assert.ok(before.workers.some((y) => rowOf(y) === rowOf(x)), say(i, c, 'each worker renewed is stored'))
            tab.review = null
          } else {
            assert.equal(due(r), false, say(i, c, `a renewal that nothing made stale was refused: ${await page.textContent('#error')}`))
            tab.review = null
            if (open) tab.current = true
          }
        } else if (c.do === 'untick') {
          const boxes = page.locator('#workers input')
          const n = await boxes.count()
          if (n > 0) { await boxes.nth(c.n % n).click(); tab.review = null }
        } else if (c.do === 'reload') {
          await page.reload()
          await page.waitForSelector('#authorise:not([hidden])')
          Object.assign(tab, { deaf: false, current: true, review: null })
        } else if (c.do === 'deafen') {
          await page.evaluate(() => { globalThis.holdStorage = true })
          tab.deaf = true
        } else if (c.do === 'hear') {
          const late = await page.evaluate(() => { globalThis.holdStorage = false; const held = globalThis.heldStorage.splice(0); for (const f of held) f(); return held.length })
          tab.deaf = false
          if (late > 0 && tab.review !== null) tab.review.told = true
        }

        const after = await storage()
        assert.deepEqual(after.workers.map(rowOf), expected.map(rowOf), say(i, c, 'storage holds exactly this step\'s change (NoLostUpdate, NoResurrection)'))
        assert.equal(after.rev, before.rev + (committed ? 1 : 0), say(i, c, 'the count is one more with a change, and only then'))
        for (const x of after.workers) assert.equal(after.workers.filter((y) => y.agent === x.agent && y.subject !== x.subject).length, 0, say(i, c, 'one key for each agent (OneKeyPerAgent)'))
        if (c.do === 'sign' && committed) {
          assert.ok(after.workers.some((x) => rowOf(x) === rowOf(tab.review.w)), say(i, c, 'handed over with its row stored (SavedBeforeHandover)'))
          tab.review = null
        }
        if (committed) {
          commits++
          // Every other tab is sent a notice: one that hears is told, and what it had open is withdrawn.
          for (const other of tabs) if (other !== tab) { if (other.deaf) other.current = false; else if (other.review !== null) other.review.told = true }
        }
        // A tab that hears lists what storage holds (ViewHonest); so does one that has just read it.
        for (const x of tabs) {
          if (!x.deaf || x.current) {
            const want = after.workers.map(rowOf)
            await x.page.waitForFunction((want) => JSON.stringify([...document.querySelectorAll('#workers li')].map((li) => { const m = /^ (.*) at (\S+): /.exec(li.querySelector('label').textContent); return JSON.stringify([m[1], m[2], li.querySelector('code').textContent]) })) === JSON.stringify(want), want)
              .catch(() => assert.fail(say(i, c, `tab ${tabs.indexOf(x)} lists what storage holds (ViewHonest)`)))
            if (!x.deaf) x.current = true
          }
        }
      }
    }), { numRuns: runs(10), endOnFailure: true, ...(process.env.FC_SEED === undefined ? {} : { seed: Number(process.env.FC_SEED) }) })
    assert.ok(signed > 0, 'some worker was saved: the histories reach the page\'s changes')
    assert.deepEqual(t.problems, [])
  } finally {
    await t.close()
  }
})
