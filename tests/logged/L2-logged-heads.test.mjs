// W2: a head served with its place in the witness's transparency log, cosigned by an outside witness, and checked by
// the reader (verifyLoggedHead) in the order the WitnessCosign model was checked in: the head, the checkpoint and
// its cosigners, the cosignatures' age, the head's inclusion, and consistency with the largest checkpoint the reader
// accepted before. The service serves no head the log has not published, and none if its log has gone back or forked.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { verifier as verifierModule, logged as loggedModule } from '../impl.mjs'
import { witnessService, memoryHoldings } from '../witness/impl.mjs'
import { testLog } from '../../testing/index.js'
import { w, IDENTITY, BASE, M2, signed, rootText, CONFIG } from '../witness/fixtures.mjs'

const { verifyLoggedHead } = loggedModule
const WINDOW_S = 600
const HEAD = `/v1/identities/${IDENTITY}/head`

// The root (hex) of the tree of these entries, as a log with them publishes it.
async function rootOf (entries) {
  const l = testLog()
  for (const t of entries) await l.append(t)
  return Buffer.from((await l.checkpoint()).split('\n')[2], 'base64').toString('hex')
}

function setup ({ headInterval = 0, maxHeadAge = 3600, holdings = (h) => h } = {}) {
  let now = BASE
  const clock = () => now
  let log = testLog({ clock })
  // The log the service is given, which a test may replace beneath it (its store lost, or another tree).
  const live = {
    append: (t) => log.append(t),
    checkpoint: () => log.checkpoint(),
    inclusionProof: (i, n) => log.inclusionProof(i, n),
    consistencyProof: (a, b) => log.consistencyProof(a, b),
  }
  const svc = witnessService({ witness: w, holdings: holdings(memoryHoldings()), log: live, clock, headInterval, maxHeadAge })
  const get = async (path) => {
    const res = await svc.handle(new Request('https://witness.example' + path))
    return { status: res.status, body: await res.json() }
  }
  const submit = (type, text) => svc.handle(new Request('https://witness.example/v1/records', { method: 'POST', body: JSON.stringify({ identity: IDENTITY, type, text }) }))
  const v = verifierModule.verifier({ rpId: CONFIG.rpId, origin: CONFIG.origin, audience: 'https://app.example', witnessKeys: CONFIG.witnessKeys,
    skew: 60, maxLifetime: CONFIG.maxLifetime, maxStaleness: 86_400, maxClaimAge: 300 })
  const ctx = (extra = {}) => ({ verifier: v, call: { now, scope: 'post', revoked: [] }, log: log.checkpoints, maxCosignAge: WINDOW_S, now, skew: 60, ...extra })
  return {
    get, submit, ctx, at: (t) => { now = t }, now: () => now,
    replace: (next) => { log = next(clock) },
    log: () => log,
  }
}

test('a head is served with its index, the published checkpoint and its inclusion proof; the reader accepts it, and keeps the checkpoint', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  const r = await s.get(HEAD)
  assert.equal(r.status, 200)
  assert.deepEqual(Object.keys(r.body), ['head', 'index', 'checkpoint', 'proof'])
  const ok = verifyLoggedHead(r.body, s.ctx())
  assert.equal(ok.ok, true, ok.reason)
  assert.equal(ok.identity, IDENTITY)
  assert.equal(ok.epoch, 1)
  assert.deepEqual({ ...ok.checkpoint }, { size: r.body.index + 1, root: ok.checkpoint.root })
  assert.match(ok.checkpoint.root, /^[0-9a-f]{64}$/)
})

test('?since: the proof that the checkpoint extends the one the reader holds; the reader then accepts it, and moves on', async () => {
  const s = setup({ headInterval: 60 })
  await s.submit('root', rootText('a'))
  const first = verifyLoggedHead((await s.get(HEAD)).body, s.ctx())
  await s.submit('membership', signed('membership', M2, 'a'))
  await s.submit('root', rootText('b'))
  await s.submit('membership', signed('membership', M2, 'b'))
  const r = await s.get(`${HEAD}?since=${first.checkpoint.size}`)
  assert.equal(r.status, 200)
  assert.equal(r.body.consistency.length > 0, true)
  const next = verifyLoggedHead(r.body, s.ctx({ last: first.checkpoint }))
  assert.equal(next.ok, true, next.reason)
  assert.equal(next.checkpoint.size > first.checkpoint.size, true)
  // The same checkpoint again (the head reused within headInterval, nothing logged since): no proof, and accepted.
  const same = await s.get(`${HEAD}?since=${next.checkpoint.size}`)
  assert.deepEqual(same.body.consistency, [])
  assert.equal(verifyLoggedHead(same.body, s.ctx({ last: next.checkpoint })).ok, true)
  // A since past the log: 409; not a size: 400.
  assert.deepEqual(await s.get(`${HEAD}?since=${next.checkpoint.size + 1}`), { status: 409, body: { ok: false, reason: 'since' } })
  for (const bad of ['-1', '01', 'x', '']) assert.deepEqual(await s.get(`${HEAD}?since=${bad}`), { status: 400, body: { ok: false, reason: 'since' } }, bad)
})

test('a head the log has not published in a checkpoint (its cosigner not answering) is not served: 503 unlogged', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  // The log takes entries, but publishes only the checkpoint it had before them.
  const before = await s.log().checkpoint()
  const inner = s.log()
  s.replace(() => ({ ...inner, checkpoint: async () => before }))
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'unlogged' } })
})

test('a head replaced for its age alone: the one served before stands in until the log publishes it, which is not re-signed meanwhile; after a change none stands in', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  const first = (await s.get(HEAD)).body
  assert.equal(verifyLoggedHead(first, s.ctx()).ok, true)
  // The cosigner stops answering: the log takes entries, and publishes the checkpoint it had.
  const inner = s.log()
  const frozen = await inner.checkpoint()
  s.replace(() => ({ ...inner, checkpoint: async () => frozen }))
  s.at(BASE + 10)
  const standIn = await s.get(HEAD)
  assert.equal(standIn.status, 200)
  assert.equal(standIn.body.head, first.head, 'the head served before, not the new one')
  assert.equal(verifyLoggedHead(standIn.body, s.ctx()).ok, true)
  const appended = inner.entries().length
  assert.equal(appended, first.index + 2, 'a new head was signed and appended')
  s.at(BASE + 20)
  assert.equal((await s.get(HEAD)).body.head, first.head)
  assert.equal(inner.entries().length, appended, 'and, unpublished, it is not re-signed for its age')
  // Published: the new head is served, and stands in from then on.
  s.replace(() => inner)
  const next = await s.get(HEAD)
  assert.equal(next.status, 200)
  assert.notEqual(next.body.head, first.head)
  assert.ok(next.body.index >= appended - 1, 'a head signed since')
  assert.equal(verifyLoggedHead(next.body, s.ctx()).ok, true)
  // A change: what was served no longer says what is held, so nothing stands in for the head that does.
  const frozen2 = await inner.checkpoint()
  s.replace(() => ({ ...inner, checkpoint: async () => frozen2 }))
  assert.equal((await s.submit('membership', signed('membership', M2, 'a'))).status, 200)
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'unlogged' } })
  s.replace(() => inner)
  const changed = await s.get(HEAD)
  assert.equal(changed.status, 200)
  assert.equal(verifyLoggedHead(changed.body, s.ctx()).ok, true)
})

test('a log that cannot be read, or publishes what is not a checkpoint, serves no head: 503 log', async () => {
  const LOG = { status: 503, body: { ok: false, reason: 'log' } }
  const fresh = async (checkpoint) => {
    const s = setup()
    await s.submit('root', rootText('a'))
    const inner = s.log()
    s.replace(() => ({ ...inner, checkpoint: () => checkpoint(inner) }))
    return s
  }
  assert.deepEqual(await (await fresh(async () => { throw new Error('down') })).get(HEAD), LOG, 'unreadable')
  // A size not in the C2SP form (a leading zero, a trailing space, no digits), or a root of no 32 bytes or not base64;
  // asked first, and asked after a head was served.
  const edits = [[(n) => `0${n}`, (r) => r], [(n) => `${n} `, (r) => r], [() => 'x', (r) => r], [(n) => n, () => 'AAAA'], [(n) => n, () => '!'.repeat(44)]]
  for (const [i, [size, root]] of edits.entries()) {
    const bad = async (inner) => { const [o, n, r, ...rest] = (await inner.checkpoint()).split('\n'); return [o, size(n), root(r), ...rest].join('\n') }
    assert.deepEqual(await (await fresh(bad)).get(HEAD), LOG, `first, ${i}`)
    let broken = false
    const s = await fresh(async (inner) => broken ? bad(inner) : inner.checkpoint())
    assert.equal((await s.get(HEAD)).status, 200)
    broken = true
    s.at(BASE + 1)
    assert.deepEqual(await s.get(HEAD), LOG, `after, ${i}`)
  }
  // A size of two digits and more is one; so is a since of two digits.
  const s = setup()
  await s.submit('root', rootText('a'))
  for (let i = 0; i < 10; i++) await s.log().append('other ' + i)
  const r = await s.get(`${HEAD}?since=10`)
  assert.equal(r.status, 200)
  assert.equal(verifyLoggedHead(r.body, s.ctx({ last: { size: 10, root: await rootOf(s.log().entries().slice(0, 10)) } })).ok, true)
})

// (Writes that change the entry are counted: the service's commit puts back the entry it was given, unchanged.)
test('a read that brings nothing new writes nothing; one that does keeps the larger checkpoint, so a log taken back part way is caught', async () => {
  let writes = 0
  const s = setup({ headInterval: 60, holdings: (h) => ({ ...h, update: (id, fn) => h.update(id, async (e) => { const r = await fn(e); if (r.entry !== undefined && r.entry !== e) writes++; return r }) }) })
  await s.submit('root', rootText('a'))
  assert.equal((await s.get(HEAD)).status, 200)
  const before = writes
  assert.equal((await s.get(HEAD)).status, 200)
  assert.equal(writes, before, 'the same head at the same checkpoint')
  // The log grows (other identities' entries): the same head, at the larger checkpoint, which is kept.
  const inner = s.log()
  const small = inner.entries().length
  for (let i = 0; i < 4; i++) await inner.append('other ' + i)
  assert.equal((await s.get(HEAD)).status, 200)
  assert.equal(writes, before + 1)
  // The log now publishes a checkpoint between the two (its store restored from a copy): behind what was served.
  s.replace((clock) => { const l = testLog({ clock }); for (const t of inner.entries().slice(0, small + 2)) l.append(t); return l })
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'log-behind' } })
})

test('a head replaced between its signing and its serving (another request\'s) is not served for it, nor kept as served: 503 unlogged', async () => {
  let moved = false
  let gone = false
  const s = setup({ holdings: (h) => ({ ...h, get: async (id) => { const e = await h.get(id); return gone ? { ...e, head: undefined } : moved && e?.head ? { ...e, head: { ...e.head, text: 'another' } } : e } }) })
  await s.submit('root', rootText('a'))
  assert.equal((await s.get(HEAD)).status, 200)
  moved = true
  s.at(BASE + 1)
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'unlogged' } })
  // Or removed by a change, with none signed since.
  gone = true
  s.at(BASE + 2)
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'unlogged' } })
  // A change lands while a head is being served: the entry it writes to holds no head then, and nothing is kept as served.
  let store
  // (The service reads the entry, then writes what it served: the write after that read is shown the entry with no
  // head, as a change would leave it; the head is put back, so the next read is of the same head and checkpoint.)
  let armed = false
  let races = 1
  const t = setup({ headInterval: 60, holdings: (h) => { store = h; return { ...h, get: async (id) => { armed = true; return h.get(id) }, update: (id, fn) => h.update(id, async (e) => { const raced = armed && races > 0 && e?.head !== undefined; if (raced) races--; armed = false; if (!raced) return fn(e); const r = await fn({ ...e, head: undefined }); return r.entry === undefined ? r : { ...r, entry: { ...r.entry, head: e.head } } }) } } })
  await t.submit('root', rootText('a'))
  assert.equal((await t.get(HEAD)).status, 200)
  assert.equal((await store.get(IDENTITY)).served, undefined)
  // The next read, at the same checkpoint, serves the head and keeps it as served.
  assert.equal((await t.get(HEAD)).status, 200)
  assert.equal(typeof (await store.get(IDENTITY)).served?.text, 'string')
})

test('a log that goes back, or forks, from what was served for the identity serves it no head, and says which', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  await s.submit('membership', signed('membership', M2, 'a'))
  await s.submit('root', rootText('b'))
  await s.submit('membership', signed('membership', M2, 'b')) // anchored: the log holds the anchor, then the head
  assert.equal((await s.get(HEAD)).status, 200)
  assert.equal(s.log().entries().length, 2)
  // Its store lost: the same key, a new, shorter tree.
  s.replace((clock) => testLog({ clock }))
  s.at(BASE + 2)
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'log-behind' } })
  // A new tree grown past the old size, under the same key: not an extension of what was served.
  s.replace((clock) => testLog({ clock }))
  for (let i = 0; i < 8; i++) await s.log().append('other ' + i)
  s.at(BASE + 3)
  assert.deepEqual(await s.get(HEAD), { status: 503, body: { ok: false, reason: 'log-forked' } })
})

test('the reader refuses: a head that does not verify, a checkpoint not cosigned, cosignatures older than the window, a head not included, and a checkpoint not extending the last', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  const r = (await s.get(HEAD)).body
  const ok = verifyLoggedHead(r, s.ctx())
  assert.equal(ok.ok, true)
  // The head's own refusal comes first, as verifyHead gives it.
  assert.equal(verifyLoggedHead({ ...r, head: 'x' }, s.ctx()).ok, false)
  assert.equal(verifyLoggedHead({ ...r, head: 'x' }, s.ctx()).reason, s.ctx().verifier.verifyHead('x', s.ctx().call).reason)
  // A checkpoint of another log, or with its cosignature taken off.
  const other = testLog({ seed: 'another', clock: s.now })
  await other.append(r.head)
  assert.equal(verifyLoggedHead({ ...r, index: 0, checkpoint: await other.checkpoint() }, s.ctx()).reason, 'checkpoint')
  const lines = r.checkpoint.split('\n')
  assert.equal(verifyLoggedHead({ ...r, checkpoint: lines.slice(0, -2).join('\n') + '\n' }, s.ctx()).reason, 'checkpoint')
  // Cosigned at BASE: accepted to the window's end, refused a second after.
  s.at(BASE + WINDOW_S)
  assert.equal(verifyLoggedHead(r, s.ctx()).ok, true, 'at the window')
  s.at(BASE + WINDOW_S + 1)
  assert.equal(verifyLoggedHead(r, s.ctx()).reason, 'cosigned-stale')
  s.at(BASE)
  // Not included: another index, another proof, a proof that is not hashes, too long a proof.
  await s.submit('membership', signed('membership', M2, 'a'))
  s.at(BASE + 1)
  const r2 = (await s.get(HEAD)).body
  assert.equal(verifyLoggedHead(r2, s.ctx()).ok, true)
  assert.equal(verifyLoggedHead({ ...r2, index: r2.index - 1 }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: ['0'.repeat(64), ...r2.proof.slice(1)] }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: [] }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: ['zz'] }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: 'x' }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: Array(65).fill('0'.repeat(64)) }, s.ctx()).reason, 'inclusion')
  // The right hashes, but not as lowercase hex (a lax decoder reads 'W' as 0), or not in an array, are no proof.
  const disguise = (h) => h.replace(/[0-9]/, (d) => String.fromCharCode(87 + Number(d)))
  assert.equal(verifyLoggedHead({ ...r2, proof: [disguise(r2.proof[0]), ...r2.proof.slice(1)] }, s.ctx()).reason, 'inclusion')
  assert.equal(verifyLoggedHead({ ...r2, proof: { ...r2.proof, length: r2.proof.length } }, s.ctx()).reason, 'inclusion')
  // A proof's length must be an array's: a proxy's that says -1 or '0' is no proof, even of a one-entry tree, whose
  // proof is empty.
  assert.deepEqual(r.proof, [])
  const lying = (length) => new Proxy([], { get: (t, k, rcv) => k === 'length' ? length : Reflect.get(t, k, rcv) })
  for (const n of [-1, '0']) assert.equal(verifyLoggedHead({ ...r, proof: lying(n) }, s.ctx()).reason, 'inclusion', String(n))
  // At most 64 hashes are read: of 64, the first is; of 65, none.
  const reads = (n) => {
    let read = 0
    const p = new Proxy(Array(n).fill('0'.repeat(64)), { get: (t, k, rcv) => { if (k === '0') read++; return Reflect.get(t, k, rcv) } })
    assert.equal(verifyLoggedHead({ ...r2, proof: p }, s.ctx()).reason, 'inclusion')
    return read
  }
  assert.deepEqual([reads(64), reads(65)], [1, 0])
  // Consistency: none given, one given that is wrong, a last ahead of it (going back), and a last of another tree.
  const last = verifyLoggedHead(r, s.ctx()).checkpoint
  assert.equal(verifyLoggedHead(r2, s.ctx({ last })).reason, 'consistency', 'no proof given')
  const since = (await s.get(`${HEAD}?since=${last.size}`)).body
  assert.equal(verifyLoggedHead(since, s.ctx({ last })).ok, true)
  assert.equal(verifyLoggedHead({ ...since, consistency: ['0'.repeat(64)] }, s.ctx({ last })).reason, 'consistency')
  assert.equal(verifyLoggedHead({ ...since, consistency: [disguise(since.consistency[0]), ...since.consistency.slice(1)] }, s.ctx({ last })).reason, 'consistency')
  // The checkpoint the reader holds, given again with no proof: an empty one proves it.
  assert.equal(verifyLoggedHead(r2, s.ctx({ last: verifyLoggedHead(r2, s.ctx()).checkpoint })).ok, true)
  const ahead = verifyLoggedHead(since, s.ctx({ last })).checkpoint
  assert.equal(verifyLoggedHead(r, s.ctx({ last: ahead })).reason, 'consistency', 'going back')
  assert.equal(verifyLoggedHead(since, s.ctx({ last: { size: last.size, root: 'f'.repeat(64) } })).reason, 'consistency', 'another tree')
})

test('configuration is checked: a verifier, a log with at least one cosigner, a window, and last as a checkpoint', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  const r = (await s.get(HEAD)).body
  const c = s.ctx()
  const VERIFIER = 'context must hold a verifier'
  const LOG = 'context must hold the log configuration'
  const WINDOW = 'maxCosignAge must be a non-negative integer of seconds'
  const LAST = 'last must be { size, root } of a checkpoint accepted before'
  for (const [name, bad, message] of [
    ['no verifier', { ...c, verifier: undefined }, VERIFIER],
    ['a verifier with no verifyHead', { ...c, verifier: {} }, VERIFIER],
    ['no log', { ...c, log: undefined }, LOG],
    ['a log that is no object', { ...c, log: 'log.test/muid' }, LOG],
    ['a log that is null', { ...c, log: null }, LOG],
    ['no cosigner needed', { ...c, log: { ...c.log, quorum: 0 } }, 'a logged head needs at least one cosigner: the witness alone proves nothing here'],
    ['a window not of seconds', { ...c, maxCosignAge: 1.5 }, WINDOW],
    ['a window negative', { ...c, maxCosignAge: -1 }, WINDOW],
    ['last not a checkpoint', { ...c, last: { size: 1 } }, LAST],
    ['last of no size', { ...c, last: { size: -1, root: '0'.repeat(64) } }, LAST],
    ['last of a root with more before it', { ...c, last: { size: 1, root: 'x' + '0'.repeat(64) } }, LAST],
    ['last of a root with more after it', { ...c, last: { size: 1, root: '0'.repeat(64) + 'x' } }, LAST],
    ['not an object', null, 'context must be an object'],
    ['a primitive', 'context', 'context must be an object'],
  ]) assert.throws(() => verifyLoggedHead(r, bad), { name: 'TypeError', message }, name)
  // A malformed log configuration is refused before anything is read, a head that does not verify included.
  assert.throws(() => verifyLoggedHead({ ...r, head: 'x' }, { ...c, log: { ...c.log, log: 'not a key' } }), TypeError)
  for (const given of [null, 'x', undefined]) assert.throws(() => verifyLoggedHead(given, c), { name: 'TypeError', message: 'given must be an object' }, String(given))
})

// A log that publishes, at each moment, the checkpoint it held `delay` seconds before (cosigning that takes so long).
function slow (s, inner, delay) {
  const held = []
  return {
    ...inner,
    append: async (t) => { const i = await inner.append(t); held.push([s.now(), await inner.checkpoint()]); return i },
    checkpoint: async () => held.findLast(([at]) => at <= s.now() - delay)?.[1] ?? held[0][1],
  }
}

test('a log slower to publish than headInterval: each head is shown before it is replaced, so the head shown moves on, never older than its publishing and an interval', async () => {
  const s = setup({ headInterval: 5 })
  const inner = s.log()
  s.replace(() => slow(s, inner, 6))
  await s.submit('root', rootText('a'))
  const shown = new Set()
  for (let t = 0; t <= 60; t += 2) {
    s.at(BASE + t)
    const r = await s.get(HEAD)
    assert.equal(r.status, 200, `at ${t}`)
    const v = verifyLoggedHead(r.body, s.ctx())
    assert.equal(v.ok, true)
    assert.ok(s.now() - v.at <= 6 + 5 + 2 + 6, `at ${t}: a head ${s.now() - v.at} s old`)
    shown.add(r.body.index)
  }
  assert.ok(shown.size >= 5, `heads shown: ${[...shown]}`)
})

test('no head is served at maxHeadAge old: one standing in after an idle spell, or published and not yet shown, is shown just under it and not at it', async () => {
  const UNLOGGED = { status: 503, body: { ok: false, reason: 'unlogged' } }
  // Standing in: shown at maxHeadAge - 1, and at maxHeadAge 503 unlogged until the head that replaced it is published.
  {
    const s = setup({ headInterval: 5, maxHeadAge: 100 })
    await s.submit('root', rootText('a'))
    const first = (await s.get(HEAD)).body
    const inner = s.log()
    const frozen = await inner.checkpoint()
    s.replace(() => ({ ...inner, checkpoint: async () => frozen }))
    s.at(BASE + 99)
    assert.equal((await s.get(HEAD)).body.head, first.head, 'standing in at 99 s')
    s.at(BASE + 100)
    assert.deepEqual(await s.get(HEAD), UNLOGGED, 'not at 100 s')
    // The cosigner down past maxHeadAge: the unpublished head is still not re-signed, a newer one no reader is shown.
    const appended = inner.entries().length
    s.at(BASE + 99 + 250)
    assert.deepEqual(await s.get(HEAD), UNLOGGED)
    assert.equal(inner.entries().length, appended, 'nothing signed while the log publishes nothing')
    // The clock is set back here only for the test, so the head signed at 99 s is still young enough to be shown.
    s.at(BASE + 100)
    s.replace(() => inner)
    const next = await s.get(HEAD)
    assert.equal(next.status, 200)
    assert.equal(verifyLoggedHead(next.body, s.ctx()).at, BASE + 99, 'the head signed when the first was replaced')
  }
  // Published and not yet shown: reused, and shown, at maxHeadAge - 1; at maxHeadAge replaced by a fresh one.
  for (const [wait, signedAt] of [[99, BASE + 10], [100, BASE + 110]]) {
    const s = setup({ headInterval: 5, maxHeadAge: 100 })
    await s.submit('root', rootText('a'))
    await s.get(HEAD)
    const inner = s.log()
    const frozen = await inner.checkpoint()
    s.replace(() => ({ ...inner, checkpoint: async () => frozen }))
    s.at(BASE + 10)
    await s.get(HEAD) // signs the next head, unpublished
    s.replace(() => inner)
    s.at(BASE + 10 + wait)
    const r = await s.get(HEAD)
    assert.equal(r.status, 200)
    assert.equal(verifyLoggedHead(r.body, s.ctx()).at, signedAt, `after ${wait} s`)
  }
  // A head kept as served by an earlier version, with no time, is not shown.
  const s = setup({ headInterval: 5, holdings: (h) => ({ ...h, update: (id, fn) => h.update(id, async (e) => { const r = await fn(e); if (r.entry?.served !== undefined) { const { at: _, ...rest } = r.entry.served; r.entry = { ...r.entry, served: rest } } return r }) }) })
  await s.submit('root', rootText('a'))
  assert.equal((await s.get(HEAD)).status, 200)
  const inner = s.log()
  const frozen = await inner.checkpoint()
  s.replace(() => ({ ...inner, checkpoint: async () => frozen }))
  s.at(BASE + 10)
  assert.deepEqual(await s.get(HEAD), UNLOGGED)
})

test('with a log that publishes checkpoints, maxHeadAge is required, a whole number of seconds above headInterval; given without one, it is checked too', () => {
  const log = testLog()
  const ok = { witness: w, holdings: memoryHoldings(), log, clock: () => BASE, headInterval: 5, maxHeadAge: 6 }
  const message = 'with a log that publishes checkpoints, maxHeadAge must be a whole number of seconds above headInterval'
  assert.doesNotThrow(() => witnessService(ok))
  for (const maxHeadAge of [undefined, 5, 4, 5.5, -1, '60', null]) {
    assert.throws(() => witnessService({ ...ok, maxHeadAge }), { name: 'TypeError', message }, String(maxHeadAge))
  }
  const plain = { ...ok, log: { append: async () => 0 } }
  assert.doesNotThrow(() => witnessService({ ...plain, maxHeadAge: undefined }))
  assert.doesNotThrow(() => witnessService(plain))
  for (const maxHeadAge of [5, 5.5, null]) assert.throws(() => witnessService({ ...plain, maxHeadAge }), { name: 'TypeError', message }, String(maxHeadAge))
})
