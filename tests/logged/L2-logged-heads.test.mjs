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

function setup ({ headInterval = 0 } = {}) {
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
  const svc = witnessService({ witness: w, holdings: memoryHoldings(), log: live, clock, headInterval })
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
  // Consistency: none given, one given that is wrong, a last ahead of it (going back), and a last of another tree.
  const last = verifyLoggedHead(r, s.ctx()).checkpoint
  assert.equal(verifyLoggedHead(r2, s.ctx({ last })).reason, 'consistency', 'no proof given')
  const since = (await s.get(`${HEAD}?since=${last.size}`)).body
  assert.equal(verifyLoggedHead(since, s.ctx({ last })).ok, true)
  assert.equal(verifyLoggedHead({ ...since, consistency: ['0'.repeat(64)] }, s.ctx({ last })).reason, 'consistency')
  const ahead = verifyLoggedHead(since, s.ctx({ last })).checkpoint
  assert.equal(verifyLoggedHead(r, s.ctx({ last: ahead })).reason, 'consistency', 'going back')
  assert.equal(verifyLoggedHead(since, s.ctx({ last: { size: last.size, root: 'f'.repeat(64) } })).reason, 'consistency', 'another tree')
})

test('configuration is checked: a verifier, a log with at least one cosigner, a window, and last as a checkpoint', async () => {
  const s = setup()
  await s.submit('root', rootText('a'))
  const r = (await s.get(HEAD)).body
  const c = s.ctx()
  for (const [name, bad] of [
    ['no verifier', { ...c, verifier: undefined }],
    ['no log', { ...c, log: undefined }],
    ['no cosigner needed', { ...c, log: { ...c.log, quorum: 0 } }],
    ['a window not of seconds', { ...c, maxCosignAge: 1.5 }],
    ['a window negative', { ...c, maxCosignAge: -1 }],
    ['last not a checkpoint', { ...c, last: { size: 1 } }],
    ['last of no size', { ...c, last: { size: -1, root: '0'.repeat(64) } }],
    ['not an object', null],
  ]) assert.throws(() => verifyLoggedHead(r, bad), TypeError, name)
  assert.throws(() => verifyLoggedHead(null, c), TypeError)
})
