// The id page's records, in Node: what it builds verifies under the core, and what the core would refuse it refuses
// first, with a reason it can show.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { p256 } from '@noble/curves/nist.js'
import { ed25519 } from '@noble/curves/ed25519.js'
import fc from 'fast-check'
import { records } from './impl.mjs'
import { runs } from '../runs.mjs'
import * as wf from '../witness/fixtures.mjs'
import { root as rootModule, assertion as assertionModule, delegation as delegationModule, envelope } from '../impl.mjs'
import { challengeFor, authData, clientData, signOver, sha256 } from '../assertion/helpers.mjs'

const { opened, possessionId, firstRootIdentities } = records
const { rootRecord, challenge, assertion, delegation, handOff, b64u, fromB64u, MAX_LIFETIME, currentMembership, addRoot, rootSigned, changeToSign, storedWorkers, remember, retired, renewals, MAX_WORKERS, MAX_BATCH } = records
const hex = (b) => Buffer.from(b).toString('hex')
const RP_ID = 'localhost'
const ORIGIN = 'http://localhost:8080'
const SECRET = Uint8Array.from(sha256('id page test passkey'))
const POINT = p256.getPublicKey(SECRET, false)
const SPKI = Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), POINT])
const WORKER = Uint8Array.from({ length: 32 }, (_, i) => 9 + i)
const SUBJECT = hex(ed25519.getPublicKey(WORKER))
const NOW = 1_800_000_000

test('the root record from a passkey: the core reads it, and its identity', () => {
  const r = rootRecord(SPKI.buffer.slice(SPKI.byteOffset, SPKI.byteOffset + SPKI.length), -7, RP_ID)
  const c = rootModule.checkRoot(r.text, { rpId: RP_ID })
  assert.equal(c.ok, true)
  assert.equal(r.id, c.id)
  assert.equal(c.key, hex(POINT))
  assert.equal(r.identity, rootModule.identityOf(c.id))
  assert.deepEqual(Object.keys(r), ['text', 'id', 'identity'])
})

test('only ES256 on P-256 is accepted (I6)', () => {
  assert.throws(() => rootRecord(SPKI, -8, RP_ID), { message: 'the passkey must use ES256 (P-256)' })
  assert.throws(() => rootRecord(SPKI, -257, RP_ID), { message: 'the passkey must use ES256 (P-256)' })
  for (const bad of [SPKI.subarray(1), Buffer.concat([SPKI, Buffer.from([0])]), Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030108034200', 'hex'), POINT])]) {
    assert.throws(() => rootRecord(bad, -7, RP_ID), { message: 'the passkey did not give a P-256 public key' })
  }
  const offCurve = Buffer.from(SPKI)
  offCurve[90] ^= 1
  assert.throws(() => rootRecord(offCurve, -7, RP_ID), { message: "the passkey's key is not usable: key-point" })
})

test('base64url without padding, both ways, for every length up to 40 and every byte value', () => {
  for (let n = 0; n <= 40; n++) {
    const b = Uint8Array.from({ length: n }, (_, i) => (i * 97 + n) & 0xff)
    assert.equal(b64u(b), Buffer.from(b).toString('base64url'))
    assert.deepEqual(fromB64u(b64u(b)), b)
  }
  const all = Uint8Array.from({ length: 256 }, (_, i) => i)
  assert.deepEqual(fromB64u(b64u(all)), all)
})

test('the challenge is W1, as the core computes it', () => {
  const covers = ['a'.repeat(64), 'b'.repeat(64)]
  assert.equal(Buffer.from(challenge(covers)).toString('base64url'), challengeFor(covers))
  assert.equal(Buffer.from(challenge(['c'.repeat(64)])).toString('base64url'), challengeFor(['c'.repeat(64)]))
})

test("the assertion object from the passkey's buffers verifies under the core", () => {
  const record = 'a'.repeat(64)
  const ad = authData({ rpId: RP_ID, flags: 0x05 })
  const cdj = Buffer.from(clientData({ challenge: challengeFor([record]), origin: ORIGIN }))
  const sig = signOver(ad, cdj, SECRET)
  const toBuf = (b) => Uint8Array.from(b).buffer
  const a = assertion([record], { authenticatorData: toBuf(ad), clientDataJSON: toBuf(cdj), signature: toBuf(sig) })
  assert.deepEqual(Object.keys(a), ['covers', 'authenticator_data', 'client_data_json', 'signature'])
  assert.equal(a.client_data_json, cdj.toString('base64url'))
  assert.equal(a.signature, sig.toString('base64url'))
  assert.deepEqual({ ...assertionModule.checkRootAssertion(a, { record, rpId: RP_ID, origin: ORIGIN, key: hex(POINT) }) }, { ok: true })
  // Every byte value encodes as base64url without padding.
  const all = Uint8Array.from({ length: 256 }, (_, i) => i)
  assert.equal(assertion([record], { authenticatorData: all.buffer, clientDataJSON: all.buffer, signature: all.buffer }).signature, Buffer.from(all).toString('base64url'))
})

test('a delegation to a worker: signed by the passkey and the worker, the core accepts it', () => {
  const r = rootRecord(SPKI, -7, RP_ID)
  const d = delegation({ agent: 'worker', identity: r.identity, membership: r.identity, root: r.id, subject: SUBJECT, aud: 'https://app.example',
    scopes: ['read', 'post', 'read'], now: NOW, lifetime: 86_400 })
  assert.deepEqual(d.body, { agent: 'worker', identity: r.identity, membership: r.identity, root: r.id, subject: SUBJECT, aud: 'https://app.example',
    scopes: ['post', 'read'], nbf: NOW, exp: NOW + 86_400 })
  assert.equal(d.id, envelope.seal('delegation', d.body).id)
  const ad = authData({ rpId: RP_ID, flags: 0x05 })
  const cdj = Buffer.from(clientData({ challenge: challengeFor([d.id]), origin: ORIGIN }))
  const rootSig = assertion([d.id], { authenticatorData: ad, clientDataJSON: cdj, signature: signOver(ad, cdj, SECRET) })
  const h = JSON.parse(handOff(d.payload, rootSig))
  assert.deepEqual(h, { payload: d.payload, root: rootSig })
  const subject = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), WORKER))
  const text = envelope.wrap(h.payload, { root: h.root, subject })
  const c = delegationModule.checkDelegation(text, { rootKey: hex(POINT), rpId: RP_ID, origin: ORIGIN, now: NOW + 10, skew: 60, maxLifetime: MAX_LIFETIME })
  assert.equal(c.ok, true, JSON.stringify(c))
})

// A raw Ed25519 private seed and a valid compressed public point are both 32-byte strings.
// An accidental overlap cannot be recognised from the value pasted into a worker-key field.
test('a private seed can be a valid public-point encoding, so the field cannot detect every seed', () => {
  const seed = '1a' + '00'.repeat(31)
  assert.notEqual(hex(ed25519.getPublicKey(Buffer.from(seed, 'hex'))), seed, 'its derived public key differs')
  const r = rootRecord(SPKI, -7, RP_ID)
  const d = delegation({ agent: 'worker', identity: r.identity, membership: r.identity, root: r.id, subject: seed,
    aud: 'https://app.example', scopes: ['read'], now: NOW, lifetime: 3600 })
  assert.equal(d.body.subject, seed, 'the seed bytes happen to be a canonical prime-order public point')
})
test('what the core would refuse is refused first, with a reason to show', () => {
  const base = { agent: 'worker', identity: 'a'.repeat(64), membership: 'a'.repeat(64), root: 'b'.repeat(64), subject: SUBJECT, aud: 'https://app.example',
    scopes: ['post'], now: NOW, lifetime: 3600 }
  const refusals = [
    [{ subject: 'x' }, "the worker's key must be an Ed25519 public key, 64 hex digits: 1 was given"],
    [{ subject: SUBJECT.toUpperCase() }, "the worker's key must be an Ed25519 public key, 64 hex digits"],
    [{ subject: 'x' + SUBJECT.slice(1) }, "the worker's key must be an Ed25519 public key, 64 hex digits"],
    [{ subject: SUBJECT.slice(1) }, "the worker's key must be an Ed25519 public key, 64 hex digits: 63 were given"],
    [{ subject: SUBJECT + '0' }, "the worker's key must be an Ed25519 public key, 64 hex digits: 65 were given"],
    [{ subject: 1 }, "the worker's key must be an Ed25519 public key, 64 hex digits"],
    [{ subject: '0'.repeat(63) + '2' }, "the worker's key must be an Ed25519 public key, 64 hex digits"],
    [{ agent: '' }, "the agent's name must be a lower-case name, such as forecaster"],
    [{ agent: 'Forecaster' }, "the agent's name must be a lower-case name, such as forecaster"],
    [{ agent: 'my agent' }, "the agent's name must be a lower-case name, such as forecaster"],
    [{ agent: 'a'.repeat(65) }, "the agent's name must be a lower-case name, such as forecaster"],
    [{ agent: undefined }, "the agent's name must be a lower-case name, such as forecaster"],
    [{ aud: 'https://App.example' }, 'the audience must be an origin, such as https://app.example'],
    [{ aud: 'https://app.example/' }, 'the audience must be an origin, such as https://app.example'],
    [{ scopes: [] }, 'scopes must be 1 to 16 lower-case names'],
    [{ scopes: ['Post'] }, 'scopes must be 1 to 16 lower-case names'],
    [{ scopes: ['post', 1] }, 'scopes must be 1 to 16 lower-case names'],
    [{ scopes: [['post']] }, 'scopes must be 1 to 16 lower-case names'],
    [{ scopes: ['post!'] }, 'scopes must be 1 to 16 lower-case names'],
    [{ scopes: ['a'.repeat(65)] }, 'scopes must be 1 to 16 lower-case names'],
    [{ subject: 'x' + SUBJECT }, "the worker's key must be an Ed25519 public key, 64 hex digits: 65 were given"],
    [{ scopes: Array.from({ length: 17 }, (_, i) => `s${i}`) }, 'scopes must be 1 to 16 lower-case names'],
    [{ lifetime: 0 }, 'the lifetime must be 1 second to 180 days'],
    [{ lifetime: MAX_LIFETIME + 1 }, 'the lifetime must be 1 second to 180 days'],
    [{ lifetime: 1.5 }, 'the lifetime must be 1 second to 180 days'],
    // Found by review: SPEC §8 never grants attest this way.
    [{ scopes: ['post', 'attest'] }, 'the attest scope is not granted to a worker'],
  ]
  // each names the worker form's field it is about, which the page shows it under
  const field = (over) => ({ lifetime: 'days' })[Object.keys(over)[0]] ?? Object.keys(over)[0]
  for (const [over, message] of refusals) assert.throws(() => delegation({ ...base, ...over }), { message, field: field(over) }, JSON.stringify(over))
  for (const ok of [{ lifetime: 1 }, { lifetime: MAX_LIFETIME }, { scopes: Array.from({ length: 16 }, (_, i) => `s${String(i).padStart(2, '0')}`) }]) {
    assert.doesNotThrow(() => delegation({ ...base, ...ok }), JSON.stringify(ok).slice(0, 40))
  }
  assert.equal(MAX_LIFETIME, 15_552_000, 'decision 3 (2026-12-02): a named worker at most 180 days')
})

// Adding a root (R1): the change is built against the membership the witness's records give, by the core's own
// membershipState; the page shows what it adds (I4).
import { ed25519 as ed } from '@noble/curves/ed25519.js'
const W_SECRET = Uint8Array.from({ length: 32 }, (_, i) => 120 + i)
const W_KEY = hex(ed.getPublicKey(W_SECRET))
const KEYS = [{ key: W_KEY, nbf: 0, exp: 4_000_000_000 }]
const OTHER = Uint8Array.from(sha256('id page test second passkey'))
const OTHER_SPKI = Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), p256.getPublicKey(OTHER, false)])

test('the current membership, from what the witness holds', () => {
  const r = rootRecord(SPKI, -7, RP_ID)
  const records = { roots: [r.text], memberships: [], contests: [], freezes: [], anchors: [], settlements: [] }
  const s = currentMembership(records, { identity: r.identity, rpId: RP_ID, origin: ORIGIN, witnessKeys: KEYS })
  assert.deepEqual(s, { membership: r.identity, settled: r.identity, epoch: 1, roots: [r.id], authority: [r.id], pending: false, recovery: null, recovering: null })
  assert.throws(() => currentMembership({ roots: [] }, { identity: r.identity, rpId: RP_ID, origin: ORIGIN, witnessKeys: KEYS }),
    { message: 'the witness holds no record of this identity' })
  // A contested change ends the identity.
  const pending = wf.w.advance(wf.withM2(), wf.BASE).held
  const contested = wf.admitAll(pending, [['contest', wf.signed('contest', { identity: wf.IDENTITY, record: wf.mId(wf.M2) }, 'a')]])
  const dead = wf.w.advance(wf.w.advance(contested, wf.BASE + 1).held, wf.BASE + wf.WINDOW).held
  assert.throws(() => currentMembership(dead, wf.CTX), { message: 'this identity has ended' })
})

test('adding a root: the next epoch, its roots sorted, and what it adds; refusals with a reason', () => {
  const a = rootRecord(SPKI, -7, RP_ID)
  const b = rootRecord(OTHER_SPKI, -7, RP_ID)
  const state = { membership: a.identity, epoch: 1, roots: [a.id], authority: [a.id], pending: false }
  const c = addRoot({ identity: a.identity, state, root: b.text, rpId: RP_ID })
  assert.deepEqual(c.body, { identity: a.identity, prev: a.identity, epoch: 2, roots: [a.id, b.id].sort() })
  assert.equal(c.id, envelope.seal('membership', c.body).id)
  assert.equal(c.added, b.id)
  assert.throws(() => addRoot({ identity: a.identity, state, root: a.text, rpId: RP_ID }), { message: 'that passkey is already a root of this identity' })
  assert.throws(() => addRoot({ identity: a.identity, state, root: 'x', rpId: RP_ID }), { message: 'that is not a root record: envelope-encoding' })
  assert.throws(() => addRoot({ identity: a.identity, state: { ...state, pending: true }, root: b.text, rpId: RP_ID }),
    { message: 'a change is already pending: wait for it to settle' })
  const five = { ...state, roots: ['1', '2', '3', '4', '5'].map((x) => x.repeat(64)) }
  assert.throws(() => addRoot({ identity: a.identity, state: five, root: b.text, rpId: RP_ID }), { message: 'an identity has at most 5 roots' })
  assert.doesNotThrow(() => addRoot({ identity: a.identity, state: { ...state, roots: five.roots.slice(1) }, root: b.text, rpId: RP_ID }))
  // The new root sorts wherever its id falls: here before the existing one.
  const later = { ...state, roots: ['f'.repeat(64)] }
  assert.deepEqual(addRoot({ identity: a.identity, state: later, root: b.text, rpId: RP_ID }).body.roots, [b.id, 'f'.repeat(64)])
})

test('a root-signed record: the root and its assertion, as membership records carry them', () => {
  const a = rootRecord(SPKI, -7, RP_ID)
  const { payload, id } = envelope.seal('membership', { identity: a.identity, prev: a.identity, epoch: 2, roots: [a.id] })
  const sig = { covers: [id], authenticator_data: 'x', client_data_json: 'y', signature: 'z' }
  assert.deepEqual(JSON.parse(rootSigned(payload, a.id, sig)), { payload, sig: { root: a.id, assertion: sig } })
})

test('reading a change to co-sign: its body and id, or a reason', () => {
  const a = rootRecord(SPKI, -7, RP_ID)
  const body = { identity: a.identity, prev: a.identity, epoch: 2, roots: [a.id] }
  const { payload, id } = envelope.seal('membership', body)
  assert.deepEqual(changeToSign(payload), { body, id, payload })
  for (const bad of ['x', envelope.seal('freeze', { identity: a.identity, membership: a.identity }).payload, envelope.seal('membership', { ...body, roots: 'x' }).payload]) {
    assert.throws(() => changeToSign(bad), { message: 'that is not a membership change' })
  }
})

// A root's fingerprint, shown on both devices when one adds the other's root, for the user to compare (as Bluetooth
// pairing's numeric comparison and Signal's safety numbers): 96 bits of the root id, in six groups of four.
test('a root fingerprint: the first 24 hex digits of its id, in groups of four; anything else is refused', () => {
  const id = '0123456789abcdef'.repeat(4)
  assert.equal(records.fingerprint(id), '0123 4567 89ab cdef 0123 4567')
  for (const x of [undefined, '', id.slice(1), id.toUpperCase(), id + '0', 42, { toString: () => id }]) {
    assert.throws(() => records.fingerprint(x), { name: 'TypeError', message: 'a root id is 64 lowercase hex digits' })
  }
})

// What the page keeps in storage is read back as untrusted: a root of its form, its id taken from its own record.
test('a stored root: kept only if of its form, with its id from its own record; anything else is none', () => {
  const pub = p256.getPublicKey(p256.utils.randomSecretKey(), false)
  const spki = new Uint8Array([...Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), ...pub])
  const r = records.rootRecord(spki, -7, 'localhost')
  const kept = { ...r, credential: 'AAAA', joining: false, registered: true }
  assert.deepEqual(records.storedRoot(kept, 'localhost'), kept)
  assert.deepEqual(records.storedRoot({ ...kept, id: '0'.repeat(64) }, 'localhost'), kept, 'the id is its record\'s')
  const { joining, registered, ...bare } = kept
  assert.deepEqual(records.storedRoot(bare, 'localhost'), bare, 'joining and registered may be absent')
  for (const x of [null, 5, 'x', [], {}, { ...kept, text: 'x' }, { ...kept, text: 1 }, { ...kept, credential: 1 }, { ...kept, identity: 'x' },
    { ...kept, identity: { toString: () => kept.identity } }, Object.assign(() => {}, kept),
    { ...kept, joining: 'yes' }, { ...kept, registered: 1 }]) {
    assert.equal(records.storedRoot(x, 'localhost'), null, JSON.stringify(x))
  }
  assert.equal(records.storedRoot(kept, 'other.example'), null, 'a root of another rp ID')
})

// A co-signature kept to be sent again (an outbox, as for registration): only a joining root's own, adding it.
test('a kept co-signature: the identity of a change this root signed and that adds it; anything else is none', () => {
  const rpId = 'id.example'
  const b = rootModule.checkRoot(wf.rootText('b'), { rpId }).id
  const mine = wf.signed('membership', wf.M2, 'b')
  assert.equal(records.cosignedIdentity(mine, b), wf.IDENTITY)
  const M2a = wf.mBody(2, ['a'], wf.IDENTITY)
  for (const [text, why] of [[wf.signed('membership', wf.M2, 'a'), 'signed by another root'], [wf.signed('membership', M2a, 'b'), 'not adding it'],
    [wf.signed('contest', { identity: wf.IDENTITY, record: wf.mId(wf.M2) }, 'b'), 'not a membership change'], ['x', 'not an envelope'], [5, 'not text']]) {
    assert.equal(records.cosignedIdentity(text, b), undefined, why)
  }
  const kept = { text: wf.rootText('b'), identity: rootModule.identityOf(b), credential: 'AAAA', joining: true, registered: false }
  assert.deepEqual(records.storedRoot({ ...kept, cosigned: mine }, rpId), { ...kept, cosigned: mine, id: b })
  assert.deepEqual(records.storedRoot(kept, rpId), { ...kept, id: b })
  for (const x of [{ ...kept, cosigned: mine, joining: false }, { ...kept, cosigned: mine, joining: undefined },
    { ...kept, cosigned: wf.signed('membership', wf.M2, 'a') }, { ...kept, cosigned: 'x' }, { ...kept, cosigned: null }]) {
    assert.equal(records.storedRoot(x, rpId), null, JSON.stringify(x).slice(0, 80))
  }
})

// Decision 3's batched renewal: the page remembers each worker it authorised, reads them back as untrusted (anything
// on the origin may have written them), and renews any up to eight with one assertion (W0).
const W = (i, over = {}) => ({ agent: `w${i}`, subject: hex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, j) => i + j))),
  aud: 'https://app.example', scopes: ['post'], lifetime: 3600, ...over })

test('stored workers: only entries of their form are kept, the latest of each agent and audience, at most MAX_WORKERS', () => {
  assert.deepEqual(storedWorkers(null), [])
  assert.deepEqual(storedWorkers('x'), [])
  assert.deepEqual(storedWorkers({ length: 2 }), [])
  const good = [W(1), W(2)]
  assert.deepEqual(storedWorkers(good), good)
  for (const bad of [null, undefined, 1, 'w', [], { ...W(3), agent: 1 }, { ...W(3), subject: null }, { ...W(3), aud: 7 }, { ...W(3), scopes: 'post' },
    { ...W(3), scopes: [1] }, { ...W(3), scopes: ['post', 1] }, { ...W(3), lifetime: 1.5 }, { ...W(3), lifetime: '3600' }, { ...W(3), extra: 1 }]) {
    assert.deepEqual(storedWorkers([W(1), bad]), [W(1)], JSON.stringify(bad))
  }
  assert.deepEqual(storedWorkers([W(1), W(1, { scopes: ['read'] })]), [W(1, { scopes: ['read'] })], 'the latest of one agent and key')
  // Found by review: a stored key is shown beside what the passkey signs, so an entry whose key is not one is dropped.
  for (const subject of ['', 'a key, honest', W(1).subject.toUpperCase(), W(1).subject + '00', W(1).subject.slice(2), '00'.repeat(31) + '02']) {
    assert.deepEqual(storedWorkers([W(1), W(2, { subject })]), [W(1)], subject)
  }
  assert.equal(storedWorkers(Array.from({ length: MAX_WORKERS + 5 }, (_, i) => W(i))).length, MAX_WORKERS)
  assert.deepEqual(storedWorkers(Array.from({ length: MAX_WORKERS + 5 }, (_, i) => W(i)))[0], W(5), 'the oldest dropped')
})

test('remember: a worker added, or replaced in place of its older entry, the oldest dropped past MAX_WORKERS', () => {
  assert.deepEqual(remember([W(1)], W(2)), [W(1), W(2)])
  assert.deepEqual(remember([W(1), W(2)], W(1, { lifetime: 60 })), [W(2), W(1, { lifetime: 60 })])
  const full = Array.from({ length: MAX_WORKERS }, (_, i) => W(i))
  assert.deepEqual(remember(full, W(99)), [...full.slice(1), W(99)])
})

// The list at its limit (model/STATE.md §4): many agents, each rotating keys and audiences, with workers forgotten
// between, in any order. After every step: never more than MAX_WORKERS; one key for each agent and one entry for
// each agent at an audience; the worker just remembered is last; nothing is listed that the step did not put there
// or find there (nothing comes back); what stays keeps its order; and a worker leaves the list only by giving way
// to the one remembered, by being forgotten, or, only when the list would pass its limit, by being the oldest.
test('remember and forget at the limit: one key per agent, nothing comes back, and only the oldest are dropped', () => {
  const key = (i) => hex(ed25519.getPublicKey(Uint8Array.from({ length: 32 }, (_, j) => i + j)))
  const KEYS = [1, 2, 3].map(key)
  const worker = fc.record({ agent: fc.nat(MAX_WORKERS + 15).map((i) => `w${i}`), subject: fc.constantFrom(...KEYS), aud: fc.constantFrom('https://a.example', 'https://b.example'),
    scopes: fc.constant(['post']), lifetime: fc.constant(3600) }).map((w) => ({ ...w, scopes: [...w.scopes] }))
  const step = fc.oneof({ weight: 8, arbitrary: worker.map((w) => ({ remember: w })) }, { weight: 1, arbitrary: fc.nat(MAX_WORKERS).map((n) => ({ forget: n })) })
  const same = (a, b) => a.agent === b.agent && a.aud === b.aud && a.subject === b.subject
  let full = 0
  fc.assert(fc.property(fc.array(step, { minLength: 1, maxLength: 60 }), (steps) => {
    // Each history starts with the list full: w0 to w31, each under the first key at the first audience.
    let list = Array.from({ length: MAX_WORKERS }, (_, i) => ({ agent: `w${i}`, subject: KEYS[0], aud: 'https://a.example', scopes: ['post'], lifetime: 3600 }))
    for (const s of steps) {
      const before = list
      if (s.remember !== undefined) {
        const w = s.remember
        list = remember(before, w)
        assert.deepEqual(list.at(-1), w, 'the worker remembered is last')
        const gaveWay = before.filter((x) => x.agent === w.agent && (x.subject !== w.subject || x.aud === w.aud))
        const stays = before.filter((x) => !gaveWay.includes(x))
        const dropped = Math.max(0, stays.length + 1 - MAX_WORKERS)
        assert.deepEqual(list.slice(0, -1), stays.slice(dropped), 'what stays keeps its order; only the oldest are dropped, and only past the limit')
        if (dropped > 0) full++
      } else if (before.length > 0) {
        // Forget, as the page does it: the exact row.
        const gone = before[s.forget % before.length]
        list = before.filter((x) => !same(x, gone))
        assert.equal(list.length, before.length - 1, 'a row is listed once, so forgetting it removes one')
      }
      assert.ok(list.length <= MAX_WORKERS)
      for (const x of list) {
        assert.equal(list.filter((y) => y.agent === x.agent && y.subject !== x.subject).length, 0, 'one key for each agent')
        assert.equal(list.filter((y) => y.agent === x.agent && y.aud === x.aud).length, 1, 'one entry for each agent at an audience')
        assert.ok(before.some((y) => same(x, y)) || (s.remember !== undefined && same(x, s.remember)), 'nothing comes back')
      }
      // What is stored is read back as it was: reading drops nothing of a list the page itself made.
      assert.deepEqual(storedWorkers(JSON.parse(JSON.stringify(list))), list)
    }
  }), { numRuns: runs(300) })
  assert.ok(full > 0, 'the histories reach the limit')
})

// Issue #70: an agent's name outlives its keys. A new key authorised for an agent retires the keys remembered for it,
// so a later renewal never renews a key that was replaced; the same key at another audience is kept beside it.
test('remember: one key per agent; a new key retires the agent\'s older ones, at every audience', () => {
  const KEY2 = W(2).subject
  const other = 'https://other.example'
  // The same agent and key at a second audience: both are kept.
  assert.deepEqual(remember([W(1)], W(1, { aud: other })), [W(1), W(1, { aud: other })])
  // The same agent, key and audience: the newer replaces the older.
  assert.deepEqual(remember([W(1), W(1, { aud: other })], W(1, { scopes: ['read'] })), [W(1, { aud: other }), W(1, { scopes: ['read'] })])
  // A new key: every entry of the agent under another key goes, whatever its audience; other agents stay.
  assert.deepEqual(remember([W(1), W(3), W(1, { aud: other })], W(1, { subject: KEY2 })), [W(3), W(1, { subject: KEY2 })])
  assert.deepEqual(remember([W(1), W(3), W(1, { aud: other })], W(1, { subject: KEY2, aud: other })), [W(3), W(1, { subject: KEY2, aud: other })])
  // The same key under another agent's name is that agent's, untouched.
  assert.deepEqual(remember([W(1)], W(3, { subject: W(1).subject })), [W(1), W(3, { subject: W(1).subject })])
  // Read back from storage, an agent has only its latest key: a replaced key is never brought back.
  assert.deepEqual(storedWorkers([W(1), W(3), W(1, { subject: KEY2 }), W(1, { subject: KEY2, aud: other })]),
    [W(3), W(1, { subject: KEY2 }), W(1, { subject: KEY2, aud: other })])
  assert.deepEqual(storedWorkers([W(1, { subject: KEY2 }), W(1)]), [W(1)])
})

test('retired: the keys remembered for an agent that a new key would replace, each once', () => {
  const KEY2 = W(2).subject
  const list = [W(1), W(3), W(1, { aud: 'https://other.example' })]
  assert.deepEqual(retired(list, W(1, { subject: KEY2 })), [W(1).subject])
  assert.deepEqual(retired(list, W(1)), [], 'the same key')
  assert.deepEqual(retired(list, W(1, { scopes: ['read'], aud: 'https://third.example' })), [])
  assert.deepEqual(retired(list, W(4)), [], 'an agent not remembered')
  assert.deepEqual(retired(list, W(4, { subject: W(1).subject })), [], 'another agent with a remembered key')
  assert.deepEqual(retired([], W(1)), [])
})

test('renewals: each worker\'s delegation built again under the current membership, its ids sorted for one assertion', () => {
  const r = rootRecord(SPKI, -7, RP_ID)
  const ctx = { identity: r.identity, membership: r.identity, root: r.id, now: NOW }
  const ws = [W(1), W(2, { lifetime: MAX_LIFETIME }), W(3)]
  const b = renewals(ws, ctx)
  assert.equal(b.delegations.length, 3)
  for (const [i, d] of b.delegations.entries()) {
    const w = ws[i]
    assert.deepEqual(d.body, { agent: w.agent, identity: r.identity, membership: r.identity, root: r.id, subject: w.subject, aud: w.aud,
      scopes: w.scopes, nbf: NOW, exp: NOW + w.lifetime })
  }
  assert.deepEqual(b.covers, b.delegations.map((d) => d.id).sort())
  // One assertion over the batch signs each: the core accepts every one.
  const ad = authData({ rpId: RP_ID, flags: 0x05 })
  const cdj = Buffer.from(clientData({ challenge: challengeFor(b.covers), origin: ORIGIN }))
  const rootSig = assertion(b.covers, { authenticatorData: ad, clientDataJSON: cdj, signature: signOver(ad, cdj, SECRET) })
  for (const [i, d] of b.delegations.entries()) {
    const secret = Uint8Array.from({ length: 32 }, (_, j) => [1, 2, 3][i] + j)
    const subject = hex(ed25519.sign(Buffer.concat([Buffer.from('muid/v1/accept\n'), Buffer.from(d.id, 'hex')]), secret))
    const c = delegationModule.checkDelegation(envelope.wrap(d.payload, { root: rootSig, subject }),
      { rootKey: hex(POINT), rpId: RP_ID, origin: ORIGIN, now: NOW + 10, skew: 60, maxLifetime: MAX_LIFETIME })
    assert.equal(c.ok, true, `${i}: ${JSON.stringify(c)}`)
  }
  // An untrusted entry gets every check a new delegation gets.
  assert.throws(() => renewals([W(1, { aud: 'https://App.example' })], ctx), { message: 'the audience must be an origin, such as https://app.example' })
  assert.throws(() => renewals([W(1, { scopes: ['attest'] })], ctx), { message: 'the attest scope is not granted to a worker' })
  assert.throws(() => renewals([], ctx), { message: `renew 1 to ${MAX_BATCH} workers at once` })
  assert.throws(() => renewals(Array.from({ length: MAX_BATCH + 1 }, (_, i) => W(i)), ctx), { message: `renew 1 to ${MAX_BATCH} workers at once` })
  assert.equal(renewals(Array.from({ length: MAX_BATCH }, (_, i) => W(i)), ctx).covers.length, MAX_BATCH)
  assert.equal(MAX_BATCH, 8, 'W0: one assertion covers at most eight records')
  // W0's covers are distinct: the same delegation twice is refused, while one key under two names is two delegations.
  assert.throws(() => renewals([W(1), W(1)], ctx), { message: 'a worker is listed twice' })
  assert.equal(renewals([W(1), W(1, { agent: 'other' })], ctx).covers.length, 2)
  // Issue #70: one agent under two keys is never renewed, however the list came about.
  assert.throws(() => renewals([W(1), W(1, { subject: W(2).subject })], ctx), { message: 'an agent is listed with two keys' })
  assert.throws(() => renewals([W(1), W(3), W(1, { subject: W(2).subject, aud: 'https://other.example' })], ctx), { message: 'an agent is listed with two keys' })
  assert.equal(renewals([W(1), W(1, { aud: 'https://other.example' })], ctx).covers.length, 2, 'one key at two audiences')
})

test('a worker request: up to 180 days, never with a secret; answered only when what is signed is no more than it asked', () => {
  const { readRequest, asks, SIGNIN_DAYS } = records
  const R = { v: 1, worker: true, agent: 'field', subject: SUBJECT, aud: 'https://n1.example', scopes: ['store.entry.agent'], days: 180, return: 'https://runner.example/intake', state: 's1' }
  const fragment = (r) => '#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
  const { v, ...asked } = R
  assert.equal(SIGNIN_DAYS, 7)
  assert.deepEqual(readRequest(fragment(R)), { ...asked, from: 'https://runner.example' })
  assert.equal(readRequest(fragment({ ...R, days: 1 })).days, 1)
  const refused = { message: 'that request is not one this page can read' }
  // a key the page would seal to, which a worker request may not name
  const sealTo = Buffer.from(p256.getPublicKey(p256.utils.randomSecretKey(), false)).toString('base64url')
  assert.equal(readRequest(fragment({ ...R, worker: undefined, days: 7, seal_to: sealTo })).sealTo, sealTo, 'a sign-in request may name it')
  for (const bad of [{ ...R, days: 181 }, { ...R, worker: false }, { ...R, worker: 'true' }, { ...R, worker: 1 }, { ...R, seal_to: 'x' }, { ...R, seal_to: sealTo }]) {
    assert.throws(() => readRequest(fragment(bad)), refused, JSON.stringify(bad).slice(0, 120))
  }
  // A sign-in request (no `worker`) keeps its 7 days.
  const { worker, ...signin } = R
  assert.equal(readRequest(fragment({ ...signin, days: 7 })).days, 7)
  assert.equal('worker' in readRequest(fragment({ ...signin, days: 7 })), false)
  assert.throws(() => readRequest(fragment({ ...signin, days: 8 })), refused)
  // asks: the request's key, agent, audiences in order, scopes among its own, lifetime within its days
  const r = readRequest(fragment({ ...R, scopes: ['a', 'b'], days: 30 }))
  const d = (over) => ({ body: { agent: 'field', subject: SUBJECT, aud: 'https://n1.example', scopes: ['a', 'b'], nbf: 100, exp: 100 + 30 * 86_400, ...over } })
  assert.equal(asks(r, [d()]), true)
  assert.equal(asks(r, [d({ scopes: ['a'] })]), true, 'fewer scopes than asked')
  assert.equal(asks(r, [d({ exp: 100 + 86_400 })]), true, 'shorter than asked')
  for (const [over, why] of [[{ scopes: ['a', 'c'] }, 'a scope not asked'], [{ exp: 101 + 30 * 86_400 }, 'longer than asked'], [{ agent: 'other' }, 'another agent'],
    [{ aud: 'https://n2.example' }, 'another audience'], [{ subject: 'ab'.repeat(32) }, 'another key']]) assert.equal(asks(r, [d(over)]), false, why)
  assert.equal(asks(r, []), false, 'nothing signed')
  assert.equal(asks(r, [d(), d()]), false, 'more delegations than audiences')
  const two = readRequest(fragment({ ...asked, v: 1, aud: undefined, auds: ['https://n1.example', 'https://n2.example'], scopes: ['a', 'b'], days: 30 }))
  assert.equal(asks(two, [d(), d({ aud: 'https://n2.example' })]), true)
  assert.equal(asks(two, [d({ aud: 'https://n2.example' }), d()]), false, 'audiences out of order')
  assert.equal(asks(two, [d(), d({ aud: 'https://n2.example', subject: 'ab'.repeat(32) })]), false, 'every one is held to it, not one of them')
  // A sign-in request is answered for its key whatever else the person changed, as before.
  const si = readRequest(fragment({ ...signin, days: 7 }))
  assert.equal(asks(si, [d({ scopes: ['other'], agent: 'other', aud: 'https://x.example', exp: 100 + 7 * 86_400 })]), true)
  assert.equal(asks(si, [d({ subject: 'ab'.repeat(32) })]), false)
})

test('a first-party request: exactly an entry of the deployment\'s list, with a key for its secret; up to its 30 days, without the consent view', () => {
  const { readRequest, firstPartyList, FIRST_PARTY_DAYS, SIGNIN_DAYS } = records
  assert.equal(FIRST_PARTY_DAYS, 30)
  const fragment = (r) => '#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
  const refused = { message: 'that request is not one this page can read' }
  const E = { agent: 'drive', auds: ['https://n1.example', 'https://n2.example'], scopes: ['drive.save', 'drive.log'], days: 30, returns: ['https://drive.example/', 'https://drive.example/?frame'] }
  const list = firstPartyList(JSON.stringify([E]))
  assert.deepEqual(list, [E])
  const sealTo = Buffer.from(p256.getPublicKey(p256.utils.randomSecretKey(), false)).toString('base64url')
  const R = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://n2.example', scopes: ['drive.log', 'drive.save'], days: 30, return: 'https://drive.example/?frame', state: 's1', seal_to: sealTo }
  const { v, seal_to: _, ...read } = R
  assert.deepEqual(readRequest(fragment(R), list), { ...read, sealTo, from: 'https://drive.example', firstParty: true }, 'its scopes in any order')
  assert.equal(readRequest(fragment({ ...R, return: 'https://drive.example/' }), list).firstParty, true)
  assert.equal(readRequest(fragment({ ...R, days: 7 }), list).firstParty, undefined, 'at other days, a third party')
  // Any other request is read as a third party's, so one for more than 7 days is refused.
  for (const bad of [{ ...R, agent: 'other' }, { ...R, aud: 'https://n3.example' }, { ...R, scopes: ['drive.save'] }, { ...R, scopes: ['drive.save', 'drive.save'] },
    { ...R, scopes: ['drive.save', 'drive.other'] }, { ...R, return: 'https://drive.example/?other' }, { ...R, seal_to: undefined },
    { ...R, aud: undefined, auds: ['https://n1.example', 'https://n3.example'] }, { ...R, aud: undefined, auds: ['https://n1.example', 'https://n1.example'] },
    { ...R, aud: undefined, auds: 'https://n1.example' }, { ...R, aud: undefined, auds: ['https://n1.example'], seal_to: undefined }, { ...R, days: 31 }]) {
    assert.throws(() => readRequest(fragment(bad), list), refused, JSON.stringify(bad).slice(0, 160))
  }
  // A batch (`auds`, each once) of the entry's audiences, all or some, in any order, is first-party too; one audience
  // outside it, other days or no key for the secret, and it is a third party's.
  const B = { ...R, aud: undefined, auds: ['https://n2.example', 'https://n1.example'] }
  const { aud: _a, ...batch } = read
  assert.deepEqual(readRequest(fragment(B), list), { ...batch, auds: B.auds, sealTo, from: 'https://drive.example', firstParty: true })
  assert.equal(readRequest(fragment({ ...B, auds: ['https://n1.example'] }), list).firstParty, true)
  for (const third of [{ ...B, days: 7 }, { ...B, days: 7, auds: ['https://n1.example', 'https://n3.example'] }]) {
    assert.equal(readRequest(fragment(third), list).firstParty, undefined, JSON.stringify(third.auds))
  }
  assert.deepEqual(Object.keys(readRequest(fragment({ ...B, days: 7, seal_to: undefined }), list)).includes('firstParty'), false)
  assert.throws(() => readRequest(fragment(R)), refused, 'with no list, nothing is first-party')
  assert.equal(readRequest(fragment({ ...R, days: SIGNIN_DAYS })).firstParty, undefined)
  // The list: an array of at most 8 entries, each of exactly its form.
  assert.deepEqual(firstPartyList('[]'), [])
  assert.equal(firstPartyList(JSON.stringify(Array(8).fill(E))).length, 8)
  const longest = { ...E, auds: Array.from({ length: 8 }, (_, i) => `https://n${i}.example`), scopes: Array.from({ length: 16 }, (_, i) => `s${i}`), days: 1, returns: Array.from({ length: 8 }, (_, i) => `https://drive.example/${i}`) }
  assert.deepEqual(firstPartyList(JSON.stringify([longest])), [longest])
  assert.equal(firstPartyList(JSON.stringify([{ ...E, returns: ['http://localhost:8081/'] }]))[0].returns[0], 'http://localhost:8081/')
  const bad = { message: 'the first-party list must be a JSON array of { agent, auds, scopes, days, returns }' }
  for (const x of ['', 'x', '{}', 'null', '[null]', '[[]]', '[1]', JSON.stringify(Array(9).fill(E)), JSON.stringify([{ ...E, extra: 1 }]), JSON.stringify([{ agent: 'drive' }]),
    ...[{ agent: '' }, { agent: 'a'.repeat(65) }, { auds: [] }, { auds: 'https://n1.example' }, { auds: ['https://n1.example/'] }, { auds: ['https://n1.example', 'https://n1.example'] },
      { auds: Array.from({ length: 9 }, (_, i) => `https://n${i}.example`) }, { scopes: [] }, { scopes: [''] }, { scopes: ['a', 'a'] }, { scopes: Array.from({ length: 17 }, (_, i) => `s${i}`) },
      { days: 0 }, { days: 31 }, { days: 1.5 }, { days: '30' }, { returns: [] }, { returns: ['ftp://drive.example/'] }, { returns: ['http://drive.example/'] },
      { returns: ['https://drive.example'] }, { returns: ['https://u@drive.example/'] }, { returns: ['https://:p@drive.example/'] }, { returns: ['https://drive.example/#x'] },
      { returns: ['https://drive.example/#'] }, { returns: [1] }, { returns: ['not a url'] }, { returns: ['https://drive.example/' + 'x'.repeat(2048)] }, { returns: Array.from({ length: 9 }, (_, i) => `https://drive.example/${i}`) },
      { returns: ['https://drive.example/', 'https://drive.example/'] }].map((o) => JSON.stringify([{ ...E, ...o }]))]) {
    assert.throws(() => firstPartyList(x), bad, x.slice(0, 160))
  }
})

test('a request from an application: read from the fragment whole or refused; its answer is its return address with the hand-off', () => {
  const { readRequest, answer } = records
  const R = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.ref', 'store.blob'], days: 7, return: 'https://app.example/drive/?a=1', state: 'S_t-9' }
  const fragment = (r) => '#muid-request=' + (typeof r === 'string' ? r : Buffer.from(JSON.stringify(r)).toString('base64url'))
  const { v, ...asked } = R
  assert.deepEqual(readRequest(fragment(R)), { ...asked, from: 'https://app.example' })
  assert.notEqual(readRequest(fragment(R)).scopes, R.scopes)
  // No request at all: another fragment, none, or not text.
  for (const none of ['', '#', '#muid=x', '#x#muid-request=' + fragment(R).slice(14), ' ' + fragment(R), undefined, null, 7]) assert.equal(readRequest(none), null, String(none))
  // At their limits: one scope and sixteen, one day and seven, a name of 64, a state of 128, http at localhost, a port, a path, a query.
  for (const over of [{ scopes: ['a'] }, { scopes: Array.from({ length: 16 }, (_, i) => 's' + i) }, { days: 1 }, { agent: 'a'.repeat(64) }, { scopes: ['s'.repeat(64)] }, { state: 's'.repeat(128) }, { state: 'a' },
    { return: 'http://localhost:8080/' }, { return: 'http://localhost/' }, { return: 'https://app.example:8443/x/y?z=1&w=2' }, { return: 'https://app.example/' }, { aud: '' }, { aud: 'a'.repeat(2048) },
    { return: 'https://app.example/' + 'p'.repeat(2048 - 20) }]) {
    assert.deepEqual(readRequest(fragment({ ...R, ...over })), { ...asked, from: new URL((over.return ?? R.return)).origin, ...over }, JSON.stringify(over).slice(0, 80))
  }
  const refused = { message: 'that request is not one this page can read' }
  const without = (key) => { const { [key]: _, ...rest } = R; return rest }
  for (const bad of ['', 'x', '!!!', Buffer.from('{').toString('base64url'), Buffer.from([0xff, 0xfe]).toString('base64url'), ...['null', '7', '"x"', '[]', '{}', 'true'].map((t) => Buffer.from(t).toString('base64url')),
    [R], { ...R, extra: 1 }, ...Object.keys(R).map(without),
    { ...R, v: 2 }, { ...R, v: '1' }, { ...R, agent: '' }, { ...R, agent: 'a'.repeat(65) }, { ...R, agent: 7 }, { ...R, agent: ['drive'] },
    { ...R, subject: SUBJECT.toUpperCase() }, { ...R, subject: SUBJECT + '0' }, { ...R, subject: SUBJECT.slice(1) }, { ...R, subject: [SUBJECT] }, { ...R, subject: 7 },
    { ...R, aud: 7 }, { ...R, aud: ['https://node.example'] }, { ...R, aud: 'a'.repeat(2049) },
    { ...R, scopes: [] }, { ...R, scopes: 'store.blob' }, { ...R, scopes: Array.from({ length: 17 }, (_, i) => 's' + i) }, { ...R, scopes: ['a', 7] }, { ...R, scopes: ['a', ''] }, { ...R, scopes: ['s'.repeat(65)] }, { ...R, scopes: { 0: 'a', length: 1 } },
    { ...R, days: 0 }, { ...R, days: 8 }, { ...R, days: 1.5 }, { ...R, days: '7' }, { ...R, days: -1 },
    { ...R, state: '' }, { ...R, state: 's'.repeat(129) }, { ...R, state: 'a b' }, { ...R, state: 'a.b' }, { ...R, state: 7 }, { ...R, state: 'ok\n' },
    // The return address: not a URL, not https, a name or password, a fragment, not as the browser writes it, too long.
    ...['app.example', '/drive/', 'http://app.example/', 'http://localhost.example/', 'ftp://localhost/', 'javascript:alert(1)', 'data:text/html,x', 'https://user@app.example/', 'https://user:pw@app.example/', 'https://:pw@app.example/',
      'https://app.example/#x', 'https://app.example/#', 'https://app.example', 'HTTPS://app.example/', 'https://APP.example/', 'https://app.example:443/', 'https://app.example/a b', ' https://app.example/',
      'https://app.example/' + 'p'.repeat(2048 - 19)].map((to) => ({ ...R, return: to })), { ...R, return: 7 }, { ...R, return: ['https://app.example/'] }, { ...R, return: null }]) {
    assert.throws(() => readRequest(fragment(bad)), refused, JSON.stringify(bad).slice(0, 120))
  }
  // Longer than a request may be, whatever it holds.
  const long = fragment({ ...R, aud: 'a'.repeat(2048), return: 'https://app.example/' + 'p'.repeat(2000), scopes: Array.from({ length: 16 }, () => 's'.repeat(64)), state: 's'.repeat(128) })
  assert.equal(long.length <= 8192, true)
  assert.equal(readRequest(long).state, 's'.repeat(128))
  assert.throws(() => readRequest(fragment(R) + 'A'.repeat(8193 - fragment(R).length)), refused)
  assert.equal(fragment(R).length < 8192, true)
  // A request of a valid form but over the limit (eight audiences can make one): refused; at the limit exactly, read.
  const { aud: _a, ...noAud } = R
  const sized = (n) => fragment({ ...noAud, auds: Array.from({ length: 8 }, (_, i) => `https://s${i}.example/` + 'p'.repeat(n)) })
  let n = 0
  while (sized(n + 1).length <= 8192) n++
  assert.equal(readRequest(sized(n)).auds.length, 8)
  const exact = Array.from({ length: 16 }, (_, k) => fragment({ ...noAud, state: 'S'.repeat(1 + k), auds: Array.from({ length: 8 }, (_, i) => `https://s${i}.example/` + 'p'.repeat(n)) })).find((f) => f.length === 8192)
  assert.notEqual(exact, undefined)
  assert.equal(readRequest(exact).auds.length, 8)
  assert.throws(() => readRequest(sized(n + 1)), refused)
  // Text that is not UTF-8 where any text may be: refused, not read with a replacement character.
  const bytes = Buffer.from(JSON.stringify({ ...R, agent: 'dr~ve' }))
  assert.equal(bytes.indexOf('~'), bytes.lastIndexOf('~'))
  bytes[bytes.indexOf('~')] = 0xff
  assert.throws(() => readRequest('#muid-request=' + bytes.toString('base64url')), refused)
  assert.equal(readRequest(fragment({ ...R, agent: 'dr~ve' })).agent, 'dr~ve', 'the same request, with a byte that is text, is read')
  // The answer: the return address as given, and in its fragment the state and the hand-off, a line of text.
  const to = answer(readRequest(fragment(R)), ['{"payload":"p","root":{}} é'])
  assert.equal(to.startsWith('https://app.example/drive/?a=1#muid='), true)
  assert.deepEqual(JSON.parse(Buffer.from(to.split('#muid=')[1], 'base64url').toString('utf8')), { v: 1, state: 'S_t-9', handOff: '{"payload":"p","root":{}} é' })
  assert.match(to.split('#muid=')[1], /^[A-Za-z0-9_-]+$/)
})

test('a request for several audiences: `auds` in place of `aud`, 1 to 8 each once; answered with a hand-off for each, in its order', async () => {
  const { readRequest, answer, audiencesOf, delegations, MAX_BATCH } = records
  const { aud, ...R } = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.blob'], days: 7, return: 'https://app.example/drive/', state: 'S-1' }
  const fragment = (r) => '#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
  const AUDS = ['https://b.example', 'https://a.example']
  const { v, ...asked } = R
  assert.deepEqual(readRequest(fragment({ ...R, auds: AUDS })), { ...asked, auds: AUDS, from: 'https://app.example' })
  assert.equal('aud' in readRequest(fragment({ ...R, auds: AUDS })), false)
  const eight = Array.from({ length: MAX_BATCH }, (_, i) => `https://s${i}.example`)
  for (const auds of [['https://a.example'], eight, [''], ['a'.repeat(2048)]]) assert.deepEqual(readRequest(fragment({ ...R, auds })).auds, auds)
  assert.notEqual(readRequest(fragment({ ...R, auds: AUDS })).auds, AUDS)
  // With the secret too.
  const app = await globalThis.crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const sealTo = Buffer.from(await globalThis.crypto.subtle.exportKey('raw', app.publicKey)).toString('base64url')
  const sealed = readRequest(fragment({ ...R, auds: AUDS, seal_to: sealTo }))
  assert.deepEqual([sealed.auds, sealed.sealTo], [AUDS, sealTo])
  const refused = { message: 'that request is not one this page can read' }
  for (const bad of [{ ...R }, { ...R, aud, auds: AUDS }, { ...R, auds: [] }, { ...R, auds: [...eight, 'https://s8.example'] }, { ...R, auds: ['https://a.example', 'https://a.example'] },
    { ...R, auds: 'https://a.example' }, { ...R, auds: [7] }, { ...R, auds: ['https://a.example', 7] }, { ...R, auds: ['a'.repeat(2049)] }, { ...R, auds: null }, { ...R, auds: { 0: 'https://a.example', length: 1 } }, { ...R, aud: 7 }]) {
    assert.throws(() => readRequest(fragment(bad)), refused, JSON.stringify(bad).slice(0, 120))
  }
  assert.deepEqual(audiencesOf(readRequest(fragment({ ...R, auds: AUDS }))), AUDS)
  assert.deepEqual(audiencesOf(readRequest(fragment({ ...R, aud }))), [aud])
  // The answer: `handOffs`, one line for each audience in the request's order, and no `handOff`.
  const read = (to) => JSON.parse(Buffer.from(to.split('#muid=')[1], 'base64url').toString('utf8'))
  assert.deepEqual(read(answer(readRequest(fragment({ ...R, auds: AUDS })), ['h1', 'h2'])), { v: 1, state: 'S-1', handOffs: ['h1', 'h2'] })
  assert.deepEqual(read(answer(sealed, ['h1', 'h2'])), { v: 1, state: 'S-1', handOffs: ['h1', 'h2'], secret: null })
  // One delegation for each audience, identical but for it, in its order; their ids sorted for one assertion.
  const root = rootRecord(SPKI, -7, RP_ID)
  const fields = { agent: 'drive', subject: SUBJECT, scopes: ['store.blob'], lifetime: 600, identity: root.identity, membership: root.identity, root: root.id, now: NOW }
  const r = delegations(AUDS, fields)
  assert.deepEqual(r.delegations.map((d) => d.body.aud), AUDS)
  for (const d of r.delegations) assert.deepEqual({ ...d.body, aud: '' }, { ...r.delegations[0].body, aud: '' })
  assert.deepEqual(r.covers, r.delegations.map((d) => d.id).sort())
  assert.equal(delegations(eight, fields).covers.length, MAX_BATCH)
  assert.deepEqual(delegations(['https://a.example'], fields).delegations.map((d) => d.body.aud), ['https://a.example'])
  assert.throws(() => delegations([], fields), { message: `name 1 to ${MAX_BATCH} audiences`, field: 'aud' })
  assert.throws(() => delegations([...eight, 'https://s8.example'], fields), { message: `name 1 to ${MAX_BATCH} audiences` })
  assert.throws(() => delegations(['https://a.example', 'https://a.example'], fields), { message: 'an audience is named twice', field: 'aud' })
  assert.throws(() => delegations(['https://a.example', 'a.example'], fields), { message: 'the audience must be an origin, such as https://app.example' })
})

test('an identity opened with its passkey: only a root of its current membership, by an assertion over its possession value', () => {
  const r = rootRecord(SPKI, -7, RP_ID)
  const OTHER_SECRET = Uint8Array.from(sha256('id page test other passkey'))
  const other = rootRecord(Buffer.concat([SPKI.subarray(0, 26), p256.getPublicKey(OTHER_SECRET, false)]), -7, RP_ID)
  const signedBy = (secret, covers, { origin = ORIGIN, rpId = RP_ID } = {}) => {
    const ad = authData({ rpId, flags: 0x05 })
    const cdj = Buffer.from(clientData({ challenge: challengeFor(covers), origin }))
    return assertion(covers, { authenticatorData: ad, clientDataJSON: cdj, signature: signOver(ad, cdj, secret) })
  }
  const value = possessionId(r.identity)
  const ctx = { identity: r.identity, roots: [other.text, r.text], state: { roots: [r.id] }, rpId: RP_ID, origin: ORIGIN }
  assert.deepEqual(opened({ ...ctx, assertion: signedBy(SECRET, [value]) }), { text: r.text, id: r.id, identity: r.identity })
  assert.deepEqual(opened({ ...ctx, roots: ['x', 7, r.text], assertion: signedBy(SECRET, [value]) }).id, r.id, 'what is no root record is passed over')
  const not = { message: "that passkey is not one of this identity's" }
  // Another passkey; one that signed the identity's id itself, or another identity's possession value; a root the
  // witness holds that is not in the current membership; another origin or rp ID.
  assert.throws(() => opened({ ...ctx, assertion: signedBy(OTHER_SECRET, [value]) }), not)
  assert.throws(() => opened({ ...ctx, state: { roots: [r.id, other.id] }, assertion: signedBy(OTHER_SECRET, [possessionId(other.identity)]) }), not)
  assert.throws(() => opened({ ...ctx, assertion: signedBy(SECRET, [r.identity]) }), not)
  assert.throws(() => opened({ ...ctx, state: { roots: [other.id] }, assertion: signedBy(SECRET, [value]) }), not)
  assert.throws(() => opened({ ...ctx, roots: [other.text], assertion: signedBy(SECRET, [value]) }), not)
  assert.throws(() => opened({ ...ctx, assertion: signedBy(SECRET, [value], { origin: 'http://localhost:9090' }) }), not)
  assert.throws(() => opened({ ...ctx, assertion: signedBy(SECRET, [value], { rpId: 'other.example' }) }), not)
  assert.throws(() => opened({ ...ctx, roots: [], assertion: signedBy(SECRET, [value]) }), not)
  // The other passkey, when it is a root of the membership too, opens the identity as itself.
  assert.equal(opened({ ...ctx, state: { roots: [r.id, other.id] }, assertion: signedBy(OTHER_SECRET, [value]) }).id, other.id)
  assert.throws(() => opened({ ...ctx, identity: 'x', assertion: signedBy(SECRET, [value]) }), { message: 'a record id is 64 lowercase hex digits' })
})

test('an application\'s secret: asked for by a key to seal it to, from the prf of its own origin, sealed so that only its key opens it', async () => {
  const { readRequest, answer, secretInput, prfOutput, sealSecret } = records
  const subtle = globalThis.crypto.subtle
  const app = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const sealTo = Buffer.from(await subtle.exportKey('raw', app.publicKey)).toString('base64url')
  const R = { v: 1, agent: 'drive', subject: SUBJECT, aud: 'https://node.example', scopes: ['store.blob'], days: 7, return: 'https://app.example/drive/', state: 'S-1' }
  const fragment = (r) => '#muid-request=' + Buffer.from(JSON.stringify(r)).toString('base64url')
  // Asked for, the key is read with the rest; not asked for, there is none.
  assert.equal(readRequest(fragment({ ...R, seal_to: sealTo })).sealTo, sealTo)
  assert.equal('sealTo' in readRequest(fragment(R)), false)
  const refused = { message: 'that request is not one this page can read' }
  const point = Buffer.from(sealTo, 'base64url')
  const compressed = Buffer.concat([Buffer.from([2 + (point[64] & 1)]), point.subarray(1, 33)]).toString('base64url')
  const offCurve = Buffer.concat([point.subarray(0, 64), Buffer.from([point[64] ^ 1])]).toString('base64url')
  for (const bad of ['', 'x', sealTo + 'A', sealTo.slice(1), sealTo.replace(/^./, 'A'), compressed, offCurve, Buffer.alloc(65).toString('base64url'), sealTo + '=', 7, null, [sealTo]]) {
    assert.throws(() => readRequest(fragment({ ...R, seal_to: bad })), refused, String(bad).slice(0, 20))
  }
  // The answer carries it, sealed, or null; and nothing of it when it was not asked for.
  const asked = readRequest(fragment({ ...R, seal_to: sealTo }))
  const read = (to) => JSON.parse(Buffer.from(to.split('#muid=')[1], 'base64url').toString('utf8'))
  assert.deepEqual(read(answer(asked, ['h'])), { v: 1, state: 'S-1', handOff: 'h', secret: null })
  assert.deepEqual(read(answer(readRequest(fragment(R)), ['h'], { epk: 'x' })), { v: 1, state: 'S-1', handOff: 'h' })
  // The prf's input: of the origin alone, under its own label.
  assert.deepEqual(Buffer.from(secretInput('https://app.example')), sha256('muid/v1/app-secret\nhttps://app.example'))
  assert.notDeepEqual(Buffer.from(secretInput('https://app.example')), Buffer.from(secretInput('https://other.example')))
  // WebAuthn's PRF result is one 32-byte BufferSource. Other extension output is no secret (and is never coerced
  // into a zero-filled typed array); accepted output is copied before it is sealed.
  const result = Uint8Array.from({ length: 32 }, (_, i) => i)
  const copied = prfOutput(result)
  assert.deepEqual(copied, result)
  assert.deepEqual(prfOutput(new DataView(result.buffer)), result)
  assert.deepEqual(prfOutput(result.buffer.slice(0)), result, 'an ArrayBuffer, as Chrome gives it')
  assert.deepEqual(prfOutput(new Uint8Array(new ArrayBuffer(40), 8, 32)), new Uint8Array(32), 'a view reads its own bytes alone')
  result[0] = 99
  assert.equal(copied[0], 0)
  for (const bad of [undefined, null, 7, 'x', {}, new Uint8Array(31), new Uint8Array(33), new DataView(new ArrayBuffer(0)), new ArrayBuffer(31), new ArrayBuffer(33), [...result]]) assert.equal(prfOutput(bad), null)
  // Sealed: opened by the application's key, with its state and origin; by nothing else.
  const secret = Uint8Array.from({ length: 32 }, (_, i) => i * 7)
  const box = await sealSecret(secret, asked)
  assert.deepEqual(Object.keys(box), ['epk', 'iv', 'ct'])
  assert.deepEqual([Buffer.from(box.epk, 'base64url').length, Buffer.from(box.iv, 'base64url').length, Buffer.from(box.ct, 'base64url').length], [65, 12, 48])
  const openWith = async (key, o) => openWithBox(box, key, o)
  async function openWithBox (box, key = app.privateKey, { state = 'S-1', origin = 'https://app.example' } = {}) {
    const epk = await subtle.importKey('raw', Buffer.from(box.epk, 'base64url'), { name: 'ECDH', namedCurve: 'P-256' }, false, [])
    const shared = await subtle.deriveBits({ name: 'ECDH', public: epk }, key, 256)
    const hkdf = await subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey'])
    const aes = await subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('muid/v1/app-secret\n' + state) }, hkdf, { name: 'AES-GCM', length: 256 }, false, ['decrypt'])
    return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(box.iv, 'base64url'), additionalData: new TextEncoder().encode(origin) }, aes, Buffer.from(box.ct, 'base64url')))
  }
  assert.deepEqual(await openWith(app.privateKey), secret)
  const other = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  await assert.rejects(openWith(other.privateKey))
  await assert.rejects(openWith(app.privateKey, { state: 'S-2' }))
  await assert.rejects(openWith(app.privateKey, { origin: 'https://other.example' }))
  // Each sealing is fresh: another ephemeral key and nonce.
  const again = await sealSecret(secret, asked)
  assert.notEqual(again.epk, box.epk)
  assert.notEqual(again.iv, box.iv)
  // Every key it makes stays in the page, none extractable: the application's key as imported, the ephemeral private
  // key, and the keys derived (the ephemeral public key is extractable by WebCrypto's rule, and is sent).
  const made = []
  const keep = (k) => { made.push(...(k?.privateKey === undefined ? [k] : [k.privateKey, k.publicKey])); return k }
  const watching = new Proxy(subtle, { get: (t, p) => (typeof t[p] !== 'function' ? t[p] : (...a) => { const r = t[p](...a); return ['importKey', 'generateKey', 'deriveKey'].includes(p) ? r.then(keep) : r }) })
  assert.deepEqual(await openWithBox(await sealSecret(secret, asked, watching)), secret)
  assert.deepEqual(made.map((k) => [k.type, k.algorithm.name, k.extractable]),
    [['public', 'ECDH', false], ['private', 'ECDH', false], ['public', 'ECDH', true], ['secret', 'HKDF', false], ['secret', 'AES-GCM', false]])
})

test('the identity a passkey is the first root of, from its assertion alone: found among two candidates, and nothing from what is no signature', () => {
  const r = rootRecord(SPKI, -7, RP_ID)
  const covers = [possessionId('ab'.repeat(32))]
  const ad = authData({ rpId: RP_ID, flags: 0x05 })
  const cdj = Buffer.from(clientData({ challenge: challengeFor(covers), origin: ORIGIN }))
  const signature = signOver(ad, cdj, SECRET)
  const found = firstRootIdentities({ authenticatorData: ad, clientDataJSON: cdj, signature }, RP_ID)
  assert.equal(found.includes(r.identity), true)
  assert.equal(found.length >= 1 && found.length <= 2, true, `${found.length} candidates`)
  assert.equal(new Set(found).size, found.length)
  for (const id of found) assert.match(id, /^[0-9a-f]{64}$/)
  // Under another rp ID the same key is another root, of another identity.
  assert.equal(firstRootIdentities({ authenticatorData: ad, clientDataJSON: cdj, signature }, 'other.example').includes(r.identity), false)
  // The signature over other bytes recovers another key: not this identity.
  assert.equal(firstRootIdentities({ authenticatorData: ad, clientDataJSON: Buffer.from(clientData({ challenge: challengeFor(covers), origin: 'http://localhost:9090' })), signature }, RP_ID).includes(r.identity), false)
  for (const bad of [new Uint8Array(0), Buffer.from('not der'), Buffer.alloc(70)]) {
    assert.deepEqual(firstRootIdentities({ authenticatorData: ad, clientDataJSON: cdj, signature: bad }, RP_ID), [])
  }
  // A signature whose r is no point's x on the curve: neither recovery bit gives a key, and nothing is found.
  const noPoint = [...Array(64).keys()].map((i) => BigInt(i + 1)).find((x) => {
    try { p256.Point.fromHex('02' + x.toString(16).padStart(64, '0')); return false } catch { return true }
  })
  const der = new p256.Signature(noPoint, 1n).toBytes('der')
  assert.deepEqual(firstRootIdentities({ authenticatorData: ad, clientDataJSON: cdj, signature: der }, RP_ID), [])
})

test('a revocation names what it revokes and when, sealed as the witness opens it', () => {
  const identity = 'a1'.repeat(32)
  const target = 'b2'.repeat(32)
  const r = records.revocation({ identity, target, at: 1_800_000_000 })
  assert.deepEqual(r.body, { identity, target, at: 1_800_000_000 })
  const o = envelope.open(envelope.wrap(r.payload, {}), 'revocation')
  assert.deepEqual([o.id, JSON.parse(JSON.stringify(o.body))], [r.id, { at: 1_800_000_000, identity, target }])
})
