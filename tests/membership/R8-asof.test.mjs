// R8 as of a time: membershipState with `asOf` gives, for every state the model's explorer reaches in the R8
// scenarios and every time in it, exactly what it gives for the records with each witness statement past that time
// removed, which the model itself must agree with (agree). A removed root has no authority from the anchor that drops
// it. authorityAt is that state's authority; a context with a bad asOf is a programming error.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { membership } from '../impl.mjs'
import { reach, history, tick, witness } from '../../model/settled.mjs'
import { membershipId, genesisOf, RMAX } from '../../model/recovery.mjs'
import { translate, identityFor, letterOf, CTX_BASE, BASE } from './translate.mjs'
import { agree } from './agree.mjs'
import { runs } from '../runs.mjs'

const { membershipState, authorityAt } = membership
const TIMED = new Set(['A', 'S', 'N', 'K', 'U'])     // the witness's statements: each with its `at`
const before = (items, t) => items.filter((it) => !TIMED.has(it.kind) || it.at <= t)
const plain = (x) => JSON.parse(JSON.stringify(x))

function states () {
  const out = new Map()
  for (const [epochs, roots, stolen] of [[[], ['a'], ['a']], [[['a', 'b']], ['a', 'b'], ['b']], [[['a', 'b', 'c']], ['a', 'b', 'c'], ['c']]]) {
    const universe = [...roots, 'o', 't']
    const start = history('a', epochs)
    for (const s of reach('a', start, new Set([...stolen, 't']), universe, epochs.length + 3, 1)) {
      for (const q of reach('a', s, new Set([...roots, 'o']), universe, epochs.length + 3, 1).slice(0, 6)) {
        for (const x of [q, tick('a', tick('a', q))]) out.set(JSON.stringify(x), x)
      }
    }
  }
  // every explored state is signed as records, which is slow: a sample, larger where runs() asks for more
  return [...out.values()].slice(0, runs(30))
}

test('R8 as of every time in every explored state: the records with what was stated later removed, and the model agrees', () => {
  let checked = 0
  for (const items of states()) {
    const { records } = translate('a', items)
    const ctx = { ...CTX_BASE, identity: identityFor('a') }
    const times = [...new Set(items.filter((it) => TIMED.has(it.kind)).map((it) => it.at))].sort((x, y) => x - y)
    for (const t of [-1, ...times, ...times.map((x) => x + 1)]) {
      if (BASE + t < 0) continue
      const asOf = membershipState(records, { ...ctx, asOf: BASE + t })
      const cut = membershipState(translate('a', before(items, t)).records, ctx)
      assert.deepEqual(plain(asOf), plain(cut), `as of ${t}`)
      agree('a', before(items, t), `as of ${t}`)
      checked++
    }
    // as of a time past everything: the same as no asOf
    assert.deepEqual(plain(membershipState(records, { ...ctx, asOf: BASE + 10_000 })), plain(membershipState(records, ctx)))
  }
  assert.ok(checked > 60, `${checked} times checked`)
})

// The same check through a recovery (R11): asked, cancelled, asked again and matured. Notices, cancellations and
// maturings are the witness's statements too, each with its `at`; as of a time before one, it is not yet made.
test('R8 as of every time through a recovery asked, cancelled, asked again and matured: the records cut at that time', () => {
  const rec = { parties: ['g'], k: 1, w: 2 }
  const m2 = membershipId(2, ['a'], genesisOf('a').id, rec)
  const signed = (roots, signers) => signers.map((signer) => ({ kind: 'M', n: 3, roots, prev: m2, rec, signer }))
  let s = history('a', [{ roots: ['a'], rec }])
  s = witness('a', [...s, ...signed(['n'], ['g', 'n'])])
  s = witness('a', [...s, { kind: 'X', record: membershipId(3, ['n'], m2, rec), signer: 'a' }])
  s = tick('a', tick('a', witness('a', [...s, ...signed(['i', 'n'], ['g', 'i', 'n'])])))
  for (let i = 0; i < RMAX; i++) s = tick('a', s)
  for (const k of ['N', 'K', 'U']) assert.ok(s.some((it) => it.kind === k), `the scenario has a ${k}`)
  const { records } = translate('a', s)
  const ctx = { ...CTX_BASE, identity: identityFor('a') }
  const times = [...new Set(s.filter((it) => TIMED.has(it.kind)).map((it) => it.at))].sort((x, y) => x - y)
  for (const t of [...times, ...times.map((x) => x - 1)]) {
    if (BASE + t < 0) continue
    assert.deepEqual(plain(membershipState(records, { ...ctx, asOf: BASE + t })), plain(membershipState(translate('a', before(s, t)).records, ctx)), `as of ${t}`)
    agree('a', before(s, t), `as of ${t}`)
  }
})

test('R8 a root removed by an anchored membership has no authority as of the anchor, and had it before', () => {
  // a and b; then a membership of a alone, signed and anchored at a known time: b's removal
  const settled = history('a', [['a', 'b']])
  const prev = settled.find((it) => it.kind === 'S').outcome
  const proposal = ['a', 'b'].map((signer) => ({ kind: 'M', n: 3, roots: ['a'], prev, signer }))
  const items = witness('a', [...settled, ...proposal])
  const anchor = items.find((it) => it.kind === 'A' && !settled.includes(it))
  assert.ok(anchor, 'the removal is anchored')
  const { records } = translate('a', items)
  const ctx = { ...CTX_BASE, identity: identityFor('a') }
  const letters = (ids) => ids?.map(letterOf).sort()
  assert.deepEqual(letters(authorityAt(records, ctx, BASE + anchor.at - 1)), ['a', 'b'])
  assert.deepEqual(letters(authorityAt(records, ctx, BASE + anchor.at)), ['a'])
  assert.deepEqual(letters(authorityAt(records, ctx, BASE + anchor.at + 100)), ['a'])
})

test('R8 authorityAt is undefined for a frozen or unknown identity; asOf and t must be times', () => {
  // R7's frozen pending scenario, as it builds it
  const settled2 = history('a', [['a', 'b']])
  const prev = settled2.find((it) => it.kind === 'S').outcome
  const proposal = (roots) => roots.map((signer) => ({ kind: 'M', n: 3, roots, prev, signer }))
  const frozen = [...witness('a', [...settled2, ...proposal(['a', 'b', 'c'])]), { kind: 'F', target: `M3{a,b,c}<${prev}`, signer: 'c' }]
  const ctx = { ...CTX_BASE, identity: identityFor('a') }
  assert.equal(membershipState(translate('a', frozen).records, ctx).frozen, true)
  assert.equal(authorityAt(translate('a', frozen).records, ctx, BASE + 10_000), undefined)
  assert.equal(authorityAt({}, ctx, BASE), undefined)                       // no records: unknown identity
  assert.equal(membershipState({}, { ...ctx, asOf: 0 }).ok, false)              // 0 is a time: no records, unknown
  for (const asOf of [-1, 1.5, '1', null]) assert.throws(() => membershipState({}, { ...ctx, asOf }), TypeError, String(asOf))
  for (const t of [-1, 1.5, '1', undefined]) assert.throws(() => authorityAt({}, ctx, t), TypeError, String(t))
  assert.throws(() => authorityAt({}, null, BASE), TypeError)
})
