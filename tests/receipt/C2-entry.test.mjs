// SPEC §6 C2 (proposal), a log's own entry form: where the caller pins a prefix (ctx.entry), the log's entry is that
// prefix, then the receipt's SHA-256, then bytes of the log's own; the entry is presented with the receipt and is
// what the inclusion proof is checked against. One log, one form: required there, refused anywhere else.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { receipt as receiptModule } from '../impl.mjs'
import { receiptText, logged, BODY, CTX, NOW, SERVICE, id } from './helpers.mjs'

const { verifyReceipt } = receiptModule
const plain = (r) => JSON.parse(JSON.stringify(r))
const refused = (reason) => ({ ok: false, reason })
const PREFIX = 'log.example/leaf/2'
const WITH = Object.freeze({ ...CTX, entry: { prefix: PREFIX } })
const sha = (text) => createHash('sha256').update(Buffer.from(text, 'utf8')).digest()
const TAIL = Uint8Array.from({ length: 144 }, (_, i) => (i * 7) % 256) // the log's own bytes, opaque here
const form = (text = receiptText(), tail = TAIL, prefix = PREFIX) => new Uint8Array(Buffer.concat([Buffer.from(prefix, 'utf8'), sha(text), tail]))
const OTHERS = ['other entry 1', 'other entry 2', 'other entry 3', 'other entry 4']

// The entry logged at index 2, among others, and what its holder presents.
function given (entry = form(), text = receiptText()) {
  const { checkpoint, proof, index } = logged([...OTHERS.slice(0, 2), entry, ...OTHERS.slice(2)], 2)
  return { receipt: text, checkpoint, proof, index, entry }
}

test('an entry in the log\'s own form is accepted, whatever follows the hash', () => {
  const accepted = { ok: true, service: SERVICE, identity: id('1'), delegation: id('2'), claim: id('3'), at: NOW - 100, existedBy: NOW - 40 }
  assert.deepEqual(plain(verifyReceipt(given(), WITH)), accepted)
  assert.equal(verifyReceipt(given(form(undefined, new Uint8Array(0))), WITH).ok, true, 'nothing after the hash')
  assert.equal(verifyReceipt(given(form(undefined, Uint8Array.of(0))), WITH).ok, true, 'one byte after it')
  assert.equal(verifyReceipt({ ...given(), entry: Buffer.from(form()) }, WITH).ok, true, 'a Buffer, which is a Uint8Array')
  const one = { ...CTX, entry: { prefix: '!' } }
  assert.equal(verifyReceipt(given(form(undefined, TAIL, '!')), one).ok, true, 'a prefix of one character')
  const long = '~'.repeat(64)
  assert.equal(verifyReceipt(given(form(undefined, TAIL, long)), { ...CTX, entry: { prefix: long } }).ok, true, 'a prefix of 64')
})

test('entry: refused when it is not the prefix and then this receipt\'s hash', () => {
  const good = form()
  const n = Buffer.byteLength(PREFIX)
  const flip = (i) => { const b = good.slice(); b[i] ^= 1; return b }
  for (const [name, entry] of [
    ['none presented', undefined], ['text, not bytes', Buffer.from(good).toString('latin1')], ['a plain array', [...good]],
    ['the first byte of the prefix', flip(0)], ['the last byte of the prefix', flip(n - 1)],
    ['the first byte of the hash', flip(n)], ['the last byte of the hash', flip(n + 31)],
    ['one byte short of the hash', good.slice(0, n + 31)], ['the prefix alone', good.slice(0, n)], ['empty', new Uint8Array(0)],
    ['another log\'s prefix', form(undefined, TAIL, 'log.example/leaf/3')],
    ['another receipt\'s hash', form(receiptText({ ...BODY, at: NOW - 101 }))],
    ['the receipt\'s own text', new Uint8Array(Buffer.from(receiptText(), 'utf8'))],
  ]) {
    // Logged as presented, so only the form decides.
    const g = entry === undefined ? { ...given(), entry: undefined } : given(entry)
    assert.deepEqual(plain(verifyReceipt(g, WITH)), refused('entry'), name)
  }
})

test('entry: refused where the caller pins no form, so the log\'s entry is the receipt\'s text', () => {
  const text = receiptText()
  const { checkpoint, proof, index } = logged([...OTHERS.slice(0, 2), text, ...OTHERS.slice(2)], 2)
  const plainForm = { receipt: text, checkpoint, proof, index }
  assert.equal(verifyReceipt(plainForm, CTX).ok, true)
  for (const entry of [form(), new Uint8Array(Buffer.from(text, 'utf8')), null, 'x']) {
    assert.deepEqual(plain(verifyReceipt({ ...plainForm, entry }, CTX)), refused('entry'), String(entry))
  }
  assert.deepEqual(plain(verifyReceipt(plainForm, WITH)), refused('entry'), 'the receipt\'s text where a form is pinned')
})

test('inclusion: an entry in the right form must still be the one logged at index', () => {
  const g = given()
  assert.deepEqual(plain(verifyReceipt({ ...g, entry: form(undefined, TAIL.slice(1)) }, WITH)), refused('inclusion'), 'another tail')
  assert.deepEqual(plain(verifyReceipt({ ...g, index: 3 }, WITH)), refused('inclusion'), 'another index')
})

test('entry comes after the checkpoint and before inclusion', () => {
  const g = { ...given(), entry: new Uint8Array(0) }
  assert.deepEqual(plain(verifyReceipt({ ...g, checkpoint: 'x' }, WITH)), refused('checkpoint'))
  assert.deepEqual(plain(verifyReceipt({ ...g, index: 3 }, WITH)), refused('entry'))
})

test('the entry is read once and copied before it is checked', () => {
  let reads = 0
  const g = given()
  const once = { ...g, get entry () { reads++; return g.entry } }
  assert.equal(verifyReceipt(once, WITH).ok, true)
  assert.equal(reads, 1)
})

test('a malformed entry configuration is a programming error', () => {
  const g = given()
  for (const [name, entry] of [
    ['null', null], ['a string', PREFIX], ['no prefix', {}], ['an empty prefix', { prefix: '' }], ['a prefix of 65', { prefix: 'a'.repeat(65) }],
    ['a space', { prefix: 'a b' }], ['a newline', { prefix: 'a\n' }], ['a control character', { prefix: '\x7f' }],
    ['not ASCII', { prefix: 'é' }], ['a number', { prefix: 2 }],
  ]) {
    assert.throws(() => verifyReceipt(g, { ...CTX, entry }), { name: 'TypeError', message: /prefix of 1 to 64 printable ASCII/ }, name)
  }
  let reads = 0
  const counted = { get prefix () { reads++; return PREFIX } }
  assert.equal(verifyReceipt(g, { ...CTX, entry: counted }).ok, true)
  assert.equal(reads, 1, 'the prefix read once')
})
