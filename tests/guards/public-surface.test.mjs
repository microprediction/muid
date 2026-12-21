// The package's public surface is what package.json's `exports` names, and nothing else: each entry and every name
// it exports is listed here, so a name cannot be added, renamed or removed without this file saying so.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'))

const SURFACE = {
  './verifier': ['verifier'],
  './receipt': ['verifyReceipt'],
  './logged': ['verifyLoggedHead'],
  './checkpoint': ['verifyCheckpoint', 'verifyNote'],
  './merkle': ['leafHash', 'verifyConsistency', 'verifyInclusion'],
  './envelope': ['EnvelopeError', 'MAX_PAYLOAD', 'open', 'seal', 'signedBytes', 'wrap'],
  './encoding': ['EncodingError', 'MAX_BYTES', 'MAX_DEPTH', 'decode', 'encode'],
  './origin': ['isCanonicalOrigin'],
  './root': ['agentIdOf', 'checkRoot', 'fingerprint', 'identityOf', 'rootIdOf'],
  // A delegation checked as the verifier's F5 checks it, but alone: for a reader that holds a delegation a write
  // carried, and asks whether it was valid when that write was logged (a store's DEVICEBOUND, threeza#723's reader).
  './delegation': ['checkDelegation'],
  // The decision function (SPEC §6), for a page that reads an identity's records itself: its settled and pending
  // memberships, its designation and a recovery under notice, the witness's statements checked under its keys.
  './membership': ['MAX_RECORDS', 'MAX_RECOVERY_WINDOW', 'MAX_REVOKED', 'MIN_RECOVERY_WINDOW', 'authorityAt', 'headOf', 'isMembership', 'membershipState', 'recoveryCommitment'],
  // The notice of a pending change (SPEC §8), one wording for the id page and any other page that shows it.
  './notice': ['noticeOf', 'pendingChange', 'recoveryIncomingOf', 'recoveryNoticeOf', 'rootsOf'],
  './ed25519': ['checkEd25519', 'checkEd25519Key'],
  './adapter': ['relyingParty'],
  './adapter/stores': ['memoryStore', 'sqliteStore'],
  // A worker's side (SPEC §8): not core, and trusted by no verifier.
  './worker': ['accept', 'claim', 'enrol', 'newKey', 'request', 'subjectOf'],
  './witness': ['witness'],
  './witness/service': ['memoryHoldings', 'memoryLog', 'serial', 'witnessService'],
  './witness/holdings': ['sqliteHoldings'],
  './witness/log': ['tesseraLog', 'tileIndex'],
  // Test support (SPEC §7): not for production, and outside what version 1 holds stable.
  './testing': ['testIdentity', 'testLog'],
}

test('the entries are these, each a file of the package, and no path outside them resolves', async () => {
  assert.deepEqual(Object.keys(pkg.exports), Object.keys(SURFACE))
  for (const target of Object.values(pkg.exports)) assert.match(target, /^\.\/((src|adapter|witness|worker|testing)\/[a-z0-9-]+|id\/notice)\.js$/)
  await assert.rejects(import(pkg.name + '/src/verifier.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
  await assert.rejects(import(pkg.name), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
})

test('each entry, imported by the package\'s name as a consumer does, exports exactly its names', async () => {
  for (const [entry, names] of Object.entries(SURFACE)) {
    const m = await import(pkg.name + entry.slice(1))
    assert.deepEqual(Object.keys(m).sort(), names, entry)
  }
})
