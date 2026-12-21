// W2 through the runnable id origin (deploy/id-origin.mjs) and its HTTP server, not the service alone: with a
// transparency log (Tessera, cosigned by omniwitness), a head is served with its place in a cosigned checkpoint, a
// reader that holds a checkpoint asks ?since= for it and is given a consistency proof that verifyLoggedHead accepts,
// and a since that is no size, or is past the log, is refused. MUID_ID_ORIGIN_IMPL runs a broken twin instead.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { p256 } from '@noble/curves/nist.js'
import { envelope, root as rootModule, verifier as verifierModule, logged as loggedModule } from '../impl.mjs'
import { startLog } from '../log/tessera.mjs'

const IMPL = process.env.MUID_ID_ORIGIN_IMPL ? pathToFileURL(process.env.MUID_ID_ORIGIN_IMPL).href : '../../deploy/id-origin.mjs'
const { configuration, start } = await import(IMPL)
const { verifyLoggedHead } = loggedModule

const hex = (b) => Buffer.from(b).toString('hex')
const quiet = { log: () => {} }
const rootOf = () => {
  const pub = '04' + hex(p256.getPublicKey(p256.utils.randomSecretKey(), false).subarray(1))
  const text = envelope.wrap(envelope.seal('root', { pub, rp_id: 'localhost' }).payload)
  return { text, identity: rootModule.identityOf(rootModule.checkRoot(text, { rpId: 'localhost' }).id) }
}

test('a head through the origin, logged and cosigned: its since reaches the witness, and the consistency it gets back is accepted', { timeout: 300_000 }, async () => {
  const l = await startLog({ witnessed: true })
  const data = mkdtempSync(join(tmpdir(), 'muid-id-origin-'))
  let s
  try {
    s = await start(configuration({ MUID_ORIGIN: 'http://localhost:8080', MUID_DATA: data, MUID_PORT: '0', MUID_LOG_URL: l.url }), quiet)
    const post = async (r) => assert.equal((await (await fetch(s.url + '/witness/v1/records', { method: 'POST', body: JSON.stringify({ identity: r.identity, type: 'root', text: r.text }) })).json()).ok, true)
    const a = rootOf()
    await post(a)
    const v = verifierModule.verifier({ rpId: 'localhost', origin: 'http://localhost:8080', audience: 'https://app.example', witnessKeys: s.witnessKeys, skew: 60, maxLifetime: 2_592_000, maxStaleness: 86_400, maxClaimAge: 300 })
    const ctx = () => ({ verifier: v, call: { now: Math.floor(Date.now() / 1000), scope: 'x', revoked: [] },
      log: { origin: l.origin, log: l.vkey, cosigners: [l.cosigner], quorum: 1 }, maxCosignAge: 900, now: Math.floor(Date.now() / 1000), skew: 60 })
    // Served once a cosigned checkpoint holds it (503 unlogged until then).
    const read = async (query, done) => {
      for (let i = 0; i < 600; i++) {
        const r = await fetch(s.url + `/witness/v1/identities/${a.identity}/head${query}`)
        const body = await r.json()
        if (r.status === 200 && done(body)) return body
        assert.ok(r.status === 200 || (r.status === 503 && body.reason === 'unlogged'), JSON.stringify([r.status, body]))
        await new Promise((resolve) => setTimeout(resolve, 100))
      }
      throw new Error('no head of the kind waited for')
    }
    const first = await read('', () => true)
    const held = verifyLoggedHead(first, ctx())
    assert.equal(held.ok, true, JSON.stringify(held))
    // Another identity's root grows the log; the reader asks from the checkpoint it holds.
    await post(rootOf())
    const since = held.checkpoint.size
    const second = await read(`?since=${since}`, (b) => b.consistency !== undefined && b.consistency.length > 0)
    const next = verifyLoggedHead(second, { ...ctx(), last: held.checkpoint })
    assert.equal(next.ok, true, JSON.stringify(next))
    assert.ok(next.checkpoint.size > since)
    // Without its proof the same answer does not extend what the reader holds.
    const bare = verifyLoggedHead({ ...second, consistency: undefined }, { ...ctx(), last: held.checkpoint })
    assert.deepEqual([bare.ok, bare.reason], [false, 'consistency'])
    // A since that is no size, or is past the log, is refused, by the witness.
    for (const [query, status] of [['?since=abc', 400], ['?since=01', 400], [`?since=${next.checkpoint.size + 1000}`, 409]]) {
      const r = await fetch(s.url + `/witness/v1/identities/${a.identity}/head${query}`)
      assert.deepEqual([r.status, await r.json()], [status, { ok: false, reason: 'since' }], query)
    }
  } finally {
    await s?.close()
    await l.stop()
    rmSync(data, { recursive: true, force: true })
  }
})
