// The witness service: the witness's decisions (witness.js) behind a small HTTP API, fetch-style (a Request in, a
// Response out), so it runs on Node or any host with the standard Request and Response. Each identity's holding is
// changed only inside `holdings.update`, which serialises changes to one identity; every record the witness signs is
// appended to `log` before the holding that contains it is kept, so nothing is served that the log did not take.
// The log is the transparency log's (Tessera, research/witness-tlog.md); memoryLog stands in for it in tests.
// With a log that publishes checkpoints (one that has `checkpoint`), a head is served only with its place in it: the
// log's published checkpoint, which a log with a witness policy publishes only once cosigned, the head's inclusion
// proof against it and, asked for, the proof that it extends an earlier one (W2). A log that goes back or forks
// from what was served for an identity serves it no head, and says so.
import { verifyConsistency } from '../src/merkle.js'

const ID = /^[0-9a-f]{64}$/
const IDENTITY_PATH = /^\/v1\/identities\/([0-9a-f]{64})\/(records|head)$/
const MAX_BODY = 131072 // bytes: two envelopes of the largest payload, with room
const SUBMITTED = ['root', 'membership', 'contest', 'freeze', 'cancel']
const LISTS = ['roots', 'memberships', 'contests', 'freezes', 'anchors', 'settlements', 'notices', 'cancelled', 'matured']

class Unavailable extends Error {
  constructor (reason) {
    super(`${reason} unavailable`)
    this.reason = reason
  }
}

const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })
const refusal = (status, reason) => json(status, { ok: false, reason })
// Bytes as hex and back, and a checkpoint line's base64 (undefined if it is not 32 bytes).
const hexOf = (b) => b === undefined ? undefined : Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
const bytes = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16))
function base64 (text) {
  try {
    const b = Uint8Array.from(atob(text), (c) => c.charCodeAt(0))
    return b.length === 32 ? b : undefined
  } catch {
    return undefined
  }
}
const isTime = (x) => Number.isSafeInteger(x) && x >= 0

// The request body as UTF-8 text, read only up to `max` bytes: undefined past them, the rest never read.
async function bounded (request, max) {
  const chunks = []
  let n = 0
  const reader = request.body.getReader()
  for (let r = await reader.read(); !r.done; r = await reader.read()) {
    n += r.value.length
    if (n > max) {
      await reader.cancel()
      return undefined
    }
    chunks.push(r.value)
  }
  const all = new Uint8Array(n)
  let at = 0
  for (const c of chunks) { all.set(c, at); at += c.length }
  return new TextDecoder().decode(all)
}

export function witnessService ({ witness, holdings, log, clock, headInterval, maxHeadAge }) {
  if (typeof witness?.admit !== 'function' || typeof holdings?.update !== 'function' || typeof log?.append !== 'function' ||
    typeof clock !== 'function' || !isTime(headInterval)) {
    throw new TypeError('service configuration must hold witness, holdings, log, clock and a non-negative headInterval')
  }
  // With a log that publishes checkpoints, no head is served at maxHeadAge seconds old or more (W2).
  if ((typeof log.checkpoint === 'function' || maxHeadAge !== undefined) && !(isTime(maxHeadAge) && maxHeadAge > headInterval)) {
    throw new TypeError('with a log that publishes checkpoints, maxHeadAge must be a whole number of seconds above headInterval')
  }

  // Appends each text to the log, in order, and gives the index of each; the caller keeps nothing if this throws.
  async function append (texts) {
    const at = []
    try {
      for (const t of texts) at[at.length] = await log.append(t)
    } catch {
      throw new Unavailable('log')
    }
    return at
  }

  // An entry as the log has it. Records signed but not yet known to be logged wait in the entry's outbox; they are
  // appended (again, if need be: the same texts) before anything else is done for the identity, so a lost answer
  // from the log never leads the witness to sign a rival instead.
  // A head waiting in the outbox is kept with the index the log gave it.
  async function settle (entry) {
    if (entry?.outbox === undefined) return entry
    const at = await append(entry.outbox.texts)
    const e = entry.outbox.entry
    const i = e.head === undefined ? -1 : entry.outbox.texts.lastIndexOf(e.head.text)
    return i < 0 ? e : { ...e, head: { ...e.head, index: at[i] } }
  }

  // Runs `step(entry, now)` on the identity's logged entry, inside its update. A step that signs nothing returns
  // { value } or { entry, value }, kept at once; one that signs returns { entry, texts, value }: the entry and texts
  // are kept in the outbox first, then appended, and the value is given only once they are logged.
  // `now` never runs back past the time of what was last signed for the identity, which its entry keeps (`at`), as a
  // CT log's tree heads never go back in time: a clock that steps back signs nothing dated before what it signed.
  async function commit (identity, step) {
    const r = await holdings.update(identity, async (entry) => {
      const e = await settle(entry)
      const at = e?.at ?? 0
      const now = Math.max(clock(), at)
      const s = step(e, now)
      // The checkpoint last served for the identity (W2) is kept through every change, as `at` is.
      if (s.texts === undefined) return { entry: s.entry === undefined ? e : { ...s.entry, at, logged: e?.logged }, value: { done: s.value } }
      return { entry: { ...e, outbox: { entry: { ...s.entry, at: now, logged: e?.logged }, texts: s.texts } }, value: { staged: s.value } }
    })
    if (r.staged === undefined) return r.done
    await holdings.update(identity, async (entry) => ({ entry: await settle(entry) }))
    return r.staged
  }

  // A submitted record, revocation or delegation: decided against the logged records, advanced, logged, then kept.
  // A delegation's logged record (R10) is signed in the decision itself: appended with the rest when it is new.
  // What was due by now is done first, as a tick at this moment would have done it: a record that arrives after a
  // deadline (a recovery's wait, a contest window) is decided after what the deadline brought, not before it.
  function change (identity, decide) {
    return commit(identity, (entry, now) => {
      const due = witness.advance(entry?.held ?? witness.empty(identity), now)
      const r = decide(due.held, now)
      const done = due.signed.map((x) => x.text)
      if (!r.ok) return done.length === 0 ? { value: refusal(422, r.reason) } : { entry: { held: due.held }, texts: done, value: refusal(422, r.reason) }
      const a = witness.advance(r.held, now)
      const texts = [...done, ...(r.fresh ? [r.logged] : []), ...a.signed.map((x) => x.text)]
      const value = json(200, { ok: true, signed: texts, logged: r.logged })
      // Nothing changed (a record already held, a delegation already logged): the entry, and its head, stay as they are.
      // (A held record or a logged delegation that is new, or anything advance signs, makes a new holding.)
      if (entry !== undefined && a.held === entry.held) return { value }
      // Stryker disable next-line ConditionalExpression: equivalent; an empty outbox appends nothing
      return texts.length === 0 ? { entry: { held: a.held }, value } : { entry: { held: a.held }, texts, value }
    })
  }

  // The current head, reused while it is younger than headInterval and nothing has changed since it was signed.
  // With a log that publishes checkpoints (W2), a head the log has not yet published is reused past headInterval
  // too: signing another would only give readers a newer head they cannot be shown either; and so is one published
  // but not yet shown, while younger than maxHeadAge, so that each is shown before it is replaced (a log slower to
  // publish than headInterval would otherwise have every head replaced unshown, and the first stand in for ever).
  async function head (identity, since) {
    const checkpointed = typeof log.checkpoint === 'function'
    const published = checkpointed ? await publishedSize() : undefined
    const v = await commit(identity, (entry, now) => {
      if (entry === undefined) return { value: refusal(404, 'unknown-identity') }
      const h = entry.head
      // (An unread checkpoint, published undefined, compares false: the head is then re-signed for its age as before.)
      // (Without checkpoints nothing is shown as W2 shows it, so none is held back for it.)
      const unshown = checkpointed && h !== undefined && entry.served?.text !== h.text && now - h.at < maxHeadAge
      if (h !== undefined && (now - h.at < headInterval || h.index >= published || unshown)) return { value: h.text }
      const text = witness.head(entry.held, now)
      if (text === undefined) return { value: refusal(409, 'no-head') }
      // The head last served stays, to stand in while this one is unpublished: it says what this one says, but
      // for the time. A change to the holdings makes an entry without it (change(), tick), so it never outlives one.
      return { entry: { held: entry.held, head: { text, at: now }, served: entry.served }, texts: [text], value: text }
    })
    if (typeof v !== 'string') return v // a refusal
    if (!checkpointed) return json(200, { head: v })
    return logged(identity, v, since)
  }

  // The size of the checkpoint the log publishes now; undefined if it cannot be read (logged() then says why).
  async function publishedSize () {
    try {
      return checkpointOf(await log.checkpoint()).size // (none: undefined has no size, and throws)
    } catch { /* unread: undefined */ }
  }

  // A checkpoint's size and root (hex), or undefined if it is not one in the C2SP form.
  function checkpointOf (text) {
    const [, sizeLine, rootLine] = text.split('\n')
    const root = hexOf(base64(rootLine))
    if (!/^(?:0|[1-9][0-9]*)$/.test(sizeLine) || root === undefined) return undefined
    return { size: Number(sizeLine), root }
  }

  // W2: the head with its place in the log, or 503 with why not: `log-behind` or `log-forked` if the log is not an
  // extension of the one last served for this identity (its store lost or replaced: a new tree under the same key is
  // refused by its cosigners too; recovery is a new log key); `unlogged` until a published checkpoint holds it (one
  // cosigned, with a witness policy; B down, none), unless the head it replaced for its age alone, served before,
  // stands in. `since`: a checkpoint size the reader holds, to prove from.
  async function logged (identity, text, since) {
    let r
    try {
      // The identity's entry, which is never removed; its head, unless another has replaced it since (a change).
      const entry = await holdings.get(identity)
      const current = entry.head?.text === text ? entry.head : undefined
      if (current === undefined) return refusal(503, 'unlogged')
      const checkpoint = await log.checkpoint()
      const cp = checkpointOf(checkpoint)
      // Stryker disable next-line ConditionalExpression: equivalent; reading undefined's size throws, which is 503 log too
      if (cp === undefined) return refusal(503, 'log')
      const { size, root } = cp
      const last = entry.logged
      if (last !== undefined) {
        if (size < last.size) return refusal(503, 'log-behind')
        const proof = await log.consistencyProof(last.size, size)
        if (!verifyConsistency({ size1: last.size, size2: size, root1: bytes(last.root), root2: bytes(root), proof })) return refusal(503, 'log-forked')
      }
      // The head served before is in this checkpoint: it was in the one served then, and this one extends that.
      const shown = size > current.index ? current : entry.served
      // None is shown at maxHeadAge old or more (one left from before an idle spell, or a slow log): a reader's own
      // bound exceeds it, so an honest head is never refused for its age. (One kept with no time, by an earlier
      // version, is not shown either.)
      if (shown === undefined || !(clock() - shown.at < maxHeadAge)) return refusal(503, 'unlogged')
      if (since > size) return refusal(409, 'since') // (no since: undefined, which is not greater)
      r = { head: shown.text, index: shown.index, checkpoint, proof: (await log.inclusionProof(shown.index, size)).map(hexOf) }
      if (since !== undefined) r.consistency = (await log.consistencyProof(since, size)).map(hexOf)
      await holdings.update(identity, async (e) => {
        const logged = e.logged === undefined || size > e.logged.size ? { size, root } : e.logged
        // The head served is kept to stand in for its successor, only while the entry still holds it (no change since).
        const served = shown === current && e.head?.text === text ? { text, index: current.index, at: current.at } : e.served
        // A read that brings nothing new writes nothing.
        if (logged === e.logged && served?.text === e.served?.text) return {}
        return { entry: { ...e, logged, served } }
      })
    } catch {
      return refusal(503, 'log')
    }
    return json(200, r)
  }

  async function records (identity) {
    const entry = await holdings.get(identity)
    if (entry === undefined) return refusal(404, 'unknown-identity')
    const out = {}
    for (const k of LISTS) out[k] = entry.held[k]
    out.revocations = entry.held.revocations.map((x) => x.text)
    return json(200, out)
  }

  async function body (request) {
    // Stryker disable next-line StringLiteral: equivalent; any text that is not JSON is refused as json below
    const text = request.body === null ? '' : await bounded(request, MAX_BODY)
    if (text === undefined) return { error: refusal(413, 'too-large') }
    let b
    try {
      b = JSON.parse(text)
    } catch {
      return { error: refusal(400, 'json') }
    }
    // JSON has no other value whose fields are strings: a number, string or array gives undefined for each.
    if (b === null || typeof b.identity !== 'string' || !ID.test(b.identity) || typeof b.text !== 'string') {
      return { error: refusal(400, 'request') }
    }
    return { b }
  }

  async function route (request) {
    const { pathname } = new URL(request.url)
    const m = IDENTITY_PATH.exec(pathname)
    if (m !== null) {
      if (request.method !== 'GET') return refusal(405, 'method')
      if (m[2] === 'records') return records(m[1])
      const since = new URL(request.url).searchParams.get('since')
      if (since !== null && !/^(?:0|[1-9][0-9]*)$/.test(since)) return refusal(400, 'since')
      return head(m[1], since === null ? undefined : Number(since))
    }
    if (pathname !== '/v1/records' && pathname !== '/v1/revocations' && pathname !== '/v1/delegations') return refusal(404, 'not-found')
    if (request.method !== 'POST') return refusal(405, 'method')
    const { b, error } = await body(request)
    if (error !== undefined) return error
    if (pathname === '/v1/records') {
      // R11: a recovery party's signature may come with the party's root record, `root`.
      if (typeof b.type !== 'string' || (b.root !== undefined && typeof b.root !== 'string')) return refusal(400, 'request')
      if (!SUBMITTED.includes(b.type)) return refusal(422, 'type')
      return change(b.identity, (held) => witness.admit(held, b.type, b.text, b.root))
    }
    if (pathname === '/v1/delegations') return change(b.identity, (held, now) => witness.log(held, b.text, now))
    if (b.delegation !== undefined && typeof b.delegation !== 'string') return refusal(400, 'request')
    return change(b.identity, (held, now) => witness.revoke(held, b.text, now, b.delegation))
  }

  // A request: its Response. A failure of the log or the store is 503, and nothing is kept.
  async function handle (request) {
    try {
      return await route(request)
    } catch (e) {
      return refusal(503, e instanceof Unavailable ? e.reason : 'storage')
    }
  }

  // Advances every identity at the clock's time: settlements once windows pass, and anchors they make possible.
  // Returns the texts signed, every one logged. A failure of the log or the store rejects.
  async function tick () {
    const out = []
    for (const identity of await holdings.identities()) {
      out.push(...await commit(identity, (entry, now) => {
        const a = witness.advance(entry.held, now)
        const texts = a.signed.map((x) => x.text)
        return texts.length === 0 ? { value: [] } : { entry: { held: a.held }, texts, value: texts }
      }))
    }
    return out
  }

  return Object.freeze({ handle, tick })
}

// Runs each identity's tasks one at a time, in arrival order; other identities do not wait for it.
export function serial () {
  const queues = new Map()
  return Object.freeze({
    run (identity, task) {
      const run = (queues.get(identity) ?? Promise.resolve()).then(task)
      // The queue is dropped once its last task is done, so identities only named once leave nothing behind.
      const tail = run.catch(() => {}).then(() => { if (queues.get(identity) === tail) queues.delete(identity) })
      queues.set(identity, tail)
      return run
    },
    // Identities with a task queued or running.
    size () { return queues.size },
  })
}

// One process's holdings, gone with it: changes to one identity run one at a time, in arrival order. For tests and
// demonstrations; witness/holdings.js keeps them in a file.
export function memoryHoldings () {
  const entries = new Map()
  const queue = serial()
  return Object.freeze({
    async get (identity) { return entries.get(identity) },
    async identities () { return [...entries.keys()] },
    update (identity, fn) {
      return queue.run(identity, async () => {
        const r = await fn(entries.get(identity))
        if (r.entry !== undefined) entries.set(identity, r.entry)
        return r.value
      })
    },
    inFlight: queue.size,
  })
}

// An append-only list standing in for the transparency log.
export function memoryLog () {
  const list = []
  return Object.freeze({
    async append (text) { list.push(text) },
    entries () { return [...list] },
  })
}
