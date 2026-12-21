// W2: a head as a witness serves it with its place in the witness's transparency log, cosigned by an outside
// witness (research/witness-tlog.md §2; SPEC §4). The head alone is the witness's word. Its inclusion in a checkpoint
// the pinned cosigners signed recently, and that checkpoint's consistency with the largest one this reader has
// accepted, mean the witness can show this reader no history the cosigners did not see, no history behind one it
// showed it before, and no head older than the window. Two readers can then disagree only if the cosigners signed
// two histories, which a cosigner that checks consistency does not (WitnessCosign.tla).
import { verifyCheckpoint } from './note.js'
import { verifyInclusion, verifyConsistency, leafHash } from './merkle.js'
import { fromHex, refuse, accept } from './bytes.js'
import { isHex, isTime } from './attestation.js'

const { apply } = Reflect
const { freeze } = Object
const { isArray } = Array
const { isSafeInteger } = Number
const encodeText = TextEncoder.prototype.encode
const UTF8 = new TextEncoder()
const HASH = /^[0-9a-f]{64}$/
// A proof of a tree of up to 2^63 entries has at most 63 hashes; more is no proof.
const MAX_PROOF = 64

function readContext (ctx) {
  if (typeof ctx !== 'object' || ctx === null) throw new TypeError('context must be an object')
  const { verifier, call, log, maxCosignAge, now, skew, last } = ctx // each read once
  if (typeof verifier?.verifyHead !== 'function') throw new TypeError('context must hold a verifier')
  if (typeof log !== 'object' || log === null) throw new TypeError('context must hold the log configuration')
  const { origin, log: key, cosigners, quorum } = log
  const checkpoint = { origin, log: key, cosigners, quorum, now, skew }
  // Stryker disable next-line StringLiteral: equivalent; any note serves, since only the configuration is checked
  verifyCheckpoint('', checkpoint) // throws for a malformed configuration
  if (quorum < 1) throw new TypeError('a logged head needs at least one cosigner: the witness alone proves nothing here')
  if (!isTime(maxCosignAge)) throw new TypeError('maxCosignAge must be a non-negative integer of seconds')
  let held
  if (last !== undefined) {
    const { size, root } = { ...last } // null and primitives give no fields, and fail below
    if (!isTime(size) || !isHex(HASH, root)) throw new TypeError('last must be { size, root } of a checkpoint accepted before')
    held = { size, root: fromHex(root) }
  }
  return { verifier, call, checkpoint, quorum, maxCosignAge, now, last: held }
}

// Hex hashes as served, as bytes; undefined if any is not one, or there are too many.
function hashes (list) {
  if (!isArray(list)) return undefined
  const n = list.length // read once, and an array length
  if (!(isSafeInteger(n) && n >= 0 && n <= MAX_PROOF)) return undefined
  const out = []
  for (let i = 0; i < n; i++) {
    const h = list[i]
    if (!isHex(HASH, h)) return undefined
    out[i] = fromHex(h)
  }
  return out
}

// { head, index, checkpoint, proof, consistency? } as the witness serves them: the head's fields, as verifyHead gives
// them, and the checkpoint accepted ({ size, root }), to keep as `last` for the next call; or a refusal: verifyHead's
// own, `checkpoint` (not signed by the log, or not cosigned by the quorum), `cosigned-stale` (fewer than the quorum
// of cosignatures within maxCosignAge of now), `inclusion`, or `consistency` (not an extension of `last`: behind it,
// or a fork of it).
export function verifyLoggedHead (given, ctx) {
  if (typeof given !== 'object' || given === null) throw new TypeError('given must be an object')
  const c = readContext(ctx)
  const { head, index, checkpoint, proof, consistency } = given // each read once
  const h = c.verifier.verifyHead(head, c.call)
  if (!h.ok) return h
  const cp = verifyCheckpoint(checkpoint, c.checkpoint)
  if (!cp.ok) return refuse('checkpoint')
  // The quorum's latest cosignatures, the times ascending: the quorum-th latest must be within the window.
  if (cp.times[cp.times.length - c.quorum] < c.now - c.maxCosignAge) return refuse('cosigned-stale')
  const path = hashes(proof)
  const root = fromHex(cp.root)
  // (A proof that is no hashes is undefined, which verifyInclusion refuses, as verifyConsistency does below.)
  if (!verifyInclusion({ leafHash: leafHash(apply(encodeText, UTF8, [head])), index, size: cp.size, proof: path, root })) {
    return refuse('inclusion')
  }
  if (c.last !== undefined) {
    const extends_ = hashes(consistency ?? [])
    if (!verifyConsistency({ size1: c.last.size, size2: cp.size, root1: c.last.root, root2: root, proof: extends_ })) {
      return refuse('consistency')
    }
  }
  const { ok: _, ...fields } = h
  return accept({ ...fields, checkpoint: freeze({ size: cp.size, root: cp.root }) })
}
