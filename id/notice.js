// The notice of a pending change (SPEC §8): what the identity's other devices are told while a membership change
// waits out the witness's contest window (R4), read from the records the witness holds for the identity, which are
// untrusted (SPEC §1) and read as the core read them. One wording, for the id page and any other page that shows it
// (./notice). Not core: it words a time for a person, from a clock it is given.
import { open } from '../src/envelope.js'
import { checkRoot, identityOf } from '../src/root.js'

// What the notice of a pending change says (SPEC §8): what it does, and when it takes effect (inTime), from `window`
// (the witness's contest window, seconds, or null where the page is given none: then no time) and `now` (ms).
export function noticeOf ({ at, added, removed, recovery }, window, now) {
  const what = recovery ? 'A recovery of this identity is taking effect.'
    : added.length > 0 && removed.length === 0 ? 'A device is being added to your identity.'
      : removed.length > 0 && added.length === 0 ? 'A device is being removed from your identity.'
        : added.length > 0 ? "Your identity's devices are being changed." : 'A change to your identity is under way.'
  if (window === null || at === undefined) return { what, when: '' }
  const signs = what === 'A device is being added to your identity.' // what an added device waits for is to sign in
  return { what, when: inTime(at + window, now, signs ? ['It can sign in in about', 'It can sign in from'] : ['It takes effect in about', 'It takes effect on']) }
}

// What the passkey a recovery under notice would make the identity's is told of it (R11), for `state` as
// membershipState gives it: that it is not ready here yet, and when it is, from the same end as recoveryNoticeOf (the
// notice's time and the designation's window); nothing of stopping it, which only a root the identity has now can do.
// null when there is none.
export function recoveryIncomingOf (state, now) {
  if (state.recovering === null) return null
  return { what: 'Not ready on this computer yet.', when: inTime(state.recovering.at + state.recovery.window, now, ['Ready in about', 'Ready on']) }
}

// What the notice of a recovery under notice says (R11), for `state` as membershipState gives it: that it is under
// way, and when it takes effect unless a root the identity has now cancels it (its notice period, the designation's
// window, from the witness's notice); null when there is none. Once it matures it is a pending change (noticeOf).
export function recoveryNoticeOf (state, now) {
  if (state.recovering === null) return null
  return { what: 'Your account is being reset.',
    when: inTime(state.recovering.at + state.recovery.window, now, ['Unless you stop it, that happens in about', 'Unless you stop it, that happens on']) }
}

// `end` (seconds) in a person's terms from `now` (ms): within the hour, in minutes, rounded up and never fewer than
// one (the witness acts at its first pass after, so "about"); later, the day and time, in the page's zone.
function inTime (end, now, [soon, later]) {
  const left = end - now / 1000
  if (left < 3600) {
    const m = Math.max(1, Math.ceil(left / 60))
    return `${soon} ${m} minute${m === 1 ? '' : 's'}.`
  }
  return `${later} ${new Date(end * 1000).toLocaleString('en-GB', { weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}.`
}

// The change pending in `state` (R4), from the records the witness holds for `identity`: when the witness anchored it
// (its contest window runs from then), the roots it adds and removes, and whether it is a recovery the witness said
// had matured (R11); null when nothing is pending. Each record is read as the core read it, whose state this is.
export function pendingChange (records, state, identity, rpId) {
  if (!state.pending) return null
  // Stryker disable next-line ArrayDeclaration: equivalent; a stray element is not a record and is ignored
  const texts = (key) => Array.isArray(records[key]) ? records[key] : []
  const said = (type, key) => {
    for (const t of texts(key)) {
      try {
        const x = open(t, type)
        if (x.body.record === state.membership) return x.body.at
      } catch {} // not a record of that type: not the one asked for
    }
  }
  const before = rootsOf(records, state.settled, identity, rpId)
  return { at: said('anchor', 'anchors'), added: state.roots.filter((r) => !before.includes(r)),
    removed: before.filter((r) => !state.roots.includes(r)), recovery: said('matured', 'matured') !== undefined }
}

// The roots of `identity`'s membership `id`, from the records the witness holds for it (untrusted, SPEC §1): the
// first membership, whose id is the identity's, has the root the identity is named from; any other is the
// membership record of that id, which is its payload's hash, so a record found under it is that membership.
export function rootsOf (records, id, identity, rpId) {
  // Stryker disable next-line ArrayDeclaration: equivalent; a stray element is no root record and no membership
  const texts = (key) => Array.isArray(records[key]) ? records[key] : []
  if (id === identity) {
    for (const t of texts('roots')) {
      const r = checkRoot(t, { rpId })
      if (r.ok && identityOf(r.id) === identity) return [r.id]
    }
  }
  for (const t of texts('memberships')) {
    try {
      const m = open(t, 'membership')
      if (m.id === id) return Array.from(m.body.roots)
    } catch {} // not a membership record: not the one asked for
  }
  throw new Error('the witness holds no record of that membership')
}
