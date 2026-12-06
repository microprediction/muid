// The tags a run's processes carry, given to Chrome on its command line. Chrome on macOS shows ps none of its
// environment, so a tag it inherits there cannot find it: a run killed before its tests closed their browser (by its
// slot's cap, by hand, or forced to exit past a close that never returned) left it running for days, the slot's sweep
// (a machine's own slot sweep, SLOT_RUN) and tests/meta/suite.mjs (MUID_SUITE_RUN) none the wiser. On its command line ps shows
// it, and both find it there. Chrome ignores a switch it does not know; Playwright's Firefox and WebKit are not given it.
export const runTags = () => ['SLOT_RUN', 'MUID_SUITE_RUN']
  .filter((k) => typeof process.env[k] === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(process.env[k]))
  .map((k) => `--muid-run=${k}=${process.env[k]}`)
