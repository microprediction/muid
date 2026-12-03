// tests/meta/suite.mjs ends a suite with everything it started. A suite here is a process that opens Chrome, as the
// page's tests do, and then never finishes; a twin harness ends such a suite when it hangs, and whatever it runs when
// it is itself told to stop. Its browser is hung (stopped), as the ones left running for days were: a browser that is
// not may close by itself once the process that opened it is gone, on some platforms and not others.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { execFileSync } from 'node:child_process'
import { start, end } from '../meta/suite.mjs'

// A suite that opens a browser, hangs it, and says its pid, and a harness that runs it; `done()` removes them.
function scripts () {
  const dir = mkdtempSync(join(tmpdir(), 'muid-suite-end-'))
  const suite = join(dir, 'suite.mjs')
  const harness = join(dir, 'harness.mjs')
  writeFileSync(suite, `import { chromium } from ${JSON.stringify(import.meta.resolve('playwright-core'))}
const browser = await chromium.launchServer({ channel: 'chrome', headless: true }) // started as launch starts it
process.kill(browser.process().pid, 'SIGSTOP') // hung: it does nothing more, whatever becomes of this process
console.log('browser', browser.process().pid)
setInterval(() => {}, 1000)
`)
  writeFileSync(harness, `import { start } from ${JSON.stringify(import.meta.resolve('../meta/suite.mjs'))}
start([${JSON.stringify(suite)}], { stdio: ['ignore', 'inherit', 'inherit'] })
setInterval(() => {}, 1000)
`)
  return { suite, harness, done: () => rmSync(dir, { recursive: true, force: true }) }
}

const alive = (pid) => { try { process.kill(pid, 0); return true } catch { return false } }
const gone = async (pid) => { for (let i = 0; i < 200 && alive(pid); i++) await new Promise((resolve) => setTimeout(resolve, 50)); return !alive(pid) }
// The pid of the browser the process opened, once it says it has.
const browserOf = (child) => new Promise((resolve, reject) => {
  let out = ''
  child.stdout.on('data', (d) => {
    out += d
    const m = /^browser (\d+)$/m.exec(out)
    if (m !== null) resolve(Number(m[1]))
  })
  child.on('close', () => reject(new Error(`ended before it opened a browser: ${out}`)))
})

test('a suite is ended with the browser it opened; killing its process group alone leaves the browser running', { timeout: 120_000 }, async () => {
  const s = scripts()
  try {
    // The control: the group killed outright, as the harnesses did, and the browser is still running.
    const before = start([s.suite], { stdio: ['ignore', 'pipe', 'inherit'] })
    const left = await browserOf(before)
    process.kill(-before.pid, 'SIGKILL')
    assert.equal(await gone(before.pid), true)
    assert.equal(alive(left), true, 'the browser outlives its group')
    process.kill(left, 'SIGKILL')
    assert.equal(await gone(left), true)
    // Ended: the suite and its browser.
    const child = start([s.suite], { stdio: ['ignore', 'pipe', 'inherit'] })
    const browser = await browserOf(child)
    assert.equal(alive(browser), true)
    end(child)
    assert.deepEqual([await gone(child.pid), await gone(browser)], [true, true])
  } finally { s.done() }
})

test('a harness told to stop ends the suite it runs, and the browser that suite opened', { timeout: 120_000 }, async () => {
  const s = scripts()
  try {
    const harness = start([s.harness], { stdio: ['ignore', 'pipe', 'inherit'] }) // and ended, should this test fail
    const browser = await browserOf(harness)
    harness.kill('SIGTERM')
    assert.equal(await gone(harness.pid), true)
    assert.equal(await gone(browser), true, 'the browser is ended with the harness')
  } finally { s.done() }
})

// A suite that ends by itself without closing its browser (killed alone, or forced to exit past a close that never
// returned: the browsers left running on the Studio, 2026-12-02, from runs killed by their slot or by hand). Its tree
// is gone, so its browser is found by the suite's tag on the browser's command line (tests/meta/tags.mjs), and what
// shares that browser's profile (its crash handler, in a group of its own) goes with it.
test('a suite killed alone, its browser open: what carries its tag, and what shares that browser\'s profile, is killed', { timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), 'muid-suite-tag-'))
  const suite = join(dir, 'suite.mjs')
  writeFileSync(suite, `import { chromium } from ${JSON.stringify(import.meta.resolve('playwright-core'))}
import { runTags } from ${JSON.stringify(import.meta.resolve('../meta/tags.mjs'))}
await chromium.launch({ channel: 'chrome', headless: true, args: runTags() })
console.log('tag', process.env.MUID_SUITE_RUN)
setInterval(() => {}, 1000)
`)
  const ps = () => execFileSync('ps', ['-axww', '-o', 'pid=,command='], { encoding: 'utf8' }).split('\n').map((l) => /^\s*(\d+)\s(.*)$/.exec(l)).filter((m) => m !== null)
  try {
    const child = start([suite], { stdio: ['ignore', 'pipe', 'inherit'] })
    const tag = await new Promise((resolve, reject) => {
      let out = ''
      child.stdout.on('data', (d) => { out += d; const m = /^tag (\S+)$/m.exec(out); if (m !== null) resolve(m[1]) })
      child.on('close', () => reject(new Error(`ended before it opened a browser: ${out}`)))
    })
    const tagged = ps().filter((m) => m[2].includes(`--muid-run=MUID_SUITE_RUN=${tag}`))
    assert.equal(tagged.length >= 1, true, 'the browser carries the suite\'s tag')
    const profile = /--user-data-dir=(\S+)/.exec(tagged[0][2])[1]
    const shared = ps().filter((m) => m[2].includes(profile)).map((m) => Number(m[1]))
    for (const pid of shared) process.kill(pid, 'SIGSTOP') // hung, as the ones left were
    process.kill(child.pid, 'SIGKILL') // the suite alone: its browser is not in its group
    assert.equal(await gone(child.pid), true)
    for (const pid of shared) assert.equal(await gone(pid), true, `${pid} is killed with the suite`)
    assert.deepEqual(ps().filter((m) => m[2].includes(profile)), [])
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
