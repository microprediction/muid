// SPEC §12 and TESTING.md §6: the logged-head suite must fail against every broken twin, and pass against the real module
// run through the same harness. Twins are generated from src/logged.js by one targeted change each (W2).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, mkdtempSync, rmSync, readdirSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { tmpdir, availableParallelism } from 'node:os'
import { join } from 'node:path'

// A test that never ends under a twin fails (the twin is caught) instead of holding the harness open.
const TEST_TIMEOUT = 300_000

const SRC = new URL('../../src/logged.js', import.meta.url)
const SUITE = [new URL('../logged/L2-logged-heads.test.mjs', import.meta.url).pathname]

// A twin lives outside the repository, so its imports are made absolute.
const IMPORTS = ['note', 'merkle', 'bytes', 'attestation'].map((m) => ["from './" + m + ".js'", "from '" + new URL('../../src/' + m + '.js', import.meta.url).href + "'"])

// [name, bug class, [find, replace] pairs]
const TWINS = [
  ['head-unchecked', "the head's own refusal is passed over", [['  if (!h.ok) return h\n', '']]],
  ['checkpoint-ignored', "the checkpoint's verdict is ignored", [["  if (!cp.ok) return refuse('checkpoint')\n", '']]],
  ['stale-accepted', 'cosignatures older than the window are accepted (a removal hidden behind a stale head)', [["  if (cp.times[cp.times.length - c.quorum] < c.now - c.maxCosignAge) return refuse('cosigned-stale')\n", '']]],
  ['window-exclusive', 'a cosignature exactly at the window is refused', [['< c.now - c.maxCosignAge)', '<= c.now - c.maxCosignAge)']]],
  ['inclusion-skipped', 'a head need not be in the checkpoint', [["    return refuse('inclusion')\n", '']]],
  ['consistency-skipped', 'a checkpoint need not extend the last one accepted (a reader taken back)', [["      return refuse('consistency')\n", '']]],
  ['consistency-optional', 'a checkpoint given with no consistency proof is taken as extending the last', [['  if (c.last !== undefined) {', '  if (c.last !== undefined && consistency !== undefined) {']]],
  ['quorum-zero', 'a head is accepted on the witness\'s word alone, with no cosigner', [['  if (quorum < 1) throw', '  if (false) throw']]],
]

function run (implPath) {
  const { NODE_TEST_CONTEXT, ...env } = process.env
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ['--test', '--test-reporter=tap', `--test-timeout=${TEST_TIMEOUT}`, ...SUITE], {
      env: { ...env, MUID_LOGGED_IMPL: implPath ?? '', FC_RUNS: '100' },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let out = ''
    child.stdout.on('data', (d) => { out += d })
    child.stderr.on('data', (d) => { out += d })
    child.on('close', (code) => {
      const count = (k) => Number((out.match(new RegExp(`^# ${k} (\\d+)`, 'm')) ?? [])[1] ?? NaN)
      resolve({ code, pass: count('pass'), fail: count('fail'), failed: (out.match(/^\s*not ok \d+ - .+$/gm) ?? []).map((l) => l.trim()) })
    })
  })
}

const source = readFileSync(SRC, 'utf8')
const dir = mkdtempSync(join(tmpdir(), 'muid-logged-twins-'))

function generate (name, edits) {
  let text = source
  for (const [find, replace] of [...IMPORTS, ...edits]) {
    const n = text.split(find).length - 1
    assert.equal(n, 1, `twin ${name}: target must occur exactly once in src/logged.js, found ${n}: ${JSON.stringify(find)}`)
    text = text.replace(find, () => replace)
  }
  const path = join(dir, `${name}.js`)
  writeFileSync(path, text)
  return path
}

test('logged-head broken twins', { timeout: 600_000 }, async (t) => {
  try {
    await t.test('control: an unmodified copy, run from outside the repository, passes', async () => {
      const r = await run(generate('control', []))
      assert.equal(r.code, 0, `control: exit ${r.code}, ${r.fail} failing${r.failed?.length ? ': ' + r.failed.join('; ') : ''}`)
      assert.ok(r.pass >= 6, `control: only ${r.pass} tests ran`)
    })

    const jobs = TWINS.map(([name, why, edits]) => [name, why, generate(name, edits)])
    assert.equal(jobs.length, 8, 'twin count')
    const results = []
    const queue = [...jobs]
    const workers = Math.max(1, Math.floor(availableParallelism() / 4))
    await Promise.all(Array.from({ length: workers }, async () => {
      for (let job = queue.shift(); job; job = queue.shift()) {
        const [name, why, path] = job
        results.push([name, why, await run(path)])
      }
    }))
    results.sort((a, b) => jobs.findIndex((j) => j[0] === a[0]) - jobs.findIndex((j) => j[0] === b[0]))
    for (const [name, why, r] of results) {
      await t.test(`twin ${name} is caught (${why})`, () => {
        assert.notEqual(r.code, 0, `the suite passed against twin ${name}`)
        assert.ok(r.pass > 0 && r.fail > 0, `twin ${name}: the suite did not run normally (pass ${r.pass}, fail ${r.fail})`)
      })
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
