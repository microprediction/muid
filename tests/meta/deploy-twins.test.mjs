// TESTING.md §6: the logged origin's end-to-end suite must fail against every broken twin of the runnable id origin,
// and pass against the real module run through the same harness. Twins are generated from deploy/id-origin.mjs by one
// targeted change each.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs'
import { spawn } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

// A test that never ends under a twin fails (the twin is caught) instead of holding the harness open.
const TEST_TIMEOUT = 300_000

const SRC = new URL('../../deploy/id-origin.mjs', import.meta.url)
const SUITE = [new URL('../deploy/DP3-logged-origin.test.mjs', import.meta.url).pathname]

// A twin lives outside the repository, so what it imports, and the directories it serves, are made absolute.
const ROOT = new URL('../../', import.meta.url).href
const IMPORTS = [
  ...['witness/witness', 'id/records', 'witness/service', 'witness/holdings', 'witness/log'].map((m) => ["from '../" + m + ".js'", "from '" + ROOT + m + ".js'"]),
  ["from '@noble/curves/ed25519.js'", "from '" + import.meta.resolve('@noble/curves/ed25519.js') + "'"],
  ['new URL(path, import.meta.url)', 'new URL(path, ' + JSON.stringify(SRC.href) + ')'],
  ['import.meta.resolve(file)', '(' + JSON.stringify({ '@noble/hashes/sha2.js': import.meta.resolve('@noble/hashes/sha2.js'), '@noble/curves/ed25519.js': import.meta.resolve('@noble/curves/ed25519.js') }) + ')[file]'],
]

// [name, bug class, [find, replace] pairs]
const TWINS = [
  ['search-dropped', "the witness is given the path alone: /head's ?since= never reaches it", [["path.slice('/witness'.length) + search", "path.slice('/witness'.length)"]]],
]

function run (implPath) {
  const { NODE_TEST_CONTEXT, ...env } = process.env
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ['--test', '--test-reporter=tap', `--test-timeout=${TEST_TIMEOUT}`, ...SUITE], {
      env: { ...env, MUID_ID_ORIGIN_IMPL: implPath ?? '' },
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
const dir = mkdtempSync(join(tmpdir(), 'muid-deploy-twins-'))

function generate (name, edits) {
  let text = source
  for (const [find, replace] of [...IMPORTS, ...edits]) {
    const n = text.split(find).length - 1
    assert.equal(n, 1, `twin ${name}: target must occur exactly once in deploy/id-origin.mjs, found ${n}: ${JSON.stringify(find)}`)
    text = text.replace(find, () => replace)
  }
  const path = join(dir, `${name}.mjs`)
  writeFileSync(path, text)
  return path
}

test('id origin broken twins', { timeout: 900_000 }, async (t) => {
  try {
    await t.test('control: an unmodified copy, run from outside the repository, passes', async () => {
      const r = await run(generate('control', []))
      assert.equal(r.code, 0, `control: exit ${r.code}, ${r.fail} failing${r.failed?.length ? ': ' + r.failed.join('; ') : ''}`)
      assert.ok(r.pass >= 1, `control: only ${r.pass} tests ran`)
    })
    assert.equal(TWINS.length, 1, 'twin count')
    // One at a time: each starts a log, a cosigner and an origin.
    for (const [name, why, edits] of TWINS) {
      const r = await run(generate(name, edits))
      await t.test(`twin ${name} is caught (${why})`, () => {
        assert.notEqual(r.code, 0, `the suite passed against twin ${name}`)
        assert.ok(r.fail > 0, `twin ${name}: the suite did not run normally (pass ${r.pass}, fail ${r.fail})`)
      })
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
