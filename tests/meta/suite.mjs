// A suite a harness runs in a process of its own, and ends with every process it started, browsers included. A
// browser is not in the suite's process group (Playwright starts it in its own), and a process killed outright
// cannot close what it started: so what is ended is the process tree, found by parent, as tree-kill finds it. Each
// round stops what it finds (SIGSTOP: nothing stopped starts anything more) and looks again, until nothing new is
// found; then all of it is killed. Whatever the harness still runs when it exits, or is told to stop, is ended too.
// A suite that ends by itself without closing its browser (killed, or forced to exit past a close that never
// returned) leaves no tree to follow: its browser's parent is gone. So each suite is given a tag (MUID_SUITE_RUN),
// which its browsers carry on their command line (tests/meta/tags.mjs), and however a suite ends, what carries its tag
// is killed, with whatever shares that browser's profile (its crash handler, which leaves the tree at once).
import { spawn, execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'

const live = new Set()

function children () {
  const of = new Map()
  for (const line of execFileSync('ps', ['-A', '-o', 'pid=,ppid='], { encoding: 'utf8' }).split('\n')) {
    const [pid, ppid] = line.trim().split(/\s+/).map(Number)
    if (!Number.isInteger(pid) || !Number.isInteger(ppid)) continue
    if (!of.has(ppid)) of.set(ppid, [])
    of.get(ppid).push(pid)
  }
  return of
}

const signal = (pid, s) => { try { process.kill(pid, s) } catch { /* already gone */ } }

// Ends `child` and everything it started, as far as it is still running.
export function end (child) {
  if (child.exitCode !== null || child.signalCode !== null) return
  const found = new Set()
  for (let more = true; more;) {
    more = false
    const of = children()
    for (const queue = [child.pid]; queue.length > 0;) {
      const pid = queue.pop()
      if (!found.has(pid)) { found.add(pid); more = true; signal(pid, 'SIGSTOP') }
      queue.push(...(of.get(pid) ?? []))
    }
  }
  for (const pid of found) signal(pid, 'SIGKILL')
}

// Every process whose command line carries `tag`, and every one that names the profile such a browser uses.
export function sweep (tag) {
  const lines = execFileSync('ps', ['-axww', '-o', 'pid=,command='], { encoding: 'utf8' }).split('\n')
    .map((l) => /^\s*(\d+)\s(.*)$/.exec(l)).filter((m) => m !== null && Number(m[1]) !== process.pid)
  const tagged = lines.filter((m) => m[2].includes(`--muid-run=MUID_SUITE_RUN=${tag}`))
  const profiles = tagged.map((m) => /--user-data-dir=(\S+)/.exec(m[2])?.[1]).filter((d) => d !== undefined)
  for (const m of lines) if (tagged.includes(m) || profiles.some((d) => m[2].includes(d))) signal(Number(m[1]), 'SIGKILL')
}

const tags = new WeakMap()
// `node` with `args`, as spawn would start it, in a process group of its own, tagged.
export function start (args, options = {}) {
  const tag = randomUUID()
  const child = spawn(process.execPath, args, { ...options, env: { ...(options.env ?? process.env), MUID_SUITE_RUN: tag }, detached: true })
  tags.set(child, tag)
  live.add(child)
  child.on('close', () => { live.delete(child); sweep(tag) })
  return child
}

process.on('exit', () => { for (const child of live) { end(child); sweep(tags.get(child)) } })
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.once(s, () => {
    for (const child of live) { end(child); sweep(tags.get(child)) }
    process.kill(process.pid, s) // as told, now that nothing is left behind
  })
}
