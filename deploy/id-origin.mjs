#!/usr/bin/env node
// An id origin, runnable: the id page and its witness service behind one plain HTTP port, to sit behind a proxy
// that terminates TLS for the origin (a passkey works only over https, or at localhost). Not core, and not part of
// the package's stable surface: a deployment may equally serve id/ and the witness service by its own means.
//
//   MUID_ORIGIN=https://id.example.org MUID_DATA=/var/lib/muid node deploy/id-origin.mjs
//
//   MUID_ORIGIN          the exact origin the page is opened at (required). Passkeys made here are bound to its
//                        host for good: choose it before anyone makes an identity they mean to keep.
//   MUID_DATA            a directory this process alone uses (required): the witness's key (witness.key, made on
//                        the first run, readable by its owner only) and its holdings (holdings.sqlite).
//                        A backup takes a consistent copy of the holdings without stopping the witness: it connects
//                        to backup/copy.sock and reads one line, "ok <bytes>" once backup/holdings.sqlite is a whole,
//                        synced copy, or "error <message>", after which the copy there is whole (the last one or
//                        this one) or absent. backup/ is a directory (not a link) readable by this process's user
//                        alone (and root), and so are the socket and the copy, which hold what the holdings do:
//                        protect it as they are protected. The socket's path must fit a socket's: MUID_DATA/backup/
//                        copy.sock at most 103 bytes on macOS, 107 on Linux; a longer MUID_DATA is refused at start.
//   MUID_RP_ID           the passkeys' rp ID; the origin's host unless given (a parent domain of it).
//   MUID_PORT, MUID_HOST where to listen; 8080 at 127.0.0.1 unless given.
//   MUID_LOG_URL         a transparency log to append to (log/cmd/muid-log). Without one the log is kept in
//                        memory and lost when the process ends: for a trial, and said at start.
//   MUID_CONTEST_WINDOW  seconds a membership change may be contested; three days unless given.
//   MUID_TICK            seconds between the witness's passes over its identities; 60 unless given.
//   MUID_APPS            the page's names for the apps it knows, as JSON: an object of agent to name, such as
//                        {"notes":"Notes (notes.example.org)"}. Any other app is shown by its agent and its hosts.
//   MUID_FIRST_PARTY     the deployment's own apps, as a JSON array of { agent, auds, scopes, days, returns }
//                        (at most 8; days up to 30): a sign-in request that is exactly one, with a key for its secret,
//                        is answered without the consent view. None unless given.
//
// Served: /id/ (the page, its deployment configuration written into its meta tags), /src/ and
// /node_modules/@noble/ (what the page imports), and /witness/ (the service). The witness's answers are public and
// may be read from any origin, as a worker in another origin's page reads them. Nothing else is served.
import { createServer } from 'node:http'
import { createServer as socketServer } from 'node:net'
import { readFile, mkdir, writeFile, chmod } from 'node:fs/promises'
import { realpathSync, rmSync, lstatSync } from 'node:fs'
import { join, normalize, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { Readable } from 'node:stream'
import { randomBytes } from 'node:crypto'
import { ed25519 } from '@noble/curves/ed25519.js'
import { witness } from '../witness/witness.js'
import { firstPartyList } from '../id/records.js'
import { witnessService, memoryLog } from '../witness/service.js'
import { sqliteHoldings } from '../witness/holdings.js'
import { tesseraLog } from '../witness/log.js'

const hex = (b) => Buffer.from(b).toString('hex')
// A copy blocks the witness while it is written: about 0.3 s for 100 MB on a laptop's SSD. Past this, each copy is
// logged with a warning, so growth is seen before it becomes a stall in sign-in.
const COPY_WARN = 256 * 1024 * 1024
const HERE = (path) => fileURLToPath(new URL(path, import.meta.url))
// The two packages the page imports are found as Node finds them from this file: beside it in a checkout, in the
// parent's node_modules where this package is installed as a dependency.
const PACKAGE = (file) => dirname(fileURLToPath(import.meta.resolve(file))) + '/'
const MOUNTS = [['/id/', HERE('../id/')], ['/src/', HERE('../src/')],
  ['/node_modules/@noble/hashes/', PACKAGE('@noble/hashes/sha2.js')], ['/node_modules/@noble/curves/', PACKAGE('@noble/curves/ed25519.js')]]
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' }
const KEY_YEARS = 20
// The backup socket's path for a data directory. sun_path holds 108 bytes on Linux and 104 on macOS and the BSDs, with
// the NUL that ends it; a longer path fails to listen (EINVAL on macOS, which says nothing of length), so it is refused.
const SOCKET_PATH_MAX = process.platform === 'linux' ? 107 : 103
function socketPath (data) {
  const path = join(data, 'backup', 'copy.sock')
  const bytes = Buffer.byteLength(path)
  if (bytes > SOCKET_PATH_MAX) throw new Error(`MUID_DATA is too long: the backup socket ${path} would be ${bytes} bytes, and a socket's path here is at most ${SOCKET_PATH_MAX}; give a shorter MUID_DATA`)
  return path
}
const attribute = (s) => s.replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;')

// The witness's secret key, made on the first run and kept in `file`, which only its owner may read.
async function witnessSecret (file) {
  try {
    const text = (await readFile(file, 'utf8')).trim()
    if (!/^[0-9a-f]{64}$/.test(text)) throw new Error(`${file} is not a witness key`)
    return Buffer.from(text, 'hex')
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  const secret = randomBytes(32)
  await writeFile(file, hex(secret) + '\n', { mode: 0o600, flag: 'wx' })
  await chmod(file, 0o600)
  return secret
}

// The configuration, read from an environment: every value checked before anything is opened.
export function configuration (env) {
  const need = (name) => { if (!env[name]) throw new Error(`${name} is required`); return env[name] }
  const seconds = (name, otherwise, least) => {
    const n = env[name] === undefined ? otherwise : Number(env[name])
    if (!Number.isSafeInteger(n) || n < least) throw new Error(`${name} must be a whole number of seconds, at least ${least}`)
    return n
  }
  let url
  try {
    url = new URL(need('MUID_ORIGIN'))
  } catch (e) {
    throw new Error(e.message === 'MUID_ORIGIN is required' ? e.message : 'MUID_ORIGIN must be an origin, as https://id.example.org')
  }
  if (url.origin !== env.MUID_ORIGIN || (url.protocol !== 'https:' && !(url.protocol === 'http:' && url.hostname === 'localhost'))) {
    throw new Error('MUID_ORIGIN must be an origin, as https://id.example.org (http only at localhost)')
  }
  const rpId = env.MUID_RP_ID ?? url.hostname
  if (url.hostname !== rpId && !url.hostname.endsWith('.' + rpId)) throw new Error("MUID_RP_ID must be the origin's host or a parent domain of it")
  const port = env.MUID_PORT === undefined ? 8080 : Number(env.MUID_PORT)
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535) throw new Error('MUID_PORT must be a port')
  let apps = {}
  try {
    if (env.MUID_APPS) apps = JSON.parse(env.MUID_APPS)
  } catch { apps = null }
  if (typeof apps !== 'object' || apps === null || Array.isArray(apps) || !Object.values(apps).every((name) => typeof name === 'string' && name !== '')) {
    throw new Error('MUID_APPS must be a JSON object of agent to name')
  }
  const firstParty = firstPartyList(env.MUID_FIRST_PARTY ?? '[]') // refused, with its form, unless it is one
  socketPath(need('MUID_DATA')) // refused here, before anything is opened, if the backup socket's path cannot be one
  return { origin: url.origin, rpId, data: need('MUID_DATA'), port, host: env.MUID_HOST ?? '127.0.0.1', logUrl: env.MUID_LOG_URL,
    contestWindow: seconds('MUID_CONTEST_WINDOW', 259_200, 1), tick: seconds('MUID_TICK', 60, 1), apps, firstParty }
}

// Opens the data directory and starts listening. { url, witnessKeys, tick(), close() }; `clock` is for tests.
export async function start (config, { clock = () => Math.floor(Date.now() / 1000), log = console.log } = {}) {
  const socket = socketPath(config.data) // before anything is opened, as by configuration
  await mkdir(config.data, { recursive: true })
  const secret = await witnessSecret(join(config.data, 'witness.key'))
  const key = hex(ed25519.getPublicKey(secret))
  const witnessKeys = [{ key, nbf: 0, exp: Math.floor(Date.UTC(2026 + KEY_YEARS, 0, 1) / 1000) }]
  const holdings = sqliteHoldings(join(config.data, 'holdings.sqlite'))
  const service = witnessService({
    witness: witness({ rpId: config.rpId, origin: config.origin, witnessKeys, key, sign: (b) => hex(ed25519.sign(b, secret)), contestWindow: config.contestWindow, skew: 60, maxLifetime: 2_592_000 }),
    holdings,
    log: config.logUrl === undefined ? memoryLog() : tesseraLog({ url: config.logUrl }),
    clock,
    headInterval: 5,
    maxHeadAge: 180 // W2: no head is served this old; readers allow more (SPEC, the witness service)
  })
  const page = (await readFile(join(MOUNTS[0][1], 'index.html'), 'utf8'))
    .replace('<meta name="muid-rp-id" content="">', `<meta name="muid-rp-id" content="${attribute(config.rpId)}">`)
    .replace('<meta name="muid-origin" content="">', `<meta name="muid-origin" content="${attribute(config.origin)}">`)
    .replace('<meta name="muid-witness-keys" content="[]">', `<meta name="muid-witness-keys" content="${attribute(JSON.stringify(witnessKeys))}">`)
    .replace('<meta name="muid-apps" content="{}">', `<meta name="muid-apps" content="${attribute(JSON.stringify(config.apps ?? {}))}">`)
    .replace('<meta name="muid-first-party" content="[]">', `<meta name="muid-first-party" content="${attribute(JSON.stringify(config.firstParty ?? []))}">`)
    .replace('<meta name="muid-contest-window" content="">', `<meta name="muid-contest-window" content="${config.contestWindow}">`)
  if (!page.includes(`content="${attribute(config.origin)}"`) || !page.includes(attribute(key))) throw new Error('id/index.html has no place for its configuration')
  // no-transform: a proxy in front must pass the page as it is (one that adds a script changes what the page's own
  // policy was written for, and is refused by it).
  const SECURITY = { 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' }
  const FRAMING = { 'x-frame-options': 'DENY', 'content-security-policy': "frame-ancestors 'none'" }
  const PUBLIC = { 'access-control-allow-origin': '*' }

  // The query goes with the path: /head's ?since= is read by the service.
  async function toWitness (req, res, path, search) {
    if (req.method === 'OPTIONS') { res.writeHead(204, { ...SECURITY, ...PUBLIC, 'access-control-allow-methods': 'GET, POST', 'access-control-max-age': '86400' }).end(); return }
    const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : Readable.toWeb(req)
    const r = await service.handle(new Request('http://witness' + path.slice('/witness'.length) + search, { method: req.method, body, duplex: 'half' }))
    res.writeHead(r.status, { ...SECURITY, ...PUBLIC, 'content-type': 'application/json', 'cache-control': 'no-store, no-transform' }).end(Buffer.from(await r.arrayBuffer()))
  }
  async function toFile (req, res, path) {
    const m = MOUNTS.find(([prefix]) => path.startsWith(prefix))
    const rel = m && normalize(path.slice(m[0].length) || 'index.html')
    if ((req.method !== 'GET' && req.method !== 'HEAD') || !m || rel.startsWith('..') || rel.includes('\0')) { res.writeHead(404, SECURITY).end(); return }
    const type = TYPES[rel.slice(rel.lastIndexOf('.'))]
    if (type === undefined) { res.writeHead(404, SECURITY).end(); return }
    let body
    try {
      body = m[0] === '/id/' && rel === 'index.html' ? Buffer.from(page) : await readFile(join(m[1], rel))
    } catch { res.writeHead(404, SECURITY).end(); return }
    res.writeHead(200, { ...SECURITY, ...FRAMING, 'content-type': type, 'cache-control': 'no-cache, no-transform' }).end(req.method === 'HEAD' ? undefined : body)
  }
  const server = createServer((req, res) => {
    let path, search
    try {
      const url = new URL(req.url, 'http://x')
      path = decodeURIComponent(url.pathname)
      search = url.search
    } catch { res.writeHead(400, SECURITY).end(); return }
    const done = path === '/' ? Promise.resolve(res.writeHead(302, { ...SECURITY, location: '/id/' }).end())
      : path.startsWith('/witness/') ? toWitness(req, res, path, search) : toFile(req, res, path)
    done.catch(() => { if (!res.headersSent) res.writeHead(500, SECURITY); res.end() })
  })
  let copies
  try {
    copies = await copySocket(socket, holdings, log)
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(config.port, config.host, resolve) })
  } catch (e) {
    copies?.close()
    holdings.close()
    throw e
  }
  // The witness's own pass: settlements once windows pass, notices, maturities. A pass that fails is tried again.
  const tick = () => service.tick().catch((e) => { log(`a pass failed and will be tried again: ${e.message}`) })
  const timer = setInterval(tick, config.tick * 1000)
  timer.unref()
  const url = `http://${config.host.includes(':') ? `[${config.host}]` : config.host}:${server.address().port}`
  log(`muid id origin ${config.origin} (rp ID ${config.rpId}) listening at ${url}`)
  log(`witness keys, for relying parties to pin: ${JSON.stringify(witnessKeys)}`)
  // Said, as nothing served says it: how long a change waits, anchored, before it settles (R4).
  log(`contest window: ${config.contestWindow} s`)
  if (config.logUrl === undefined) log('no MUID_LOG_URL: the transparency log is in memory and ends with this process')
  return {
    url,
    witnessKeys,
    tick: () => service.tick(),
    close: () => new Promise((resolve) => { clearInterval(timer); copies.close(); server.close(() => { holdings.close?.(); resolve() }); server.closeAllConnections?.() })
  }
}

// The backup route: a socket in a directory only this user can enter, each connection answered with one copy of the
// holdings to a fixed path, one at a time. A socket left by a process that ended is removed before listening.
async function copySocket (path, holdings, log) {
  const dir = dirname(path)
  await mkdir(dir, { recursive: true, mode: 0o700 })
  // mkdir takes a link to a directory as one, and chmod follows it: the copy would be written where the link points.
  if (!lstatSync(dir).isDirectory()) throw new Error(`${dir} is not a directory of its own`)
  await chmod(dir, 0o700)
  let stale
  try { stale = lstatSync(path) } catch {}
  if (stale !== undefined) {
    if (!stale.isSocket()) throw new Error(`${path} is in the way of the backup socket`)
    rmSync(path)
  }
  const target = join(dir, 'holdings.sqlite')
  const server = socketServer((socket) => {
    let line
    try {
      const bytes = holdings.copy(target)
      if (bytes > COPY_WARN) log(`warning: the holdings copy is ${bytes} bytes; each copy holds the witness for longer`)
      line = `ok ${bytes}\n`
    } catch (e) {
      line = `error ${String(e.message).replace(/\s+/g, ' ')}\n`
    }
    socket.on('error', () => {})
    socket.end(line)
  })
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(path, resolve) })
  await chmod(path, 0o600)
  return { close: () => { server.close(); rmSync(path, { force: true }) } }
}

// Run as a program (by whatever path: a module's own URL is its real path, a command line's may go through links).
const program = () => { try { return pathToFileURL(realpathSync(process.argv[1])).href } catch { return undefined } }
if (import.meta.url === program()) {
  try {
    const running = await start(configuration(process.env))
    for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => running.close().then(() => process.exit(0)))
  } catch (e) {
    console.error(`muid id origin: ${e.message}`)
    process.exit(1)
  }
}
