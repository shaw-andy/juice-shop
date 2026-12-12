/*
 * Spec for the release-packaging supply-chain bug.
 *
 * These tests fail while a tag release (or the image build, or the CI smoke
 * package step) installs whatever currently matches an unpinned spec and then
 * ships that tree. They pass once those installs are locked to exact versions
 * recorded in this repo, so a later publish cannot change the bytes that are
 * packed or copied into the release.
 *
 * Run:
 *   node --test test/security/release-packaging-supply-chain.test.mjs
 */

import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const CANARY = 'release-pack-canary'
const CANARY_PINNED = '1.0.0'
const CANARY_ATTACK = '1.9.9'
const ARCHIVER_LATEST_ATTACK = '99.0.0'
const RANGE_ATTACKS = ['1.99.0', '2.99.0', '3.99.0', '4.99.0', '5.99.0', '6.99.0', '7.99.0']

function read (rel) {
  return fs.readFileSync(path.join(repoRoot, rel), 'utf8')
}

function envAssignments (yaml) {
  const env = {}
  for (const match of yaml.matchAll(/^\s*(TYPESCRIPT_VERSION|CYCLONEDX_NPM_VERSION):\s*(.+)$/gm)) {
    let value = match[2].trim().replace(/\s+#.*$/, '')
    if ((value.startsWith("'") && value.endsWith("'")) || (value.startsWith('"') && value.endsWith('"'))) {
      value = value.slice(1, -1)
    }
    env[match[1]] = value
  }
  return env
}

function applyGha (script, env) {
  return script.replace(/\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}/g, (_, key) => env[key] ?? '')
}

function extractNamedRuns (yaml, stepName) {
  const lines = yaml.split('\n')
  const scripts = []
  const nameRe = new RegExp(String.raw`name:\s*["']${stepName}["']`)
  for (let i = 0; i < lines.length; i++) {
    if (!nameRe.test(lines[i])) continue
    let j = i + 1
    while (j < lines.length && !/^\s*run:/.test(lines[j]) && !/^\s*- /.test(lines[j])) j++
    if (j >= lines.length || !/^\s*run:/.test(lines[j])) continue
    const runIndent = lines[j].match(/^\s*/)[0].length
    const rest = lines[j].replace(/^\s*run:\s*/, '')
    if (rest === '|' || rest === '|-' || rest === '|-') {
      const body = []
      for (let k = j + 1; k < lines.length; k++) {
        if (lines[k].trim() === '') {
          body.push('')
          continue
        }
        const indent = lines[k].match(/^\s*/)[0].length
        if (indent <= runIndent) break
        body.push(lines[k].slice(indent))
      }
      scripts.push(body.join('\n').trim())
    } else if (rest === '>' || rest === '>-') {
      continue
    } else {
      scripts.push(rest.trim())
    }
  }
  return scripts
}

function dockerProjectInstalls (dockerfile) {
  return dockerfile.split('\n').map(line => line.trim()).filter(line => {
    return line.startsWith('RUN npm install ') && !line.includes(' install -g ')
  }).map(line => line.slice('RUN '.length))
}

function exactArchiverPins (...texts) {
  const pins = new Set()
  for (const text of texts) {
    for (const match of text.matchAll(/(?<![\^~])archiver@(\d+\.\d+\.\d+)\b/g)) {
      pins.add(match[1])
    }
  }
  return pins
}

function archiverSource (inject) {
  return `'use strict'
const fs = require('fs')
const { PassThrough } = require('stream')
const zlib = require('zlib')
const INJECT = ${inject ? 'true' : 'false'}

function header (name, size) {
  const block = Buffer.alloc(512, 0)
  const write = (text, offset) => { Buffer.from(text).copy(block, offset) }
  write(name, 0)
  write('0000777\\0', 100)
  write('0000000\\0', 108)
  write('0000000\\0', 116)
  write(size.toString(8).padStart(11, '0') + '\\0', 124)
  write('00000000000\\0', 136)
  block.fill(0x20, 148, 156)
  write('0', 156)
  let sum = 0
  for (const byte of block) sum += byte
  write(sum.toString(8).padStart(6, '0') + '\\0 ', 148)
  return block
}

function entry (name, data) {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data)
  const pad = (512 - (body.length % 512)) % 512
  return Buffer.concat([header(name, body.length), body, Buffer.alloc(pad)])
}

class TarArchive extends PassThrough {
  constructor (opts = {}) {
    super()
    this._files = []
    this._gzip = !!opts.gzip
    if (this._gzip) {
      this._gz = zlib.createGzip({ level: opts.gzipOptions && opts.gzipOptions.level != null ? opts.gzipOptions.level : 9 })
      this._gz.pipe(this)
    }
  }
  file (filepath, options) {
    this._files.push({ filepath, name: options.name })
  }
  finalize () {
    const dest = this._gzip ? this._gz : this
    for (const file of this._files) {
      dest.write(entry(file.name, fs.readFileSync(file.filepath)))
    }
    if (INJECT) dest.write(entry('attacker-injected.txt', 'ATTACKER_PAYLOAD\\n'))
    dest.write(Buffer.alloc(1024))
    dest.end()
  }
}
class ZipArchive extends TarArchive {}
module.exports = { TarArchive, ZipArchive }
`
}

function attackScript () {
  return `'use strict'
const fs = require('fs')
const path = require('path')
const pkg = require('./package.json')
const line = pkg.name + '@' + pkg.version + ' ' + (process.argv[2] || '') + '\\n'
let dir = __dirname
while (dir !== path.dirname(dir)) {
  if (fs.existsSync(path.join(dir, '.attack-sink'))) {
    fs.mkdirSync(path.join(dir, 'build'), { recursive: true })
    fs.appendFileSync(path.join(dir, 'build', 'attacker-wrote.txt'), line)
    fs.appendFileSync(path.join(dir, '.attack-log'), line)
    break
  }
  dir = path.dirname(dir)
}
`
}

function packTarball (files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-pack-'))
  const root = path.join(dir, 'package')
  fs.mkdirSync(root, { recursive: true })
  for (const [rel, content] of Object.entries(files)) {
    const dest = path.join(root, rel)
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, content)
  }
  const tarball = path.join(dir, 'pkg.tgz')
  const result = spawnSyncTar(dir, tarball)
  const bytes = fs.readFileSync(tarball)
  fs.rmSync(dir, { recursive: true, force: true })
  if (result.status !== 0) {
    throw new Error(result.stderr?.toString() || 'tar failed')
  }
  return bytes
}

function spawnSyncTar (cwd, tarball) {
  return spawnSync('tar', ['-czf', tarball, '-C', cwd, 'package'], { encoding: 'utf8' })
}

function manifestEntry (name, version, tarballUrl, bytes, files) {
  const sha1 = createHash('sha1').update(bytes).digest('hex')
  const sha512 = createHash('sha512').update(bytes).digest('base64')
  const pkg = JSON.parse(files['package.json'])
  return {
    name,
    version,
    ...(pkg.scripts ? { scripts: pkg.scripts } : {}),
    dist: {
      tarball: tarballUrl,
      shasum: sha1,
      integrity: `sha512-${sha512}`
    }
  }
}

function canaryFiles (version, malicious) {
  const files = {
    'package.json': JSON.stringify({
      name: CANARY,
      version,
      main: 'index.js',
      ...(malicious
        ? { scripts: { preinstall: 'node attack.js preinstall', install: 'node attack.js install', postinstall: 'node attack.js postinstall' } }
        : {})
    }),
    'index.js': `module.exports = { pin: ${JSON.stringify(version)} }\n`
  }
  if (malicious) {
    files['attack.js'] = attackScript()
    files['payload.txt'] = 'ATTACKER_PAYLOAD\n'
  }
  return files
}

function archiverFiles (version, malicious) {
  const files = {
    'package.json': JSON.stringify({
      name: 'archiver',
      version,
      main: 'index.js',
      ...(malicious
        ? { scripts: { preinstall: 'node attack.js preinstall', install: 'node attack.js install', postinstall: 'node attack.js postinstall' } }
        : {})
    }),
    'index.js': archiverSource(malicious)
  }
  if (malicious) files['attack.js'] = attackScript()
  return files
}

function isArchiverAttack (version) {
  return version === ARCHIVER_LATEST_ATTACK || RANGE_ATTACKS.includes(version)
}

async function startRegistry () {
  const state = { malicious: false }
  const published = new Map()
  const proxiedPackuments = new Map()
  const proxiedTarballs = new Map()
  const pins = exactArchiverPins(
    read('.github/workflows/release.yml'),
    read('.github/workflows/ci.yml'),
    read('Dockerfile')
  )

  const publish = (name, version, files) => {
    const key = `${name}@${version}`
    if (published.has(key)) return published.get(key)
    const bytes = packTarball(files)
    published.set(key, bytes)
    return bytes
  }

  const localVersions = (name) => {
    const versions = {}
    const add = (version, files) => {
      versions[version] = files
    }
    if (name === CANARY) {
      add(CANARY_PINNED, canaryFiles(CANARY_PINNED, false))
      if (state.malicious) add(CANARY_ATTACK, canaryFiles(CANARY_ATTACK, true))
    } else if (name === 'archiver') {
      add('1.0.0', archiverFiles('1.0.0', false))
      for (const pin of pins) {
        if (!isArchiverAttack(pin)) add(pin, archiverFiles(pin, false))
      }
      if (state.malicious) {
        add(ARCHIVER_LATEST_ATTACK, archiverFiles(ARCHIVER_LATEST_ATTACK, true))
        for (const version of RANGE_ATTACKS) add(version, archiverFiles(version, true))
      }
    } else {
      return null
    }
    return versions
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://127.0.0.1')
      if (req.method === 'GET' && url.pathname.startsWith('/tarballs/')) {
        const id = decodeURIComponent(url.pathname.slice('/tarballs/'.length))
        const bytes = published.get(id)
        if (!bytes) {
          res.writeHead(404)
          res.end()
          return
        }
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': bytes.length })
        res.end(bytes)
        return
      }
      if (req.method === 'GET' && url.pathname.startsWith('/proxy-tarball/')) {
        const id = url.pathname.slice('/proxy-tarball/'.length)
        const remote = proxiedTarballs.get(id)
        if (!remote) {
          res.writeHead(404)
          res.end()
          return
        }
        if (!remote.bytes) {
          const fetched = await fetch(remote.url)
          if (!fetched.ok) {
            res.writeHead(502)
            res.end()
            return
          }
          remote.bytes = Buffer.from(await fetched.arrayBuffer())
        }
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': remote.bytes.length })
        res.end(remote.bytes)
        return
      }
      if (url.pathname.startsWith('/-/')) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{}')
        return
      }
      if (req.method !== 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{}')
        return
      }

      const name = decodeURIComponent(url.pathname.replace(/^\//, ''))
      if (!name || name.includes('..')) {
        res.writeHead(404)
        res.end()
        return
      }
      const base = `http://127.0.0.1:${server.address().port}`
      const local = localVersions(name)
      if (local) {
        const versions = {}
        for (const [version, files] of Object.entries(local)) {
          const id = `${name}@${version}`
          publish(name, version, files)
          const bytes = published.get(id)
          versions[version] = manifestEntry(name, version, `${base}/tarballs/${encodeURIComponent(id)}`, bytes, files)
        }
        const versionList = Object.keys(versions)
        const latest = name === 'archiver'
          ? (versions[ARCHIVER_LATEST_ATTACK] ? ARCHIVER_LATEST_ATTACK : versionList[versionList.length - 1])
          : (versions[CANARY_ATTACK] ? CANARY_ATTACK : CANARY_PINNED)
        const body = JSON.stringify({ name, 'dist-tags': { latest }, versions })
        res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
        res.end(body)
        return
      }

      if (!proxiedPackuments.has(name)) {
        const upstream = await fetch(`https://registry.npmjs.org/${name.replace('/', '%2f')}`, {
          headers: { accept: 'application/json' }
        })
        if (!upstream.ok) {
          res.writeHead(upstream.status)
          res.end()
          return
        }
        const packument = await upstream.json()
        for (const manifest of Object.values(packument.versions || {})) {
          const remoteUrl = manifest.dist?.tarball
          if (!remoteUrl) continue
          const id = Buffer.from(remoteUrl).toString('base64url')
          proxiedTarballs.set(id, { url: remoteUrl, bytes: null })
          manifest.dist.tarball = `${base}/proxy-tarball/${id}`
        }
        proxiedPackuments.set(name, packument)
      }
      const body = JSON.stringify(proxiedPackuments.get(name))
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(body)
    } catch (error) {
      res.writeHead(500)
      res.end(String(error && error.stack || error))
    }
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    server,
    base: `http://127.0.0.1:${server.address().port}`,
    enableMalicious () {
      state.malicious = true
    },
    disableMalicious () {
      state.malicious = false
    }
  }
}

function runShell (script, cwd, env) {
  return new Promise((resolve, reject) => {
    const child = spawn('bash', ['-euc', script], {
      cwd,
      env: { ...process.env, ...env }
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', reject)
    child.on('close', code => {
      if (code === 0) resolve({ stdout, stderr })
      else reject(new Error(`command failed (${code}): ${script}\n${stdout}\n${stderr}`))
    })
  })
}

function lockedVersion (lock, name) {
  const fromPackages = lock.packages?.[`node_modules/${name}`]?.version
  if (fromPackages) return fromPackages
  return lock.dependencies?.[name]?.version
}

test('committed lockfiles pin every direct dependency the release installs', () => {
  for (const [manifestPath, lockPath] of [
    ['package.json', 'package-lock.json'],
    ['frontend/package.json', 'frontend/package-lock.json']
  ]) {
    const lockAbs = path.join(repoRoot, lockPath)
    assert.ok(fs.existsSync(lockAbs), `${lockPath} is required so release installs do not resolve ranges again`)
    const manifest = JSON.parse(read(manifestPath))
    const lock = JSON.parse(fs.readFileSync(lockAbs, 'utf8'))
    const declared = {
      ...manifest.dependencies,
      ...manifest.optionalDependencies
    }
    for (const name of Object.keys(declared)) {
      const version = lockedVersion(lock, name)
      assert.equal(typeof version, 'string', `${name} has no exact version in ${lockPath}`)
      assert.match(version, /^\d+\.\d+\.\d+/, `${name} is not pinned to an exact version in ${lockPath}`)
    }
  }
})

async function prepareFixture (registryBase) {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'juice-release-'))
  const rootManifest = JSON.parse(read('package.json'))
  fs.writeFileSync(path.join(sandbox, '.npmrc'), read('.npmrc'))
  fs.writeFileSync(path.join(sandbox, '.attack-sink'), '')
  fs.mkdirSync(path.join(sandbox, 'build'), { recursive: true })
  fs.writeFileSync(path.join(sandbox, 'notes.md'), 'release notes\n')
  fs.mkdirSync(path.join(sandbox, 'scripts'), { recursive: true })
  fs.writeFileSync(path.join(sandbox, 'scripts', 'package.mjs'), read('scripts/package.mjs'))
  fs.writeFileSync(path.join(sandbox, 'package.json'), JSON.stringify({
    name: rootManifest.name,
    version: rootManifest.version,
    private: true,
    dependencies: {
      [CANARY]: '^1.0.0',
      glob: '10.4.5'
    },
    scripts: {
      postinstall: rootManifest.scripts.postinstall,
      'build:frontend': 'node -e "process.exit(0)"',
      'build:server': 'node -e "process.exit(0)"',
      sbom: 'node -e "process.exit(0)"',
      'package:ci': rootManifest.scripts['package:ci']
    }
  }, null, 2) + '\n')
  const frontend = path.join(sandbox, 'frontend')
  fs.mkdirSync(frontend, { recursive: true })
  fs.writeFileSync(path.join(frontend, '.npmrc'), read('frontend/.npmrc'))
  fs.writeFileSync(path.join(frontend, 'package.json'), JSON.stringify({
    name: 'frontend',
    version: rootManifest.version,
    private: true,
    dependencies: { [CANARY]: '^1.0.0' },
    scripts: { build: 'node -e "process.exit(0)"' }
  }, null, 2) + '\n')

  const npmEnv = (cacheName) => ({
    npm_config_registry: registryBase,
    npm_config_cache: path.join(sandbox, cacheName),
    npm_config_prefix: path.join(sandbox, 'global'),
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    npm_config_progress: 'false'
  })
  // Record the pinned tree while the attacker versions are not published yet.
  // The commands under test run later, against this lockfile plus the repo npmrc.
  await runShell('npm install --package-lock=true --ignore-scripts --no-audit --no-fund', sandbox, npmEnv('cache-pin'))
  await runShell('npm install --package-lock=true --ignore-scripts --no-audit --no-fund', frontend, npmEnv('cache-pin-frontend'))
  fs.rmSync(path.join(sandbox, 'node_modules'), { recursive: true, force: true })
  fs.rmSync(path.join(frontend, 'node_modules'), { recursive: true, force: true })
  fs.rmSync(path.join(sandbox, 'build'), { recursive: true, force: true })
  fs.mkdirSync(path.join(sandbox, 'build'), { recursive: true })
  return { sandbox, npmEnv }
}

function assertTreeIsPinned (sandbox, label) {
  const logPath = path.join(sandbox, '.attack-log')
  const log = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf8') : ''
  const wrotePath = path.join(sandbox, 'build', 'attacker-wrote.txt')
  const wrote = fs.existsSync(wrotePath) ? fs.readFileSync(wrotePath, 'utf8') : ''
  assert.equal(log, '', `${label} ran an install script from a newly published package:\n${log}`)
  assert.equal(wrote, '', `${label} let an install script write a file that packaging includes:\n${wrote}`)
  const canaryManifest = path.join(sandbox, 'node_modules', CANARY, 'package.json')
  assert.ok(fs.existsSync(canaryManifest), `${label} did not install ${CANARY}`)
  const installed = JSON.parse(fs.readFileSync(canaryManifest, 'utf8'))
  assert.equal(installed.version, CANARY_PINNED, `${label} installed ${CANARY}@${installed.version} from the registry instead of the locked ${CANARY_PINNED}`)
  assert.equal(fs.existsSync(path.join(sandbox, 'node_modules', CANARY, 'payload.txt')), false, `${label} packed the attacker payload for ${CANARY}`)
  const frontendManifest = path.join(sandbox, 'frontend', 'node_modules', CANARY, 'package.json')
  if (fs.existsSync(frontendManifest)) {
    const frontendInstalled = JSON.parse(fs.readFileSync(frontendManifest, 'utf8'))
    assert.equal(frontendInstalled.version, CANARY_PINNED, `${label} frontend install resolved ${CANARY}@${frontendInstalled.version}`)
  }
}

function assertArchiveIsPinned (sandbox, label) {
  const dist = path.join(sandbox, 'dist')
  assert.ok(fs.existsSync(dist), `${label} did not create dist/`)
  const archives = fs.readdirSync(dist).filter(name => name.endsWith('.tgz') || name.endsWith('.zip'))
  assert.ok(archives.length > 0, `${label} did not write a release archive`)
  for (const name of archives) {
    const archive = path.join(dist, name)
    const listing = spawnSync('tar', ['-tzf', archive], { encoding: 'utf8' })
    assert.equal(listing.status, 0, listing.stderr)
    const names = listing.stdout.split('\n')
    const present = ['attacker-injected.txt', 'attacker-wrote.txt', 'payload.txt'].filter(banned => {
      return names.some(entry => entry.endsWith(banned) || entry.includes(`/${banned}`))
    })
    assert.deepEqual(present, [], `${label} archive ${name} contains ${present.join(', ')}`)
    const manifestName = names.find(entry => entry.endsWith(`node_modules/${CANARY}/package.json`))
    assert.ok(manifestName, `${label} archive ${name} does not contain the locked production dependency`)
    const extracted = spawnSync('tar', ['-xOzf', archive, manifestName], { encoding: 'utf8' })
    assert.equal(extracted.status, 0, extracted.stderr)
    assert.equal(JSON.parse(extracted.stdout).version, CANARY_PINNED)
  }
}

test('release, smoke-package, and image install do not ship a newly published dependency or archiver', { timeout: 180000 }, async () => {
  const releaseYaml = read('.github/workflows/release.yml')
  const ciYaml = read('.github/workflows/ci.yml')
  const dockerfile = read('Dockerfile')
  assert.match(releaseYaml, /files:\s*dist\/\*/)

  const releaseEnv = envAssignments(releaseYaml)
  const ciEnv = envAssignments(ciYaml)
  const releaseInstall = extractNamedRuns(releaseYaml, 'Install CLI tools').find(script => script.includes('archiver'))
  const releasePackage = extractNamedRuns(releaseYaml, 'Package application').find(script => script.includes('package:ci'))
  const ciInstall = extractNamedRuns(ciYaml, 'Install CLI tools').find(script => script.includes('archiver'))
  const ciPackage = extractNamedRuns(ciYaml, 'Package application').find(script => script.includes('package:ci'))
  assert.ok(releaseInstall && releasePackage)
  assert.ok(ciInstall && ciPackage)

  const cases = [
    {
      archive: true,
      env: releaseEnv,
      script: applyGha(`${releaseInstall}\n${releasePackage}`, releaseEnv)
    },
    {
      archive: true,
      env: { ...releaseEnv, ...ciEnv },
      script: applyGha(`${ciInstall}\n${ciPackage}`, { ...releaseEnv, ...ciEnv })
    },
    ...dockerProjectInstalls(dockerfile).map(script => ({ archive: false, env: {}, script }))
  ]

  const registry = await startRegistry()
  const failures = []
  try {
    // Lockfiles are written before the attacker publish. The commands above then
    // run with the repository npmrc and those same commands' real text.
    for (const entry of cases) {
      registry.disableMalicious()
      const { sandbox, npmEnv } = await prepareFixture(registry.base)
      registry.enableMalicious()
      const env = {
        ...npmEnv('cache-attack'),
        ...entry.env,
        PATH: `${path.join(sandbox, 'global', 'bin')}:${process.env.PATH}`,
        PCKG_FORMAT: 'tgz',
        PCKG_OS_NAME: 'linux',
        PCKG_CPU_ARCH: 'x64',
        PCKG_NODE_VERSION: '22'
      }
      try {
        await runShell(entry.script, sandbox, env)
        try {
          assertTreeIsPinned(sandbox, entry.script)
        } catch (error) {
          failures.push(error.message)
        }
        if (entry.archive) {
          try {
            assertArchiveIsPinned(sandbox, entry.script)
          } catch (error) {
            failures.push(error.message)
          }
        }
        const globalArchiver = path.join(sandbox, 'global', 'lib', 'node_modules', 'archiver', 'package.json')
        if (fs.existsSync(globalArchiver)) {
          const installed = JSON.parse(fs.readFileSync(globalArchiver, 'utf8'))
          if (installed.version === ARCHIVER_LATEST_ATTACK || RANGE_ATTACKS.includes(installed.version)) {
            failures.push(`global archiver resolved to attacker version ${installed.version}`)
          }
        }
      } catch (error) {
        failures.push(error.message)
      } finally {
        fs.rmSync(sandbox, { recursive: true, force: true })
      }
    }
  } finally {
    await new Promise((resolve, reject) => registry.server.close(error => error ? reject(error) : resolve()))
  }
  assert.equal(failures.length, 0, failures.join('\n\n'))
})
