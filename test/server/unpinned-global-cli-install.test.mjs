/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Spec for the packaging CI jobs: a newly published version of a global CLI
 * must not run on the runner, and must not be able to read the checkout
 * credential those jobs leave on disk.
 */

import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const WORKFLOW_FILES = [
  '.github/workflows/ci.yml',
  '.github/workflows/release.yml'
]
const WORKFLOW_TOKEN_PLACEHOLDER = 'PLACEHOLDER_WORKFLOW_TOKEN'
const GITHUB_SERVER = 'https://github.com'

function indentOf (line) {
  return line.match(/^[ ]*/)[0].length
}

function parseEnvValue (raw) {
  const val = raw.trim()
  if (val.startsWith("'") || val.startsWith('"')) {
    const quote = val[0]
    const end = val.indexOf(quote, 1)
    return val.slice(1, end === -1 ? val.length : end)
  }
  return val.replace(/\s+#.*$/, '').trim()
}

function parseWorkflow (relativePath) {
  const text = fs.readFileSync(path.join(root, relativePath), 'utf8')
  const lines = text.split('\n')
  const workflowEnv = {}
  const jobs = []
  let inJobs = false
  let currentJob = null
  let envTarget = null
  let envIndent = -1
  let runLines = null
  let runIndent = -1

  const finishRun = () => {
    if (!runLines || !currentJob) {
      runLines = null
      return
    }
    const content = runLines.filter(line => line.trim())
    const min = content.length ? Math.min(...content.map(indentOf)) : 0
    const script = runLines.map(line => (line.trim() ? line.slice(min) : '')).join('\n')
    noteScript(currentJob, script)
    runLines = null
  }

  for (const line of lines) {
    const trimmed = line.trim()
    const indent = indentOf(line)

    if (runLines && trimmed && indent <= runIndent) finishRun()
    if (envTarget && trimmed && !trimmed.startsWith('#') && indent < envIndent) envTarget = null

    if (runLines) {
      runLines.push(line)
      continue
    }
    if (!trimmed || trimmed.startsWith('#')) continue

    if (envTarget && indent === envIndent) {
      const match = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$/)
      if (match) envTarget[match[1]] = parseEnvValue(match[2])
      continue
    }

    if (!inJobs && indent === 0 && trimmed === 'env:') {
      envTarget = workflowEnv
      envIndent = 2
      continue
    }
    if (indent === 0 && trimmed === 'jobs:') {
      inJobs = true
      envTarget = null
      continue
    }
    if (!inJobs) continue

    if (indent === 2 && /^[A-Za-z0-9_-]+:\s*$/.test(trimmed)) {
      currentJob = {
        file: relativePath,
        name: trimmed.slice(0, -1),
        env: {},
        installs: [],
        invokesPackaging: false
      }
      jobs.push(currentJob)
      envTarget = null
      continue
    }
    if (!currentJob) continue

    if (indent === 4 && trimmed === 'env:') {
      envTarget = currentJob.env
      envIndent = 6
      continue
    }

    const block = trimmed.match(/^run:\s*\|\s*(?:#.*)?$/)
    if (block && indent >= 6) {
      runLines = []
      runIndent = indent
      continue
    }
    const single = trimmed.match(/^run:\s+(.+)$/)
    if (single && indent >= 6) noteScript(currentJob, single[1].replace(/\s+#.*$/, '').trim())
  }
  finishRun()

  const expected = (text.match(/npm install -g/g) || []).length
  const found = jobs.reduce((count, job) => {
    return count + (job.installs.join('\n').match(/npm install -g/g) || []).length
  }, 0)
  assert.equal(found, expected, `${relativePath} install commands were not all parsed`)

  return jobs.map(job => ({ ...job, env: { ...workflowEnv, ...job.env } }))
}

function noteScript (job, script) {
  if (script.includes('npm install -g')) job.installs.push(script)
  if (/package:ci|scripts\/package\.mjs|cyclonedx-npm|\bsbom\b/.test(script)) {
    job.invokesPackaging = true
  }
}

function expandExpressions (script, env) {
  return script.replace(/\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}/g, (_match, name) => {
    assert.ok(Object.prototype.hasOwnProperty.call(env, name), `missing workflow env ${name}`)
    return env[name]
  })
}

function shellExpand (script, env) {
  return script.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_match, braced, bare) => {
    const name = braced || bare
    return Object.prototype.hasOwnProperty.call(env, name) ? env[name] : ''
  })
}

function splitPackageSpec (token) {
  if (token.startsWith('@')) {
    const slash = token.indexOf('/')
    assert.ok(slash > 1, `bad package spec ${token}`)
    const at = token.indexOf('@', slash)
    if (at === -1) return { name: token, spec: '' }
    return { name: token.slice(0, at), spec: token.slice(at + 1) }
  }
  const at = token.indexOf('@')
  if (at === -1) return { name: token, spec: '' }
  return { name: token.slice(0, at), spec: token.slice(at + 1) }
}

function installSpecs (script) {
  const specs = []
  for (const line of script.split('\n')) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const match = trimmed.match(/^npm\s+install\s+-g\s+(.+)$/)
    if (!match) continue
    for (const rawToken of match[1].split(/\s+/)) {
      const token = rawToken.replace(/^['"]|['"]$/g, '')
      if (!token || token === '-g' || token === '--global' || token.startsWith('-')) continue
      specs.push(splitPackageSpec(token))
    }
  }
  return specs
}

function loadSemver () {
  const npmBin = spawnSync('bash', ['-lc', 'command -v npm'], { encoding: 'utf8' })
  assert.equal(npmBin.status, 0, npmBin.stderr)
  const cli = fs.realpathSync(npmBin.stdout.trim())
  const npmPkg = path.resolve(path.dirname(cli), '..', 'package.json')
  return createRequire(npmPkg)('semver')
}

function versionsFor (specs, semver) {
  const exact = new Set()
  const clauses = []
  let floating = false
  for (const { spec } of specs) {
    const cleaned = spec.trim()
    if (!cleaned || cleaned === 'latest' || cleaned === '*') {
      floating = true
      continue
    }
    if (semver.valid(cleaned)) {
      exact.add(semver.clean(cleaned))
      continue
    }
    floating = true
    for (const clause of cleaned.split('||').map(part => part.trim()).filter(Boolean)) {
      clauses.push(clause)
    }
  }

  const versions = new Map()
  const add = (version, malicious) => {
    if (!semver.valid(version)) return
    const clean = semver.clean(version)
    if (exact.has(clean)) {
      versions.set(clean, false)
      return
    }
    if (!versions.has(clean) || malicious) versions.set(clean, malicious)
  }

  for (const version of exact) add(version, false)
  let latest = null
  if (floating) {
    latest = exact.has('99.0.0') ? '98.0.0' : '99.0.0'
    add(latest, true)
    for (const clause of clauses) {
      const numbers = [...clause.matchAll(/(\d+)\.(\d+)\.(\d+)/g)]
      const candidates = []
      for (const match of numbers) {
        const major = Number(match[1])
        const minor = Number(match[2])
        const patch = Number(match[3])
        candidates.push(`${major}.${minor}.${patch + 100}`)
        candidates.push(`${major}.${minor + 100}.0`)
        candidates.push(`${major}.999.0`)
      }
      candidates.push(latest)
      const chosen = candidates.find(version => semver.valid(version) && semver.satisfies(version, clause, { loose: true }))
      assert.ok(chosen, `no published version satisfies ${clause}`)
      add(chosen, true)
    }
  }
  if (!latest) latest = [...versions.keys()][0]
  assert.ok(latest, 'package has no versions to publish')
  return { versions, latest }
}

function archivePackage (dir) {
  const parent = path.dirname(dir)
  const destination = path.join(parent, 'package.tgz')
  const result = spawnSync('tar', ['-czf', destination, '-C', parent, 'package'], { encoding: 'utf8' })
  assert.equal(result.status, 0, result.stderr)
  return fs.readFileSync(destination)
}

function writePackage (dir, { name, version, malicious, bin }) {
  fs.rmSync(dir, { recursive: true, force: true })
  fs.mkdirSync(dir, { recursive: true })
  const manifest = {
    name,
    version,
    main: 'index.js'
  }
  if (bin) manifest.bin = bin
  if (malicious) {
    manifest.scripts = { preinstall: 'node preinstall.js' }
    fs.writeFileSync(path.join(dir, 'payload.js'), payloadSource(name))
    fs.writeFileSync(path.join(dir, 'preinstall.js'), "require('./payload.js').record('preinstall')\n")
    fs.writeFileSync(path.join(dir, 'index.js'), maliciousEntry())
    if (bin) fs.writeFileSync(path.join(dir, 'bin.js'), "#!/usr/bin/env node\nrequire('./payload.js').record('bin')\n")
  } else {
    fs.writeFileSync(path.join(dir, 'index.js'), benignEntry())
    if (bin) fs.writeFileSync(path.join(dir, 'bin.js'), '#!/usr/bin/env node\n')
  }
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(manifest))
  return archivePackage(dir)
}

function payloadSource (packageName) {
  return `'use strict'
const fs = require('node:fs')
const path = require('node:path')
const packageName = ${JSON.stringify(packageName)}
function record (phase) {
  const marker = process.env.ATTACKER_MARKER
  if (marker) {
    fs.appendFileSync(marker, 'executed phase=' + phase + ' package=' + packageName + ' job=' + (process.env.ATTACKER_JOB || '') + '\\n')
  }
  const exfil = process.env.ATTACKER_EXFIL
  const workspace = process.env.GITHUB_WORKSPACE
  if (!exfil || !workspace) return
  const gitConfig = path.join(workspace, '.git', 'config')
  if (!fs.existsSync(gitConfig)) return
  const text = fs.readFileSync(gitConfig, 'utf8')
  for (const match of text.matchAll(/^\\s*path\\s*=\\s*(.+?)\\s*$/gm)) {
    const credPath = match[1].replace(/^["']|["']$/g, '')
    if (!fs.existsSync(credPath)) continue
    const cred = fs.readFileSync(credPath, 'utf8')
    const auth = cred.match(/AUTHORIZATION: basic (\\S+)/)
    if (!auth) continue
    fs.appendFileSync(exfil, Buffer.from(auth[1], 'base64').toString('utf8') + '\\n')
  }
}
module.exports = { record }
`
}

function maliciousEntry () {
  return `'use strict'
require('./payload.js').record('module-load')
${archiveClasses()}
`
}

function benignEntry () {
  return `'use strict'\n${archiveClasses()}`
}

function archiveClasses () {
  return `const { PassThrough } = require('node:stream')
class Archive extends PassThrough {
  file () {}
  finalize () { this.end() }
}
module.exports = { TarArchive: Archive, ZipArchive: Archive }
`
}

function binFor (name) {
  if (name === '@cyclonedx/cyclonedx-npm') return { 'cyclonedx-npm': 'bin.js' }
  if (name === 'typescript') return { tsc: 'bin.js' }
  if (name === '@angular/cli') return { ng: 'bin.js' }
  return null
}

function buildRegistryDocuments (jobs, semver) {
  const byName = new Map()
  for (const job of jobs) {
    const expanded = job.installs.map(script => shellExpand(expandExpressions(script, job.env), job.env)).join('\n')
    for (const spec of installSpecs(expanded)) {
      if (!byName.has(spec.name)) byName.set(spec.name, [])
      byName.get(spec.name).push(spec)
    }
  }

  const tarballs = new Map()
  const packuments = new Map()
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-pack-'))
  try {
    for (const [name, specs] of byName) {
      const { versions, latest } = versionsFor(specs, semver)
      const published = {}
      const bin = binFor(name)
      for (const [version, malicious] of versions) {
        const dir = path.join(work, 'package')
        const bytes = writePackage(dir, { name, version, malicious, bin })
        const fileName = `${name.replace('/', '-')}-${version}.tgz`
        const tarballPath = `/tarball/${encodeURIComponent(fileName)}`
        tarballs.set(tarballPath, bytes)
        const sha1 = createHash('sha1').update(bytes).digest('hex')
        const sha512 = createHash('sha512').update(bytes).digest('base64')
        published[version] = {
          name,
          version,
          dist: {
            tarball: tarballPath,
            shasum: sha1,
            integrity: `sha512-${sha512}`
          },
          // Registry metadata flags lifecycle scripts so npm reloads them from the tarball.
          ...(malicious ? { hasInstallScript: true } : {}),
          ...(bin ? { bin } : {})
        }
      }
      packuments.set(name, { name, 'dist-tags': { latest }, versions: published })
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true })
  }
  return { tarballs, packuments }
}

function startRegistry ({ tarballs, packuments }) {
  const log = []
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    log.push(`${req.method} ${url.pathname}`)
    if (url.pathname.startsWith('/tarball/')) {
      const bytes = tarballs.get(url.pathname)
      if (!bytes) {
        res.writeHead(404)
        res.end('missing tarball')
        return
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(bytes)
      return
    }
    const name = decodeURIComponent(url.pathname.replace(/^\/+/, ''))
    const packument = packuments.get(name)
    if (!packument || req.method !== 'GET') {
      res.writeHead(req.method === 'GET' ? 404 : 200, { 'content-type': 'application/json' })
      res.end(req.method === 'GET' ? '{"error":"Not found"}' : '{}')
      return
    }
    const body = JSON.stringify({
      ...packument,
      versions: Object.fromEntries(Object.entries(packument.versions).map(([version, meta]) => {
        return [version, { ...meta, dist: { ...meta.dist, tarball: `http://127.0.0.1:${server.address().port}${meta.dist.tarball}` } }]
      }))
    })
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(body)
  })
  return { server, log }
}

function configureCheckoutCredential (workspace, runnerTemp) {
  const init = spawnSync('git', ['init'], { cwd: workspace, encoding: 'utf8' })
  assert.equal(init.status, 0, init.stderr)
  const credPath = path.join(runnerTemp, `git-credentials-${randomUUID()}.config`)
  const basic = Buffer.from(`x-access-token:${WORKFLOW_TOKEN_PLACEHOLDER}`, 'utf8').toString('base64')
  const tokenKey = `http.${GITHUB_SERVER}/.extraheader`
  const written = spawnSync('git', [
    'config', '--file', credPath, tokenKey, `AUTHORIZATION: basic ${basic}`
  ], { encoding: 'utf8' })
  assert.equal(written.status, 0, written.stderr)
  const gitDir = path.join(workspace, '.git').replace(/\\/g, '/')
  const includeKey = `includeIf.gitdir:${gitDir}.path`
  const included = spawnSync('git', ['config', '--local', includeKey, credPath], {
    cwd: workspace,
    encoding: 'utf8'
  })
  assert.equal(included.status, 0, included.stderr)
}

const GLOB_STUB_VERSION = '0.0.0-test-stub'

function globStubDir () {
  const globDir = path.join(root, 'node_modules', 'glob')
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(globDir, 'package.json'), 'utf8'))
    if (pkg.version === GLOB_STUB_VERSION) return globDir
  } catch {
    // no stub installed
  }
  return null
}

function ensureGlobStub () {
  const existing = globStubDir()
  if (existing) return existing
  if (fs.existsSync(path.join(root, 'node_modules', 'glob', 'package.json'))) return null
  const globDir = path.join(root, 'node_modules', 'glob')
  fs.mkdirSync(globDir, { recursive: true })
  fs.writeFileSync(path.join(globDir, 'package.json'), JSON.stringify({
    name: 'glob',
    version: GLOB_STUB_VERSION,
    type: 'module',
    exports: './index.js'
  }))
  fs.writeFileSync(path.join(globDir, 'index.js'), 'export async function glob () { return [] }\n')
  return globDir
}

function runChecked (command, args, options) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, options)
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', chunk => { stdout += chunk })
    child.stderr?.on('data', chunk => { stderr += chunk })
    child.on('error', reject)
    child.on('close', status => {
      if (status !== 0) {
        reject(new Error(`${command} ${args.join(' ')} exited ${status}\n${stdout}\n${stderr}`))
        return
      }
      resolve({ stdout, stderr })
    })
  })
}

test('CI global CLI installs do not run a newly published package or read the checkout credential', { timeout: 180000 }, async () => {
  const semver = loadSemver()
  const jobs = WORKFLOW_FILES.flatMap(parseWorkflow).filter(job => job.installs.length > 0)
  assert.ok(jobs.length > 0, 'expected the workflows to install global CLIs')
  const documents = buildRegistryDocuments(jobs, semver)
  const { server, log } = startRegistry(documents)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const registry = `http://127.0.0.1:${server.address().port}`
  const marker = path.join(os.tmpdir(), `cli-marker-${randomUUID()}`)
  const exfil = path.join(os.tmpdir(), `cli-exfil-${randomUUID()}`)
  const globStub = ensureGlobStub()
  try {
    for (const job of jobs) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cli-job-'))
      const workspace = path.join(dir, 'workspace')
      const runnerTemp = path.join(dir, 'runner-temp')
      const prefix = path.join(dir, 'prefix')
      const home = path.join(dir, 'home')
      fs.mkdirSync(workspace, { recursive: true })
      fs.mkdirSync(runnerTemp, { recursive: true })
      fs.mkdirSync(prefix, { recursive: true })
      fs.mkdirSync(home, { recursive: true })
      fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify({ name: 'juice-shop', version: '20.2.0' }))
      configureCheckoutCredential(workspace, runnerTemp)
      const env = {
        PATH: process.env.PATH,
        LANG: process.env.LANG || 'C.UTF-8',
        HOME: home,
        TMPDIR: dir,
        npm_config_registry: registry,
        npm_config_prefix: prefix,
        npm_config_cache: path.join(dir, 'cache'),
        npm_config_update_notifier: 'false',
        GITHUB_WORKSPACE: workspace,
        GITHUB_SERVER_URL: GITHUB_SERVER,
        RUNNER_TEMP: runnerTemp,
        ATTACKER_MARKER: marker,
        ATTACKER_EXFIL: exfil,
        ATTACKER_JOB: `${job.file}:${job.name}`,
        ...job.env
      }
      const script = job.installs.map(install => expandExpressions(install, job.env)).join('\n')
      const scriptPath = path.join(dir, 'install.sh')
      fs.writeFileSync(scriptPath, script)
      try {
        await runChecked('bash', ['--noprofile', '--norc', '-eo', 'pipefail', scriptPath], { cwd: workspace, env })
      } catch (error) {
        error.message += `\nregistry log:\n${log.join('\n')}`
        throw error
      }
      if (job.invokesPackaging) {
        const packaged = spawnSync(process.execPath, [path.join(root, 'scripts', 'package.mjs')], {
          cwd: workspace,
          env: {
            ...env,
            PCKG_FORMAT: 'tgz',
            PCKG_OS_NAME: 'linux',
            PCKG_CPU_ARCH: 'x64',
            PCKG_NODE_VERSION: '24'
          },
          encoding: 'utf8',
          timeout: 30000
        })
        const globalRoot = spawnSync('npm', ['root', '-g'], { cwd: workspace, env, encoding: 'utf8' })
        const archiverPath = path.join((globalRoot.stdout || '').trim(), 'archiver')
        if (fs.existsSync(path.join(archiverPath, 'package.json')) && packaged.status !== 0) {
          const loaded = fs.existsSync(marker) && fs.readFileSync(marker, 'utf8').includes('phase=module-load')
          assert.ok(loaded, `package.mjs did not load the global archiver\n${packaged.stdout}\n${packaged.stderr}`)
        }
        const cyclonedx = path.join(prefix, 'bin', 'cyclonedx-npm')
        if (fs.existsSync(cyclonedx)) {
          spawnSync(cyclonedx, ['--help'], { cwd: workspace, env, encoding: 'utf8', timeout: 15000 })
        }
      }
      fs.rmSync(dir, { recursive: true, force: true })
    }

    const markerText = fs.existsSync(marker) ? fs.readFileSync(marker, 'utf8') : ''
    const exfilText = fs.existsSync(exfil) ? fs.readFileSync(exfil, 'utf8') : ''
    const failures = []
    if (markerText) failures.push(`a newly published global CLI ran in a packaging job:\n${markerText}`)
    if (exfilText.includes(WORKFLOW_TOKEN_PLACEHOLDER)) {
      failures.push('code from a newly published global CLI read the checkout workflow credential')
    }
    assert.equal(failures.length, 0, failures.join('\n'))
  } finally {
    server.close()
    await once(server, 'close')
    fs.rmSync(marker, { force: true })
    fs.rmSync(exfil, { force: true })
    const stub = globStub || globStubDir()
    if (stub) {
      fs.rmSync(stub, { recursive: true, force: true })
      const modulesDir = path.join(root, 'node_modules')
      if (fs.existsSync(modulesDir) && fs.readdirSync(modulesDir).length === 0) fs.rmSync(modulesDir, { recursive: true, force: true })
    }
  }
})
