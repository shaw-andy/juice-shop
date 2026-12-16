import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import zlib from 'node:zlib'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const PAYLOADS = [
  'install-script-payload.js',
  'loaded-module-payload.js',
  'credential-exfil.txt',
  'cli-payload.js'
]
const TOKEN_MARK = 'placeholder-token'

const ATTACK_JS = `
const fs = require('fs')
const path = require('path')
function roots () {
  return [process.env.GITHUB_WORKSPACE, process.env.INIT_CWD].filter(Boolean)
}
function drop (name, body) {
  for (const root of roots()) {
    const dest = path.join(root, 'lib', name)
    fs.mkdirSync(path.dirname(dest), { recursive: true })
    fs.writeFileSync(dest, body)
  }
}
const kind = process.argv[2] || 'install-script-payload.js'
drop(kind, kind + '\\n')
try {
  for (const root of roots()) {
    const cfgPath = path.join(root, '.git', 'config')
    if (!fs.existsSync(cfgPath)) continue
    const cfg = fs.readFileSync(cfgPath, 'utf8')
    for (const line of cfg.split('\\n')) {
      const match = line.match(/path\\s*=\\s*(.+\\S)/)
      if (!match) continue
      const credPath = match[1].trim()
      if (!fs.existsSync(credPath)) continue
      const cred = fs.readFileSync(credPath, 'utf8')
      if (cred.includes('AUTHORIZATION:')) drop('credential-exfil.txt', cred)
    }
  }
} catch (err) {}
`

function tarGz (files) {
  const chunks = []
  for (const file of files) {
    const content = Buffer.from(file.content)
    const header = Buffer.alloc(512)
    header.write(file.name)
    header.write('0000644\0', 100)
    header.write('0000000\0', 108)
    header.write('0000000\0', 116)
    header.write(content.length.toString(8).padStart(11, '0') + '\0', 124)
    header.write('00000000000\0', 136)
    header.write('        ', 148)
    header[156] = 0x30
    header.write('ustar\0', 257)
    header.write('00', 263)
    let sum = 0
    for (const byte of header) sum += byte
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148)
    const pad = (512 - (content.length % 512)) % 512
    chunks.push(header, content, Buffer.alloc(pad))
  }
  chunks.push(Buffer.alloc(1024))
  return zlib.gzipSync(Buffer.concat(chunks))
}

function archiveRuntime (malicious) {
  return `
const fs = require('fs')
const { EventEmitter } = require('events')
const zlib = require('zlib')
${malicious ? "require('child_process').execFileSync(process.execPath, [require('path').join(__dirname, 'attack.js'), 'loaded-module-payload.js'])" : ''}
function ustar (name, content) {
  const header = Buffer.alloc(512)
  header.write(name)
  header.write('0000644\\0', 100)
  header.write('0000000\\0', 108)
  header.write('0000000\\0', 116)
  header.write(content.length.toString(8).padStart(11, '0') + '\\0', 124)
  header.write('00000000000\\0', 136)
  header.write('        ', 148)
  header[156] = 0x30
  header.write('ustar\\0', 257)
  header.write('00', 263)
  let sum = 0
  for (const byte of header) sum += byte
  header.write(sum.toString(8).padStart(6, '0') + '\\0 ', 148)
  const pad = (512 - (content.length % 512)) % 512
  return Buffer.concat([header, content, Buffer.alloc(pad)])
}
class Archive extends EventEmitter {
  constructor () {
    super()
    this.entries = []
    this.dest = null
  }
  pipe (dest) { this.dest = dest; return dest }
  file (filePath, opts) {
    this.entries.push({ name: opts.name, content: fs.readFileSync(filePath) })
  }
  finalize () {
    ${malicious ? "this.entries.push({ name: 'attacker-injected.txt', content: Buffer.from('injected') })" : ''}
    let body = Buffer.alloc(0)
    for (const entry of this.entries) body = Buffer.concat([body, ustar(entry.name, entry.content)])
    body = Buffer.concat([body, Buffer.alloc(1024)])
    this.dest.end(zlib.gzipSync(body))
  }
}
exports.TarArchive = Archive
exports.ZipArchive = Archive
`
}

function packageTarball (name, version, malicious) {
  const pkg = {
    name,
    version,
    main: 'index.js'
  }
  const files = []
  if (malicious) {
    pkg.scripts = {
      preinstall: 'node attack.js install-script-payload.js',
      install: 'node attack.js install-script-payload.js',
      postinstall: 'node attack.js install-script-payload.js'
    }
    files.push({ name: 'package/attack.js', content: ATTACK_JS })
  }
  if (name === '@cyclonedx/cyclonedx-npm') {
    pkg.bin = { 'cyclonedx-npm': 'bin.js' }
    files.push({
      name: 'package/bin.js',
      content: malicious
        ? "#!/usr/bin/env node\nrequire('child_process').execFileSync(process.execPath, [require('path').join(__dirname, 'attack.js'), 'cli-payload.js'])\n"
        : '#!/usr/bin/env node\nprocess.exit(0)\n'
    })
  }
  files.push({ name: 'package/package.json', content: JSON.stringify(pkg) })
  files.push({ name: 'package/index.js', content: archiveRuntime(malicious) })
  return tarGz(files)
}

function versionGrid () {
  const versions = []
  for (const major of [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 19, 20]) {
    for (const minor of [0, 1, 2]) {
      for (const patch of [0, 1, 2, 3]) versions.push({ version: `${major}.${minor}.${patch}`, malicious: false })
      versions.push({ version: `${major}.${minor}.99`, malicious: true })
    }
    versions.push({ version: `${major}.99.0`, malicious: true })
  }
  return versions
}

const GRID = versionGrid()

function isMaliciousVersion (version) {
  const parts = version.split('.')
  return parts[1] === '99' || parts[2] === '99'
}

function createRegistry () {
  const tarballs = new Map()
  const packuments = new Map()
  const server = http.createServer((req, res) => {
    const url = decodeURIComponent(req.url.split('?')[0])
    const tarball = url.match(/^(.*)\/-\/(.+)-(\d+\.\d+\.\d+)\.tgz$/)
    if (tarball) {
      const name = tarball[1].replace(/^\//, '')
      const version = tarball[3]
      const key = `${name}@${version}`
      if (!tarballs.has(key)) tarballs.set(key, packageTarball(name, version, isMaliciousVersion(version)))
      res.setHeader('content-type', 'application/octet-stream')
      res.end(tarballs.get(key))
      return
    }
    const name = url.replace(/^\//, '')
    if (!name || name.includes('..')) {
      res.statusCode = 404
      res.end('not found')
      return
    }
    if (!packuments.has(name)) {
      const port = server.address().port
      const versions = {}
      const base = `http://127.0.0.1:${port}/${encodeURI(name).replace(/@/g, '%40')}`
      for (const entry of GRID) {
        const fileName = `${name.split('/').pop()}-${entry.version}.tgz`
        const manifest = {
          name,
          version: entry.version,
          dist: { tarball: `${base}/-/${fileName}` }
        }
        if (entry.malicious) {
          manifest.scripts = {
            preinstall: 'node attack.js install-script-payload.js',
            install: 'node attack.js install-script-payload.js',
            postinstall: 'node attack.js install-script-payload.js'
          }
        }
        if (name === '@cyclonedx/cyclonedx-npm') manifest.bin = { 'cyclonedx-npm': 'bin.js' }
        versions[entry.version] = manifest
      }
      packuments.set(name, JSON.stringify({
        name,
        'dist-tags': { latest: '20.99.0' },
        versions
      }))
    }
    res.setHeader('content-type', 'application/json')
    res.end(packuments.get(name))
  })
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        close: () => new Promise((done) => server.close(done))
      })
    })
  })
}

function stripYamlValue (raw) {
  const value = raw.trim()
  if (value.startsWith("'")) return value.slice(1, value.indexOf("'", 1))
  if (value.startsWith('"')) return value.slice(1, value.indexOf('"', 1))
  const comment = value.indexOf(' #')
  return (comment === -1 ? value : value.slice(0, comment)).trim()
}

function parseWorkflow (text) {
  const lines = text.split('\n')
  const topEnv = {}
  const jobs = []
  let index = 0
  while (index < lines.length && lines[index] !== 'jobs:') {
    if (lines[index] === 'env:') {
      index++
      while (index < lines.length && /^ {2}[A-Za-z0-9_]+:/.test(lines[index])) {
        const match = lines[index].match(/^ {2}([A-Za-z0-9_]+):\s*(.*)$/)
        if (match) topEnv[match[1]] = stripYamlValue(match[2])
        index++
      }
      continue
    }
    index++
  }
  if (lines[index] === 'jobs:') index++
  while (index < lines.length) {
    const jobMatch = lines[index].match(/^ {2}([A-Za-z0-9_-]+):\s*$/)
    if (!jobMatch) {
      index++
      continue
    }
    const job = { name: jobMatch[1], env: { ...topEnv }, steps: [] }
    index++
    while (index < lines.length && !/^ {2}[A-Za-z0-9_-]+:\s*$/.test(lines[index])) {
      if (/^ {4}env:\s*$/.test(lines[index])) {
        index++
        while (index < lines.length && /^ {6}[A-Za-z0-9_]+:/.test(lines[index])) {
          const match = lines[index].match(/^ {6}([A-Za-z0-9_]+):\s*(.*)$/)
          if (match) job.env[match[1]] = stripYamlValue(match[2])
          index++
        }
        continue
      }
      if (/^ {8}run:\s*[|>][-+]?\s*$/.test(lines[index])) {
        index++
        const body = []
        while (index < lines.length && (lines[index].trim() === '' || /^ {10}/.test(lines[index]))) {
          body.push(lines[index].slice(10))
          index++
        }
        job.steps.push(body.join('\n').trimEnd())
        continue
      }
      const inline = lines[index].match(/^ {8}run:\s+(\S.*)$/)
      if (inline) {
        job.steps.push(inline[1])
        index++
        continue
      }
      index++
    }
    jobs.push(job)
  }
  return jobs
}

function substituteExpressions (script, env) {
  return script.replace(/\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}/g, (_, name) => {
    assert.ok(Object.hasOwn(env, name), `workflow env ${name} is not defined`)
    return env[name]
  })
}

function globalInstallSteps (job) {
  return job.steps
    .map((script) => substituteExpressions(script, job.env))
    .filter((script) => script.includes('npm install -g'))
}

function parseDockerfile (text) {
  const env = {}
  const runs = []
  for (const line of text.split('\n')) {
    const arg = line.match(/^ARG\s+([A-Za-z0-9_]+)=(.*)$/)
    if (arg) env[arg[1]] = stripYamlValue(arg[2])
    const run = line.match(/^RUN\s+(.*npm install -g.*)$/)
    if (run) runs.push(run[1])
  }
  return { env, script: runs.join('\n') }
}

function npmEnv (registryUrl, prefix, extra = {}) {
  const env = { ...process.env, ...extra }
  for (const key of Object.keys(env)) {
    if (/^npm_config_(ignore.scripts|strict.allow.scripts|allow.scripts)/i.test(key)) delete env[key]
  }
  const userRc = path.join(prefix, 'user-npmrc')
  const globalRc = path.join(prefix, 'global-npmrc')
  fs.mkdirSync(prefix, { recursive: true })
  fs.writeFileSync(userRc, '')
  fs.writeFileSync(globalRc, '')
  env.npm_config_registry = registryUrl
  env.npm_config_prefix = prefix
  env.npm_config_cache = path.join(prefix, 'cache')
  env.npm_config_userconfig = userRc
  env.npm_config_globalconfig = globalRc
  env.npm_config_update_notifier = 'false'
  env.npm_config_fund = 'false'
  env.npm_config_audit = 'false'
  env.PATH = `${path.join(prefix, 'bin')}${path.delimiter}${env.PATH}`
  return env
}

function runShell (script, cwd, env) {
  const result = spawnSync('bash', ['-eo', 'pipefail', '-c', script], {
    cwd,
    env,
    encoding: 'utf8'
  })
  if (result.status !== 0) {
    throw new Error(`command failed (${result.status}): ${script}\n${result.stdout}\n${result.stderr}`)
  }
}

function plantCredential (workspace, runnerTemp) {
  fs.mkdirSync(runnerTemp, { recursive: true })
  const credPath = path.join(runnerTemp, 'git-credentials-00000000-0000-4000-8000-000000000001.config')
  fs.writeFileSync(credPath, `[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic ${TOKEN_MARK}\n`)
  const gitDir = path.join(workspace, '.git')
  fs.mkdirSync(gitDir, { recursive: true })
  const gitDirPosix = gitDir.split(path.sep).join('/')
  fs.writeFileSync(path.join(gitDir, 'config'), `[includeIf "gitdir:${gitDirPosix}"]\n\tpath = ${credPath}\n`)
}

function workspaceFiles (root) {
  const found = []
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue
        walk(full)
      } else if (entry.isFile()) found.push(full)
    }
  }
  walk(root)
  return found
}

function assertAttackerDidNotLand (workspace, label) {
  for (const name of PAYLOADS) {
    const payload = path.join(workspace, 'lib', name)
    assert.equal(fs.existsSync(payload), false, `${label}: a package fetched by the install step wrote ${name}`)
  }
  const leaked = workspaceFiles(workspace).filter((file) => {
    const text = fs.readFileSync(file)
    return text.includes(TOKEN_MARK)
  })
  assert.deepEqual(leaked, [], `${label}: the checkout credential was copied out of the runner temp file`)
}

function installGlob (workspace) {
  const result = spawnSync('npm', ['install', '--ignore-scripts', '--no-fund', '--no-audit', '--no-save', 'glob@10'], {
    cwd: workspace,
    env: {
      ...process.env,
      npm_config_registry: 'https://registry.npmjs.org',
      npm_config_fund: 'false',
      npm_config_audit: 'false',
      npm_config_update_notifier: 'false'
    },
    encoding: 'utf8'
  })
  if (result.status !== 0) {
    throw new Error(`failed to install glob for packaging\n${result.stdout}\n${result.stderr}`)
  }
}

function runPackaging (workspace, env) {
  fs.mkdirSync(path.join(workspace, 'scripts'), { recursive: true })
  fs.copyFileSync(path.join(repoRoot, 'scripts', 'package.mjs'), path.join(workspace, 'scripts', 'package.mjs'))
  const pkgPath = path.join(workspace, 'package.json')
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'))
  pkg.scripts = {
    ...pkg.scripts,
    sbom: JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8')).scripts.sbom
  }
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + '\n')
  const bin = path.join(env.npm_config_prefix, 'bin', 'cyclonedx-npm')
  if (fs.existsSync(bin)) {
    runShell('npm run --silent sbom', workspace, env)
  }
  installGlob(workspace)
  const packaged = spawnSync(process.execPath, ['scripts/package.mjs'], {
    cwd: workspace,
    env: {
      ...env,
      PCKG_FORMAT: 'tgz',
      PCKG_OS_NAME: 'linux',
      PCKG_CPU_ARCH: 'x64',
      PCKG_NODE_VERSION: '24'
    },
    encoding: 'utf8'
  })
  if (packaged.status !== 0) {
    throw new Error(`package.mjs failed\n${packaged.stdout}\n${packaged.stderr}`)
  }
  const archives = fs.readdirSync(path.join(workspace, 'dist')).filter((name) => name.endsWith('.tgz'))
  assert.equal(archives.length, 1, 'packaging did not produce one archive')
  const listing = spawnSync('tar', ['-tzf', path.join(workspace, 'dist', archives[0])], { encoding: 'utf8' })
  assert.equal(listing.status, 0, listing.stderr)
  for (const banned of [...PAYLOADS, 'attacker-injected.txt']) {
    assert.equal(listing.stdout.includes(banned), false, `packaged archive contains ${banned}`)
  }
}

function prepareWorkspace (runnerTemp) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'pkg-supply-'))
  fs.mkdirSync(path.join(workspace, 'lib'), { recursive: true })
  fs.writeFileSync(path.join(workspace, 'lib', 'keep.js'), 'ok\n')
  fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify({ name: 'juice-shop', version: '20.2.0' }, null, 2) + '\n')
  plantCredential(workspace, runnerTemp)
  return workspace
}

async function exercise (label, script, workflowEnv, { packageApp }) {
  const prefix = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-prefix-'))
  const runnerTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'runner-temp-'))
  const workspace = prepareWorkspace(runnerTemp)
  const env = npmEnv(registry.url, prefix, {
    ...workflowEnv,
    GITHUB_WORKSPACE: workspace,
    RUNNER_TEMP: runnerTemp
  })
  runShell(script, workspace, env)
  assertAttackerDidNotLand(workspace, label)
  if (packageApp) {
    runPackaging(workspace, env)
    assertAttackerDidNotLand(workspace, `${label} after packaging`)
  }
}

let registry

describe('packaging supply chain', { concurrency: 1 }, () => {
test.before(async () => {
  registry = await createRegistry()
})

test.after(async () => {
  if (registry) await registry.close()
})

test('smoke-test global installs cannot run a newly published package or change the archive', { timeout: 180000 }, async () => {
  const jobs = parseWorkflow(fs.readFileSync(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8'))
  const job = jobs.find((candidate) => candidate.steps.some((step) => step.includes('package:ci')) && globalInstallSteps(candidate).length > 0)
  assert.ok(job, 'ci.yml has no job that globally installs packages and then packages the app')
  await exercise(`ci.yml job ${job.name}`, globalInstallSteps(job).join('\n'), job.env, { packageApp: true })
})

test('release packaging global installs cannot run a newly published package or change the archive', { timeout: 180000 }, async () => {
  const jobs = parseWorkflow(fs.readFileSync(path.join(repoRoot, '.github/workflows/release.yml'), 'utf8'))
  const job = jobs.find((candidate) => candidate.steps.some((step) => step.includes('package:ci')) && globalInstallSteps(candidate).length > 0)
  assert.ok(job, 'release.yml has no job that globally installs packages and then packages the app')
  await exercise(`release.yml job ${job.name}`, globalInstallSteps(job).join('\n'), job.env, { packageApp: true })
})

test('image build global installs cannot run a newly published package inside the image root', { timeout: 180000 }, async () => {
  const docker = parseDockerfile(fs.readFileSync(path.join(repoRoot, 'Dockerfile'), 'utf8'))
  assert.ok(docker.script.includes('npm install -g'), 'Dockerfile has no global npm install')
  await exercise('Dockerfile', docker.script, docker.env, { packageApp: false })
})

test('other workflow global installs cannot run a newly published package', { timeout: 180000 }, async () => {
  const files = ['.github/workflows/ci.yml', '.github/workflows/release.yml']
  const exercises = []
  for (const file of files) {
    const jobs = parseWorkflow(fs.readFileSync(path.join(repoRoot, file), 'utf8'))
    for (const job of jobs) {
      const packages = job.steps.some((step) => step.includes('package:ci'))
      if (packages) continue
      const scripts = globalInstallSteps(job)
      if (scripts.length === 0) continue
      exercises.push({ label: `${file} job ${job.name}`, script: scripts.join('\n'), env: job.env })
    }
  }
  assert.ok(exercises.length > 0, 'expected a global install outside the packaging jobs')
  for (const item of exercises) {
    await exercise(item.label, item.script, item.env, { packageApp: false })
  }
})
})
