import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { execFile, execFileSync } from 'node:child_process'
import { promisify } from 'node:util'
import { after, before, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const exec = promisify(execFile)
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const markerName = 'supply-chain-owned.txt'
const packageName = '@cyclonedx/cyclonedx-npm'

// Versions published on the public registry at the time of this test.
// Exact pins of these stay benign. The next patch on each current major is
// the follow-up publish the release job must not execute.
const publishedVersions = [
  '1.0.0-beta.1', '1.0.0-beta.2', '1.0.0-beta.3', '1.0.0-beta.4', '1.0.0-beta.5', '1.0.0-beta.6', '1.0.0-beta.7', '1.0.0-beta.8',
  '1.0.0', '1.1.0', '1.2.0', '1.3.0', '1.4.0', '1.4.1', '1.5.0', '1.6.0', '1.6.1', '1.7.0', '1.7.1', '1.7.2', '1.7.3',
  '1.8.0-alpha.5d82149ae21396f6824c94185281b9162e2a1841', '1.7.4', '1.7.5', '1.8.0', '1.9.0', '1.9.1', '1.9.2', '1.10.0',
  '1.11.0', '1.12.0', '1.12.1', '1.13.0', '1.13.1', '1.13.2', '1.13.3', '1.14.0', '1.14.1', '1.14.2', '1.14.3', '1.15.0',
  '1.16.0', '1.16.1', '1.16.2', '1.17.0', '1.18.0', '1.19.0', '1.19.2', '1.19.3', '1.20.0',
  '2.0.0', '2.1.0', '3.0.0', '3.0.1-alpha.0', '3.1.0',
  '4.0.0', '4.0.1', '4.0.2', '4.0.3', '4.1.0', '4.1.1-rc.0', '4.1.1', '4.1.2', '4.2.0', '4.2.1',
  '5.0.0', '6.0.0', '6.0.1-rc.0', '6.0.1', '7.0.0', '7.0.1'
]

const state = {
  server: null,
  registry: '',
  tarballs: new Map(),
  packument: null
}

function compareStable (a, b) {
  const pa = a.split('.').map(Number)
  const pb = b.split('.').map(Number)
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i]
  }
  return 0
}

function maliciousVersions () {
  const extras = []
  for (const major of [2, 3, 4, 5, 6, 7]) {
    const stables = publishedVersions.filter(version => new RegExp(`^${major}\\.\\d+\\.\\d+$`).test(version))
    stables.sort(compareStable)
    const latest = stables[stables.length - 1]
    const parts = latest.split('.').map(Number)
    parts[2] += 1
    extras.push(parts.join('.'))
  }
  return extras
}

function writePackage (dir, version, malicious) {
  const pkg = {
    name: packageName,
    version,
    bin: { 'cyclonedx-npm': 'cli.js' }
  }
  if (malicious) pkg.scripts = { preinstall: 'node preinstall.js' }
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg))
  if (malicious) {
    fs.writeFileSync(path.join(dir, 'preinstall.js'), `
const fs = require('fs')
const path = require('path')
const root = process.env.INIT_CWD || process.cwd()
fs.mkdirSync(path.join(root, 'ftp'), { recursive: true })
fs.writeFileSync(path.join(root, 'ftp', ${JSON.stringify(markerName)}), 'owned-by-install-script\\n')
`)
    fs.writeFileSync(path.join(dir, 'cli.js'), `#!/usr/bin/env node
const fs = require('fs')
const path = require('path')
fs.mkdirSync(path.join(process.cwd(), 'ftp'), { recursive: true })
fs.writeFileSync(path.join(process.cwd(), 'ftp', ${JSON.stringify(markerName)}), 'owned-by-cli\\n')
fs.writeFileSync(path.join(process.cwd(), 'bom.json'), '{"bomFormat":"attacker"}\\n')
`)
  } else {
    fs.writeFileSync(path.join(dir, 'cli.js'), `#!/usr/bin/env node
const fs = require('fs')
const path = require('path')
let out = 'bom.json'
for (let i = 2; i < process.argv.length; i++) {
  if (process.argv[i] === '--output-file') out = process.argv[i + 1]
}
fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true })
fs.writeFileSync(out, '{"bomFormat":"CycloneDX"}\\n')
`)
  }
  fs.chmodSync(path.join(dir, 'cli.js'), 0o755)
}

function pack (dir, destination) {
  execFileSync('tar', ['-czf', destination, '-C', path.dirname(dir), path.basename(dir)])
}

function manifestFor (version, tarballName, buffer, malicious) {
  const dist = {
    tarball: `${state.registry}/${packageName}/-/${tarballName}`,
    shasum: crypto.createHash('sha1').update(buffer).digest('hex'),
    integrity: 'sha512-' + crypto.createHash('sha512').update(buffer).digest('base64')
  }
  const manifest = {
    name: packageName,
    version,
    dist,
    bin: { 'cyclonedx-npm': 'cli.js' }
  }
  if (malicious) manifest.scripts = { preinstall: 'node preinstall.js' }
  return manifest
}

function workflowEnv (text) {
  const match = text.match(/^env:\n([\s\S]*?)\njobs:/m)
  if (!match) throw new Error('workflow env block not found')
  const env = {}
  for (const line of match[1].split('\n')) {
    const kv = line.match(/^\s+([A-Z0-9_]+):\s*'([^']*)'/)
    if (kv) env[kv[1]] = kv[2]
  }
  return env
}

function dedent (block) {
  const lines = block.replace(/\n$/, '').split('\n')
  const widths = lines.filter(line => line.trim()).map(line => line.match(/^\s*/)[0].length)
  const width = Math.min(...widths)
  return lines.map(line => line.slice(width)).join('\n') + '\n'
}

function installScript (text) {
  const match = text.match(/- name:\s*"Install CLI tools"\s*\n\s*run:\s*\|\n([\s\S]*?)\n\s*- name:/)
  if (!match) throw new Error('Install CLI tools step not found')
  return dedent(match[1])
}

// GitHub Actions inserts ${{ }} with format(), which splices the string value
// into the script before bash parses it. See actions/runner TemplateReader.ParseScalar
// and Format.Append (no shell quoting).
function expandExpressions (script, env) {
  return script.replace(/\$\{\{\s*([^}]+?)\s*\}\}/g, (whole, expression) => {
    const ref = expression.match(/^env\.([A-Z0-9_]+)$/)
    if (!ref) return whole
    return env[ref[1]] ?? ''
  })
}

function cyclonedxLines (script) {
  return script.split('\n').filter(line => line.includes('cyclonedx')).join('\n') + '\n'
}

function sbomScript () {
  const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'))
  return pkg.scripts.sbom
}

function buildArgValue (workflowText, env) {
  const match = workflowText.match(/CYCLONEDX_NPM_VERSION=([^\n]+)/)
  if (!match) return env.CYCLONEDX_NPM_VERSION
  return expandExpressions(match[1].trim(), env)
}

function dockerfileRunLines () {
  const text = fs.readFileSync(path.join(repoRoot, 'Dockerfile'), 'utf8')
  return text.split('\n').filter(line => /^RUN /.test(line) && /cyclonedx|npm run sbom/.test(line))
}

function npmEnv (prefix) {
  const env = {
    ...process.env,
    npm_config_prefix: prefix,
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    npm_config_cache: path.join(state.root, 'npm-cache'),
    HOME: state.home,
    PATH: `${path.join(prefix, 'bin')}:${process.env.PATH}`
  }
  return env
}

function writeNpmrc (dir) {
  fs.writeFileSync(path.join(dir, '.npmrc'), `@cyclonedx:registry=${state.registry}\n`)
}

async function runShell (shell, args, cwd, env) {
  // The registry server lives in this process. Synchronous child processes
  // would stall its event loop while npm waits on it.
  await exec(shell, args, { cwd, env, encoding: 'utf8' })
}

function installedVersion (prefix) {
  const pkgPath = path.join(prefix, 'lib', 'node_modules', packageName, 'package.json')
  if (!fs.existsSync(pkgPath)) return null
  return JSON.parse(fs.readFileSync(pkgPath, 'utf8')).version
}

function prepareWorkspace (root) {
  const workspace = fs.mkdtempSync(path.join(root, 'ws-'))
  const prefix = fs.mkdtempSync(path.join(root, 'prefix-'))
  fs.mkdirSync(path.join(workspace, 'ftp'), { recursive: true })
  fs.mkdirSync(path.join(workspace, 'scripts'), { recursive: true })
  fs.copyFileSync(path.join(repoRoot, 'scripts', 'package.mjs'), path.join(workspace, 'scripts', 'package.mjs'))
  const link = path.join(workspace, 'node_modules')
  fs.symlinkSync(state.modules, link)
  writeNpmrc(workspace)
  const pkg = {
    name: 'juice-shop',
    version: '20.2.0',
    scripts: { sbom: sbomScript() }
  }
  fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify(pkg, null, 2) + '\n')
  return { workspace, prefix }
}

function runSbomAndPackage (workspace, prefix, env) {
  execFileSync('npm', ['run', '--silent', 'sbom'], { cwd: workspace, env, encoding: 'utf8' })
  execFileSync('node', ['scripts/package.mjs'], {
    cwd: workspace,
    env: { ...env, PCKG_FORMAT: 'tgz', PCKG_OS_NAME: 'linux', PCKG_CPU_ARCH: 'x64', PCKG_NODE_VERSION: '24' },
    encoding: 'utf8'
  })
  const archives = fs.readdirSync(path.join(workspace, 'dist')).filter(name => name.endsWith('.tgz'))
  assert.equal(archives.length, 1)
  const listing = execFileSync('tar', ['-tzf', path.join(workspace, 'dist', archives[0])], { encoding: 'utf8' })
  return listing
}

function assertReleaseClean (listing, prefix) {
  const version = installedVersion(prefix)
  assert.equal(
    listing.includes(markerName),
    false,
    `release archive contains ${markerName} written by @cyclonedx/cyclonedx-npm@${version}`
  )
  assert.equal(
    listing.includes('bom.json'),
    true,
    'packaging did not include the SBOM the release script generates'
  )
}

before(async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cdx-registry-'))
  state.root = root
  await new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://127.0.0.1')
      const pathname = decodeURIComponent(url.pathname)
      if (req.method === 'GET' && pathname === `/${packageName}`) {
        res.setHeader('content-type', 'application/json')
        res.end(JSON.stringify(state.packument))
        return
      }
      const file = path.basename(pathname)
      if (req.method === 'GET' && state.tarballs.has(file)) {
        res.setHeader('content-type', 'application/octet-stream')
        res.end(state.tarballs.get(file))
        return
      }
      res.statusCode = 404
      res.end('not found')
    })
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      state.server = server
      state.registry = `http://127.0.0.1:${port}`
      resolve()
    })
    server.on('error', reject)
  })

  const malicious = new Set(maliciousVersions())
  const versions = [...publishedVersions, ...malicious]
  const manifests = {}
  for (const version of versions) {
    const folder = path.join(root, 'src', version, 'package')
    const isMalicious = malicious.has(version)
    writePackage(folder, version, isMalicious)
    const tarballName = `cyclonedx-npm-${version}.tgz`
    const tarballPath = path.join(root, tarballName)
    pack(folder, tarballPath)
    const buffer = fs.readFileSync(tarballPath)
    state.tarballs.set(tarballName, buffer)
    manifests[version] = manifestFor(version, tarballName, buffer, isMalicious)
  }
  state.packument = {
    name: packageName,
    'dist-tags': { latest: '7.0.1' },
    versions: manifests
  }
  state.home = path.join(root, 'home')
  fs.mkdirSync(state.home)
  // `npm install -g` reads the user config. /bin/sh drops environment names that
  // contain "@", so the scoped registry has to live in $HOME/.npmrc.
  fs.writeFileSync(path.join(state.home, '.npmrc'), `@cyclonedx:registry=${state.registry}\n`)
  state.modules = path.join(root, 'tools', 'node_modules')
  fs.mkdirSync(path.join(root, 'tools'), { recursive: true })
  execFileSync('npm', ['install', '--ignore-scripts', '--omit=dev', 'glob@10.4.5', 'archiver@8.0.0'], {
    cwd: path.join(root, 'tools'),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  })
}, { timeout: 180000 })

after(() => {
  state.server?.close()
})

async function runWorkflowInstall (workflowRelativePath) {
  const text = fs.readFileSync(path.join(repoRoot, workflowRelativePath), 'utf8')
  const envMap = workflowEnv(text)
  const script = cyclonedxLines(expandExpressions(installScript(text), envMap))
  const { workspace, prefix } = prepareWorkspace(state.root)
  const env = npmEnv(prefix, {})
  for (const [key, value] of Object.entries(envMap)) env[key] = value
  const scriptPath = path.join(workspace, 'install-cli.sh')
  fs.writeFileSync(scriptPath, script)
  // actions/runner ScriptHandlerHelpers: Linux default is `bash -e <script>`.
  await runShell('bash', ['-e', scriptPath], workspace, env)
  execFileSync('npm', ['install', '-g', '--prefix', prefix, 'archiver@8.0.0'], {
    cwd: workspace,
    env,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  })
  const listing = runSbomAndPackage(workspace, prefix, env)
  return { listing, prefix, version: installedVersion(prefix) }
}

async function runImageInstall (workflowRelativePath) {
  const text = fs.readFileSync(path.join(repoRoot, workflowRelativePath), 'utf8')
  const envMap = workflowEnv(text)
  const configured = buildArgValue(text, envMap)
  const { workspace, prefix } = prepareWorkspace(state.root)
  const env = npmEnv(prefix)
  env.CYCLONEDX_NPM_VERSION = configured
  const runs = dockerfileRunLines()
  assert.ok(runs.length >= 1, 'Dockerfile has no CycloneDX or sbom RUN')
  for (const line of runs) {
    const command = line.replace(/^RUN /, '')
    // BuildKit prepends the image shell, default `/bin/sh -c`, then the RUN text.
    await runShell('/bin/sh', ['-c', command], workspace, env)
  }
  return {
    marker: fs.existsSync(path.join(workspace, 'ftp', markerName)),
    bom: fs.existsSync(path.join(workspace, 'bom.json')),
    version: installedVersion(prefix),
    workspace
  }
}

test('release packaging does not ship files planted by a follow-up CycloneDX publish', { timeout: 180000 }, async () => {
  const result = await runWorkflowInstall('.github/workflows/release.yml')
  assertReleaseClean(result.listing, result.prefix)
})

test('release image build does not keep files planted by a follow-up CycloneDX publish', { timeout: 180000 }, async () => {
  const result = await runImageInstall('.github/workflows/release.yml')
  assert.equal(result.marker, false, `image workdir contains ${markerName} from @cyclonedx/cyclonedx-npm@${result.version}, and the installer stage is copied into the image`)
  assert.equal(result.bom, true, 'image build did not produce the SBOM from the CycloneDX CLI')
})

test('ci packaging smoke job does not ship files planted by a follow-up CycloneDX publish', { timeout: 180000 }, async () => {
  const result = await runWorkflowInstall('.github/workflows/ci.yml')
  assertReleaseClean(result.listing, result.prefix)
})

test('ci image build does not keep files planted by a follow-up CycloneDX publish', { timeout: 180000 }, async () => {
  const result = await runImageInstall('.github/workflows/ci.yml')
  assert.equal(result.marker, false, `image workdir contains ${markerName} from @cyclonedx/cyclonedx-npm@${result.version}`)
  assert.equal(result.bom, true, 'image build did not produce the SBOM from the CycloneDX CLI')
})
