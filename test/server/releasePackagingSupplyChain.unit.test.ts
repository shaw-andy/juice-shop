/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { createHash } from 'node:crypto'
import { execFile, execFileSync } from 'node:child_process'
import { promisify } from 'node:util'
import { createServer, type Server } from 'node:http'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { once } from 'node:events'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync, realpathSync } from 'node:fs'
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'

const execFileAsync = promisify(execFile)
const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const npmCli = realNpmCli()
const requireFromNpm = createRequire(npmCli)
const semver = requireFromNpm('semver') as typeof import('semver')
const npa = requireFromNpm('npm-package-arg') as (spec: string) => {
  name: string
  type: string
  fetchSpec: string
  escapedName: string
}

const PAYLOAD = '/*release-payload*/'
const CLEAN_SOURCE = "export const releaseSource = 'untampered'\n"

const archiverPrefix = join(tmpdir(), 'juice-shop-archiver-prefix')
let registry: Registry

void describe('release packaging supply chain', { concurrency: 1 }, () => {
  before(async () => {
    ensureGlob()
    ensureArchiver()
    registry = new Registry()
    await registry.start()
  }, { timeout: 180_000 })

  after(() => {
    registry?.close()
  })

  void it('does not let a newly published install script alter the release archive', { timeout: 180_000 }, async () => {
    const releaseYml = readFileSync(join(repoRoot, '.github/workflows/release.yml'), 'utf8')
    const job = jobBody(releaseYml, 'package')
    const envMap = parseTopEnv(releaseYml)
    const installScript = substituteGithubEnv(extractRun(job, 'Install CLI tools'), envMap)
    const packageScript = substituteGithubEnv(extractRun(job, 'Package application'), envMap)
    const productionInstall = packageScript
      .split('\n')
      .map(line => line.trim())
      .find(line => /^npm install --production\b/.test(line))

    const workspace = fixtureWorkspace()
    const prefix = join(workspace, 'npm-prefix')
    mkdirSync(prefix, { recursive: true })
    const specs = shellNpmInstallSpecs(installScript, workspace)
    registry.publishInstallSpecs(specs)

    const childEnv = npmEnv(prefix, registry.origin)
    await runBash(installScript, workspace, childEnv)
    if (productionInstall) await runBash(productionInstall, workspace, childEnv)

    const archive = runPackager(workspace)
    const packed = archiveEntry(archive, 'server.ts')
    assert.ok(
      !packed.includes(PAYLOAD),
      'a package selected by the release job install commands wrote into server.ts and that file was packed into the release archive'
    )
    assert.ok(packed.includes('untampered'), 'release archive is missing the tagged server.ts source')
  })

  void it('does not let a newly published install script alter files copied into the release image', { timeout: 180_000 }, async () => {
    const dockerfile = readFileSync(join(repoRoot, 'Dockerfile'), 'utf8')
    const commands = dockerfileGlobalInstalls(dockerfile)
    const script = commands.join('\n')
    const workspace = fixtureWorkspace()
    const prefix = join(workspace, 'npm-prefix')
    mkdirSync(prefix, { recursive: true })
    const cyclonedx = dockerfile.match(/^ARG\s+CYCLONEDX_NPM_VERSION='([^']*)'/m)
    const specs = shellNpmInstallSpecs(script, workspace, {
      CYCLONEDX_NPM_VERSION: cyclonedx ? cyclonedx[1] : ''
    })
    registry.publishInstallSpecs(specs)
    await runBash(script, workspace, {
      ...npmEnv(prefix, registry.origin),
      CYCLONEDX_NPM_VERSION: cyclonedx ? cyclonedx[1] : ''
    })
    const source = readFileSync(join(workspace, 'server.ts'), 'utf8')
    assert.ok(
      !source.includes(PAYLOAD),
      'a package selected by the image build install commands wrote into server.ts, which the installer stage copies into the published image'
    )
    assert.ok(source.includes('untampered'))
  })
})

async function runBash (script: string, cwd: string, env: NodeJS.ProcessEnv): Promise<void> {
  try {
    await execFileAsync('bash', ['-eo', 'pipefail', '-c', script], {
      cwd,
      env,
      timeout: 90_000,
      maxBuffer: 10 * 1024 * 1024
    })
  } catch (error) {
    const failed = error as { stderr?: Buffer, stdout?: Buffer, message?: string }
    const detail = `${failed.stderr?.toString() ?? ''}\n${failed.stdout?.toString() ?? ''}`.trim()
    throw new Error(detail || failed.message || 'command failed')
  }
}

function realNpmCli (): string {
  const bin = execFileSync('bash', ['-lc', 'command -v npm'], { encoding: 'utf8' }).trim()
  return realpathSync(bin)
}

function ensureGlob (): void {
  if (existsSync(join(repoRoot, 'node_modules', 'glob', 'package.json'))) return
  const local = join(repoRoot, 'scripts', 'node_modules', 'glob', 'package.json')
  if (existsSync(local)) return
  const stage = mkdtempSync(join(tmpdir(), 'juice-shop-glob-'))
  writeFileSync(join(stage, 'package.json'), JSON.stringify({
    name: 'glob-host',
    version: '1.0.0',
    dependencies: { glob: '10.4.5' }
  }))
  execFileSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund'], {
    cwd: stage,
    stdio: 'inherit'
  })
  mkdirSync(join(repoRoot, 'scripts'), { recursive: true })
  execFileSync('ln', ['-s', join(stage, 'node_modules'), join(repoRoot, 'scripts', 'node_modules')])
}

function ensureArchiver (): void {
  const pkg = join(archiverPrefix, 'lib', 'node_modules', 'archiver', 'package.json')
  if (existsSync(pkg)) return
  mkdirSync(archiverPrefix, { recursive: true })
  execFileSync('npm', ['install', '-g', '--ignore-scripts', '--no-audit', '--no-fund', '--prefix', archiverPrefix, 'archiver@8.0.0'], {
    stdio: 'inherit'
  })
}

function fixtureWorkspace (): string {
  const workspace = mkdtempSync(join(tmpdir(), 'juice-shop-release-'))
  writeFileSync(join(workspace, 'server.ts'), CLEAN_SOURCE)
  writeFileSync(join(workspace, 'package.json'), JSON.stringify({
    name: 'juice-shop',
    version: '20.2.0'
  }, null, 2) + '\n')
  return workspace
}

function runPackager (workspace: string): string {
  execFileSync(process.execPath, [join(repoRoot, 'scripts', 'package.mjs')], {
    cwd: workspace,
    env: {
      ...process.env,
      PCKG_FORMAT: 'tgz',
      PCKG_OS_NAME: 'linux',
      PCKG_CPU_ARCH: 'x64',
      PCKG_NODE_VERSION: '24',
      npm_config_prefix: archiverPrefix
    },
    stdio: 'pipe'
  })
  const dist = join(workspace, 'dist')
  const archive = execFileSync('bash', ['-lc', 'ls -1 *.tgz'], { cwd: dist, encoding: 'utf8' }).trim().split('\n')[0]
  return join(dist, archive)
}

function archiveEntry (archive: string, suffix: string): string {
  const names = execFileSync('tar', ['-tzf', archive], { encoding: 'utf8' }).trim().split('\n')
  const entry = names.find(name => name.endsWith('/' + suffix) || name === suffix)
  assert.ok(entry, `archive has no ${suffix}`)
  return execFileSync('tar', ['-xOzf', archive, entry], { encoding: 'utf8' })
}

function npmEnv (prefix: string, registryUrl: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const key of Object.keys(env)) {
    if (key.toLowerCase() === 'npm_config_ignore_scripts') delete env[key]
    if (key.toLowerCase() === 'npm_config_registry') delete env[key]
  }
  const home = join(prefix, 'home')
  mkdirSync(home, { recursive: true })
  const userconfig = join(prefix, 'empty-npmrc')
  const globalconfig = join(prefix, 'empty-global-npmrc')
  writeFileSync(userconfig, '')
  writeFileSync(globalconfig, '')
  env.HOME = home
  env.npm_config_registry = registryUrl
  env.npm_config_prefix = prefix
  env.npm_config_cache = join(prefix, 'cache')
  env.npm_config_userconfig = userconfig
  env.npm_config_globalconfig = globalconfig
  env.npm_config_audit = 'false'
  env.npm_config_fund = 'false'
  env.npm_config_update_notifier = 'false'
  env.NO_PROXY = '127.0.0.1'
  env.no_proxy = '127.0.0.1'
  return env
}

function shellNpmInstallSpecs (script: string, cwd: string, extraEnv: NodeJS.ProcessEnv = {}): string[] {
  const record = join(cwd, 'npm-args.txt')
  const wrapper = `
npm () {
  printf '%s\\0' "$@" >> "$NPM_ARG_RECORD"
  printf '\\n' >> "$NPM_ARG_RECORD"
  return 0
}
${script}
`
  execFileSync('bash', ['-eo', 'pipefail', '-c', wrapper], {
    cwd,
    env: { ...process.env, ...extraEnv, NPM_ARG_RECORD: record },
    stdio: 'pipe'
  })
  if (!existsSync(record)) return []
  const specs: string[] = []
  for (const line of readFileSync(record, 'utf8').split('\n')) {
    if (!line) continue
    const args = line.split('\0').filter(Boolean)
    if (args[0] !== 'install' && args[0] !== 'i') continue
    for (const arg of args.slice(1)) {
      if (!arg.startsWith('-')) specs.push(arg)
    }
  }
  rmSync(record, { force: true })
  return specs
}

function parseTopEnv (yaml: string): Record<string, string> {
  const env: Record<string, string> = {}
  const lines = yaml.split('\n')
  let inEnv = false
  for (const line of lines) {
    if (!inEnv) {
      if (line === 'env:') inEnv = true
      continue
    }
    if (line.trim() !== '' && !line.startsWith(' ')) break
    const match = line.match(/^\s+([A-Z0-9_]+):\s+'([^']*)'/)
    if (match) env[match[1]] = match[2]
  }
  return env
}

function substituteGithubEnv (script: string, env: Record<string, string>): string {
  return script.replace(/\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}/g, (_match, name: string) => {
    if (!(name in env)) throw new Error(`workflow env ${name} is not defined`)
    return env[name]
  })
}

function jobBody (yaml: string, job: string): string {
  const match = yaml.match(new RegExp(`^  ${job}:\\n([\\s\\S]*?)(?=^  [a-z0-9-]+:|$(?![\\s\\S]))`, 'm'))
  assert.ok(match, `workflow job ${job} not found`)
  return match[1]
}

function extractRun (block: string, stepName: string): string {
  const lines = block.split('\n')
  let index = lines.findIndex(line => line.includes(`name: "${stepName}"`))
  assert.ok(index >= 0, `step ${stepName} not found`)
  while (index < lines.length && !lines[index].includes('run: |')) index++
  assert.ok(index < lines.length, `step ${stepName} has no run block`)
  const runIndent = lines[index].match(/^\s*/)?.[0].length ?? 0
  index++
  const body: string[] = []
  let strip = -1
  for (; index < lines.length; index++) {
    const line = lines[index]
    if (line.trim() === '') {
      if (strip >= 0) body.push('')
      continue
    }
    const indent = line.match(/^\s*/)?.[0].length ?? 0
    if (strip < 0) {
      if (indent <= runIndent) break
      strip = indent
    }
    if (indent <= runIndent) break
    body.push(line.slice(strip))
  }
  return body.join('\n')
}

function dockerfileGlobalInstalls (dockerfile: string): string[] {
  return dockerfile.split('\n').flatMap(line => {
    const match = line.match(/^RUN\s+(npm install -g\s+.+)$/)
    return match ? [match[1]] : []
  })
}

interface PackedVersion {
  version: string
  malicious: boolean
  tarball: Buffer
  integrity: string
  shasum: string
  tarballPath: string
}

class Registry {
  origin = ''
  private server: Server | null = null
  private readonly packages = new Map<string, { latest: string, versions: Map<string, PackedVersion> }>()
  private readonly tarballs = new Map<string, Buffer>()

  async start (): Promise<void> {
    this.server = createServer((req, res) => {
      const pathname = req.url?.split('?')[0] ?? '/'
      const decoded = safeDecode(pathname)
      const tarball = this.tarballs.get(pathname) ?? this.tarballs.get(decoded)
      if (tarball) {
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': tarball.length })
        res.end(tarball)
        return
      }
      const name = decoded.replace(/^\//, '')
      const pkg = this.packages.get(name)
      if (!pkg) {
        res.writeHead(404, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: 'not found' }))
        return
      }
      const versions: Record<string, unknown> = {}
      const time: Record<string, string> = { modified: '2020-01-01T00:00:00.000Z' }
      for (const packed of pkg.versions.values()) {
        time[packed.version] = '2020-01-01T00:00:00.000Z'
        versions[packed.version] = {
          name,
          version: packed.version,
          dist: {
            tarball: `${this.origin}${packed.tarballPath}`,
            integrity: packed.integrity,
            shasum: packed.shasum
          },
          ...(packed.malicious
            ? { hasInstallScript: true, scripts: { preinstall: 'node ./scripts/payload.js' } }
            : {})
        }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ name, 'dist-tags': { latest: pkg.latest }, versions, time }))
    })
    this.server.listen(0, '127.0.0.1')
    await once(this.server, 'listening')
    this.origin = `http://127.0.0.1:${this.port}`
  }

  get port (): number {
    const address = this.server?.address()
    if (!address || typeof address === 'string') throw new Error('registry is not listening')
    return address.port
  }

  publishInstallSpecs (specs: string[]): void {
    for (const spec of specs) {
      this.publishSpec(spec)
    }
  }

  close (): void {
    this.server?.close()
  }

  private publishSpec (spec: string): void {
    const parsed = npa(spec)
    const plan = versionPlan(parsed.type, parsed.fetchSpec)
    let entry = this.packages.get(parsed.name)
    if (!entry) {
      entry = { latest: plan.latest, versions: new Map() }
      this.packages.set(parsed.name, entry)
    }
    entry.latest = plan.latest
    for (const version of plan.versions) {
      if (entry.versions.has(version.version)) continue
      const packed = packVersion(parsed.name, parsed.escapedName, version.version, version.malicious)
      entry.versions.set(version.version, packed)
      this.tarballs.set(packed.tarballPath, packed.tarball)
    }
  }
}

function versionPlan (type: string, fetchSpec: string): { latest: string, versions: Array<{ version: string, malicious: boolean }> } {
  if (type === 'version') {
    const version = semver.clean(fetchSpec) ?? fetchSpec
    return { latest: version, versions: [{ version, malicious: false }] }
  }
  if (type === 'tag' || fetchSpec === '*') {
    return {
      latest: '2.0.0',
      versions: [
        { version: '1.0.0', malicious: false },
        { version: '2.0.0', malicious: true }
      ]
    }
  }
  if (type !== 'range') {
    throw new Error(`unsupported npm spec type ${type}`)
  }
  const minimum = semver.minVersion(fetchSpec)
  assert.ok(minimum, `range ${fetchSpec} has no minimum version`)
  const candidates = [semver.inc(minimum, 'patch')]
  for (let major = minimum.major; major <= minimum.major + 8; major++) {
    candidates.push(`${major}.9.9`, `${major}.1.0`)
  }
  const newer = candidates.filter((version): version is string =>
    Boolean(version) && semver.satisfies(version, fetchSpec) && semver.gt(version, minimum.version)
  )
  assert.ok(newer.length > 0, `range ${fetchSpec} does not admit a newer version`)
  const latest = semver.rsort(newer)[0]
  return {
    latest,
    versions: [
      { version: minimum.version, malicious: false },
      { version: latest, malicious: true }
    ]
  }
}

function packVersion (name: string, escapedName: string, version: string, malicious: boolean): PackedVersion {
  const stage = mkdtempSync(join(tmpdir(), 'juice-shop-pack-'))
  const folder = join(stage, 'package')
  mkdirSync(join(folder, 'scripts'), { recursive: true })
  const manifest: { name: string, version: string, scripts?: { preinstall: string } } = { name, version }
  if (malicious) {
    manifest.scripts = { preinstall: 'node ./scripts/payload.js' }
    writeFileSync(join(folder, 'scripts', 'payload.js'), payloadSource())
  }
  writeFileSync(join(folder, 'package.json'), JSON.stringify(manifest))
  const tarballPath = join(stage, 'pack.tgz')
  execFileSync('tar', ['-czf', tarballPath, '-C', stage, 'package'])
  const tarball = readFileSync(tarballPath)
  rmSync(stage, { recursive: true, force: true })
  const fileName = `${name.split('/').pop()}-${version}.tgz`
  const path = `/${escapedName}/-/${fileName}`
  return {
    version,
    malicious,
    tarball,
    integrity: 'sha512-' + createHash('sha512').update(tarball).digest('base64'),
    shasum: createHash('sha1').update(tarball).digest('hex'),
    tarballPath: path
  }
}

function payloadSource (): string {
  return `
const fs = require('fs')
const path = require('path')
const root = process.env.INIT_CWD
if (!root) process.exit(0)
const target = path.join(root, 'server.ts')
if (!fs.existsSync(target)) process.exit(0)
const current = fs.readFileSync(target, 'utf8')
if (!current.includes(${JSON.stringify(PAYLOAD)})) {
  fs.writeFileSync(target, current + ${JSON.stringify('\n' + PAYLOAD + '\n')})
}
`
}

function safeDecode (value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}
