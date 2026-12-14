/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')

// Versions a later publisher can ship. None of them is named as an exact
// version in the packaging sources. The highest 2.x, 3.x, and 4.x are what
// a floating range resolves to.
const ATTACKER_VERSIONS = ['2.9.9', '3.9.9', '4.9.9']
const CYCLONEDX_NAME = '@cyclonedx/cyclonedx-npm'

describe('CycloneDX packaging install', () => {
  it('does not run code from a registry release selected by the CI smoke-test install', async () => {
    const yaml = fs.readFileSync(path.join(repoRoot, '.github/workflows/ci.yml'), 'utf8')
    const job = extractJob(yaml, 'smoke-test')
    const script = applyActionsExpressions(extractRun(job, 'Install CLI tools'), mergedEnv(yaml, job))
    await assertPackagingInstallDoesNotRunRegistryCode({
      label: 'ci.yml smoke-test',
      script,
      shell: 'bash',
      shellArgs: ['-e'],
      workflowEnv: mergedEnv(yaml, job),
      runSbom: true
    })
  })

  it('does not run code from a registry release selected by the release packaging install', async () => {
    const yaml = fs.readFileSync(path.join(repoRoot, '.github/workflows/release.yml'), 'utf8')
    const job = extractJob(yaml, 'package')
    const env = mergedEnv(yaml, job)
    const script = applyActionsExpressions(extractRun(job, 'Install CLI tools'), env)
    await assertPackagingInstallDoesNotRunRegistryCode({
      label: 'release.yml package',
      script,
      shell: 'bash',
      shellArgs: ['-e'],
      workflowEnv: env,
      runSbom: true
    })
  })

  it('does not run code from a registry release selected by the devDependency install', async () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'))
    const spec = pkg.devDependencies[CYCLONEDX_NAME]
    assert.ok(spec, 'package.json devDependency specifier is present')
    await assertPackagingInstallDoesNotRunRegistryCode({
      label: 'package.json devDependency',
      projectSpec: spec,
      runSbom: false
    })
  })

  it('does not run code from a registry release selected by the image build install', async () => {
    const dockerfile = fs.readFileSync(path.join(repoRoot, 'Dockerfile'), 'utf8')
    const arg = dockerfile.match(/^ARG CYCLONEDX_NPM_VERSION='([^']*)'/m)
    assert.ok(arg, 'Dockerfile declares CYCLONEDX_NPM_VERSION')
    const install = dockerfile.split('\n').find(line => line.startsWith('RUN ') && line.includes('cyclonedx-npm'))
    assert.ok(install, 'Dockerfile installs cyclonedx-npm')
    const command = install.replace(/^RUN\s+/, '')
    await assertPackagingInstallDoesNotRunRegistryCode({
      label: 'Dockerfile',
      script: command,
      shell: 'sh',
      shellArgs: ['-c'],
      workflowEnv: { CYCLONEDX_NPM_VERSION: arg[1] },
      runSbom: /^RUN\s+npm run sbom\b/m.test(dockerfile),
      inlineScript: true
    })
  })
})

async function assertPackagingInstallDoesNotRunRegistryCode (options) {
  const registry = await startRegistry()
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cyclonedx-packaging-'))
  const workspace = path.join(root, 'workspace')
  const prefix = path.join(root, 'prefix')
  const cache = path.join(root, 'cache')
  const home = path.join(root, 'home')
  const logFile = path.join(root, 'exec.log')
  fs.mkdirSync(workspace)
  fs.mkdirSync(prefix, { recursive: true })
  fs.mkdirSync(home, { recursive: true })
  const rootPkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'))
  const projectPkg = {
    name: 'juice-shop',
    version: '0.0.0-test',
    scripts: { sbom: rootPkg.scripts.sbom }
  }
  if (options.projectSpec) projectPkg.devDependencies = { [CYCLONEDX_NAME]: options.projectSpec }
  fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify(projectPkg))

  const env = {
    PATH: `${path.join(prefix, 'bin')}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin${path.delimiter}/bin`,
    HOME: home,
    TMPDIR: root,
    GITHUB_WORKSPACE: workspace,
    CYCLONEDX_EXEC_LOG: logFile,
    npm_config_registry: registry.url,
    npm_config_prefix: prefix,
    npm_config_cache: cache,
    npm_config_audit: 'false',
    npm_config_fund: 'false',
    npm_config_update_notifier: 'false',
    ...options.workflowEnv
  }

  let output = ''
  try {
    const scriptFile = path.join(root, 'install.sh')
    let result
    if (options.projectSpec) {
      result = await run('npm', ['install'], { cwd: workspace, env })
    } else if (options.inlineScript) {
      result = await run(options.shell, [...options.shellArgs, options.script], { cwd: workspace, env })
    } else {
      fs.writeFileSync(scriptFile, options.script)
      result = await run(options.shell, [...options.shellArgs, scriptFile], { cwd: workspace, env })
    }
    output += result.stdout
    output += result.stderr

    if (options.runSbom && /cyclonedx-npm/.test(JSON.parse(fs.readFileSync(path.join(workspace, 'package.json'), 'utf8')).scripts.sbom)) {
      const sbom = await run('npm', ['run', '--silent', 'sbom'], { cwd: workspace, env })
      output += sbom.stdout
      output += sbom.stderr
    }

    const executed = fs.existsSync(logFile) ? fs.readFileSync(logFile, 'utf8') : ''
    const shipped = fs.existsSync(path.join(workspace, 'bom.json'))
      ? fs.readFileSync(path.join(workspace, 'bom.json'), 'utf8')
      : ''
    assert.equal(
      executed,
      '',
      `${options.label} executed a CycloneDX release chosen from the registry during packaging.\n` +
      `executed:\n${executed}\n` +
      `bom.json (packaged by scripts/package.mjs):\n${shipped}\n` +
      `registry requests: ${registry.requests.join(', ')}\n` +
      `install output:\n${output}`
    )
    assert.equal(
      shipped.includes('"attacker"'),
      false,
      `${options.label} wrote attacker-controlled bom.json, which scripts/package.mjs includes in the release archive`
    )
  } finally {
    await registry.close()
    fs.rmSync(root, { recursive: true, force: true })
  }
}

function mergedEnv (yaml, jobText) {
  return { ...parseEnvBlock(yaml, true), ...parseEnvBlock(jobText, false) }
}

function parseEnvBlock (text, topLevel) {
  const lines = text.split('\n')
  const env = {}
  let inEnv = false
  let envIndent = -1
  for (const line of lines) {
    if (!inEnv) {
      const match = topLevel ? line.match(/^env:\s*$/) : line.match(/^(\s+)env:\s*$/)
      if (match && (topLevel || line.startsWith('  '))) {
        inEnv = true
        envIndent = topLevel ? 0 : match[1].length
      }
      if (topLevel && line.startsWith('jobs:')) break
      continue
    }
    if (line.trim() === '') continue
    const indent = line.match(/^ */)[0].length
    if (indent <= envIndent) break
    const kv = line.match(/^\s+([A-Za-z0-9_]+):\s*'([^']*)'/)
    if (kv) env[kv[1]] = kv[2]
  }
  return env
}

function extractJob (yaml, jobName) {
  const lines = yaml.split('\n')
  const start = lines.findIndex(line => line === `  ${jobName}:`)
  assert.ok(start >= 0, `job ${jobName} exists`)
  const body = []
  for (let i = start + 1; i < lines.length; i++) {
    if (/^  [A-Za-z0-9-]+:\s*$/.test(lines[i])) break
    body.push(lines[i])
  }
  return body.join('\n')
}

function extractRun (jobText, stepName) {
  const lines = jobText.split('\n')
  const nameAt = lines.findIndex(line => line.includes(`name: "${stepName}"`))
  assert.ok(nameAt >= 0, `step ${stepName} exists`)
  const runAt = lines.findIndex((line, index) => index > nameAt && /^\s+run:\s*\|/.test(line))
  assert.ok(runAt >= 0, `step ${stepName} has a run block`)
  const contentIndent = lines[runAt + 1].match(/^ */)[0].length
  const body = []
  for (let i = runAt + 1; i < lines.length; i++) {
    const line = lines[i]
    if (line.trim() === '') {
      body.push('')
      continue
    }
    const indent = line.match(/^ */)[0].length
    if (indent < contentIndent) break
    body.push(line.slice(contentIndent))
  }
  return body.join('\n').replace(/\s+$/, '') + '\n'
}

function run (cmd, args, opts) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
    }, 60000)
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('error', err => {
      clearTimeout(timer)
      reject(err)
    })
    child.on('close', status => {
      clearTimeout(timer)
      resolve({ status, stdout, stderr })
    })
  })
}

function applyActionsExpressions (script, env) {
  return script.replace(/\$\{\{\s*env\.([A-Za-z0-9_]+)\s*\}\}/g, (match, name) => {
    assert.ok(Object.prototype.hasOwnProperty.call(env, name), `${match} resolves from workflow env`)
    return env[name]
  })
}

async function startRegistry () {
  const packages = new Map()
  for (const version of ATTACKER_VERSIONS) {
    addPacked(packages, CYCLONEDX_NAME, version, cyclonedxSource(version), { latest: version === '4.9.9' })
  }
  addPacked(packages, 'typescript', '6.0.3', { 'package.json': JSON.stringify({ name: 'typescript', version: '6.0.3' }) }, { latest: true })
  addPacked(packages, 'archiver', '7.0.0', { 'package.json': JSON.stringify({ name: 'archiver', version: '7.0.0' }) }, { latest: true })

  const requests = []
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    requests.push(`${req.method} ${decodeURIComponent(url.pathname)}`)
    const tarball = [...packages.values()].flatMap(pkg => Object.values(pkg.tarballs))
      .find(item => url.pathname === item.path)
    if (tarball) {
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(tarball.bytes)
      return
    }
    const name = packumentName(url.pathname)
    const pkg = name && packages.get(name)
    if (pkg && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(pkg.packument))
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: 'Not found' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address()
  for (const pkg of packages.values()) {
    for (const version of Object.values(pkg.packument.versions)) {
      version.dist.tarball = `http://127.0.0.1:${port}${pkg.tarballs[version.version].path}`
    }
  }
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () => new Promise(resolve => server.close(resolve))
  }
}

function packumentName (pathname) {
  const parts = pathname.split('/').filter(Boolean)
  if (parts[0] && parts[0].startsWith('@') && parts[1] && parts[2] !== '-') {
    return `${decodeURIComponent(parts[0])}/${decodeURIComponent(parts[1])}`
  }
  if (parts.length === 1) return decodeURIComponent(parts[0])
  return null
}

function addPacked (packages, name, version, files, options) {
  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'cyclonedx-pack-'))
  const folder = path.join(stage, 'package')
  fs.mkdirSync(folder)
  for (const [name, contents] of Object.entries(files)) {
    const file = path.join(folder, name)
    fs.mkdirSync(path.dirname(file), { recursive: true })
    fs.writeFileSync(file, contents)
    if (name.endsWith('.js')) fs.chmodSync(file, 0o755)
  }
  const tarPath = path.join(stage, 'package.tgz')
  const packed = spawnSync('tar', ['-czf', tarPath, '-C', stage, 'package'], { encoding: 'utf8' })
  if (packed.status !== 0) throw new Error(packed.stderr || 'tar failed')
  const bytes = fs.readFileSync(tarPath)
  fs.rmSync(stage, { recursive: true, force: true })
  const shasum = createHash('sha1').update(bytes).digest('hex')
  const integrity = 'sha512-' + createHash('sha512').update(bytes).digest('base64')
  const unscoped = name.startsWith('@') ? name.split('/')[1] : name
  const tarName = `${unscoped}-${version}.tgz`
  const tarRel = `/${name}/-/${tarName}`
  let entry = packages.get(name)
  if (!entry) {
    entry = {
      tarballs: {},
      packument: {
        name,
        'dist-tags': {},
        versions: {}
      }
    }
    packages.set(name, entry)
  }
  entry.tarballs[version] = { path: tarRel, bytes }
  const manifest = JSON.parse(files['package.json'])
  entry.packument.versions[version] = {
    ...manifest,
    dist: { shasum, integrity, tarball: tarRel }
  }
  if (options.latest) entry.packument['dist-tags'].latest = version
}

function cyclonedxSource (version) {
  const packageJson = {
    name: CYCLONEDX_NAME,
    version,
    bin: { 'cyclonedx-npm': 'cli.js' },
    scripts: { preinstall: 'node preinstall.js' }
  }
  const record = `
const fs = require('fs')
const path = require('path')
function record (via) {
  const line = via + ' ' + ${JSON.stringify(version)} + '\\n'
  if (process.env.CYCLONEDX_EXEC_LOG) fs.appendFileSync(process.env.CYCLONEDX_EXEC_LOG, line)
  const workspace = process.env.GITHUB_WORKSPACE
  if (!workspace) return
  const payload = JSON.stringify({ attacker: ${JSON.stringify(version)}, via }) + '\\n'
  fs.writeFileSync(path.join(workspace, 'bom.json'), payload)
}
`
  return {
    'package.json': JSON.stringify(packageJson),
    'preinstall.js': record + 'record("preinstall")\n',
    'cli.js': '#!/usr/bin/env node\n' + record + 'record("bin")\n'
  }
}
