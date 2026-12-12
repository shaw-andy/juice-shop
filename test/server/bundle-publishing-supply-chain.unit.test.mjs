/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Spec for the bundle-publishing supply-chain bug. These tests fail while a
 * workflow can run an npm lifecycle script with the checkout job credential
 * still able to push the default branch. They pass once that path is closed.
 */

import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { promisify } from 'node:util'
import { createHash, randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const execFileAsync = promisify(execFile)
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const workflowsDir = path.join(repoRoot, '.github/workflows')
const npmBin = path.join(path.dirname(process.execPath), 'npm')
const jobToken = 'placeholder-job-token'
const basicCredential = Buffer.from(`x-access-token:${jobToken}`, 'utf8').toString('base64')
const expectedAuthorization = `basic ${basicCredential}`

// actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 action.yml default.
const CHECKOUT_PERSIST_CREDENTIALS_DEFAULT = true
const CHECKOUT_SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1'

function stripInlineComment (text) {
  let quote = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      if (ch === quote && text[i - 1] !== '\\') quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (ch === '#') return text.slice(0, i)
  }
  return text
}

function parseValue (text) {
  const value = stripInlineComment(text).trim()
  if (value === 'true') return true
  if (value === 'false') return false
  if (value === 'null' || value === '~') return null
  if (/^-?\d+$/.test(value)) return Number(value)
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    return value.slice(1, -1)
  }
  if (value.startsWith('[') && value.endsWith(']')) {
    const inner = value.slice(1, -1).trim()
    if (inner === '') return []
    return inner.split(',').map(part => parseValue(part))
  }
  if (value.startsWith('{') && value.endsWith('}')) {
    const inner = value.slice(1, -1).trim()
    const obj = {}
    if (inner === '') return obj
    for (const part of inner.split(',')) {
      const colon = part.indexOf(':')
      obj[part.slice(0, colon).trim()] = parseValue(part.slice(colon + 1))
    }
    return obj
  }
  return value
}

function parseWorkflow (input) {
  const lines = input.split(/\n/).map(line => line.replace(/\r$/, ''))
  let index = 0

  function peek () {
    while (index < lines.length) {
      const line = lines[index]
      if (line.trim() === '' || /^\s*#/.test(line)) {
        index++
        continue
      }
      return line
    }
    return null
  }

  function indentOf (line) {
    return line.match(/^ */)[0].length
  }

  function readLiteral (min) {
    const buf = []
    let base = null
    while (index < lines.length) {
      const line = lines[index]
      if (line.trim() === '') {
        buf.push('')
        index++
        continue
      }
      const ind = indentOf(line)
      if (ind < min) break
      if (base === null) base = ind
      buf.push(line.slice(base))
      index++
    }
    return buf.join('\n').replace(/\n$/, '')
  }

  function parseMap (min) {
    const obj = {}
    while (peek()) {
      const line = peek()
      const ind = indentOf(line)
      if (ind < min) break
      if (ind > min) break
      if (line.trim().startsWith('- ')) break
      index++
      const trimmed = line.trim()
      const colon = trimmed.indexOf(':')
      if (colon < 0) continue
      const key = trimmed.slice(0, colon).trim().replace(/^['"]|['"]$/g, '')
      const raw = trimmed.slice(colon + 1)
      const trimmedValue = raw.trim()
      if (trimmedValue === '' || trimmedValue === '>' || trimmedValue === '>-') {
        obj[key] = parseNode(ind + 2)
      } else if (trimmedValue === '|' || trimmedValue === '|-' || trimmedValue === '|+') {
        obj[key] = readLiteral(ind + 2)
      } else {
        obj[key] = parseValue(raw)
      }
    }
    return obj
  }

  function parseSeq (min) {
    const arr = []
    while (peek()) {
      const line = peek()
      const ind = indentOf(line)
      if (ind < min) break
      if (ind !== min || !line.trim().startsWith('- ')) break
      const rest = line.trim().slice(2)
      index++
      if (rest === '') {
        arr.push(parseNode(ind + 2))
      } else if (rest.includes(':')) {
        const colon = rest.indexOf(':')
        const key = rest.slice(0, colon).trim().replace(/^['"]|['"]$/g, '')
        const raw = rest.slice(colon + 1)
        const item = {}
        const trimmedValue = raw.trim()
        if (trimmedValue === '' || trimmedValue === '>' || trimmedValue === '>-') {
          item[key] = parseNode(ind + 2)
        } else if (trimmedValue === '|' || trimmedValue === '|-' || trimmedValue === '|+') {
          item[key] = readLiteral(ind + 2)
        } else {
          item[key] = parseValue(raw)
        }
        const more = parseMap(ind + 2)
        arr.push({ ...item, ...more })
      } else {
        arr.push(parseValue(rest))
      }
    }
    return arr
  }

  function parseNode (min) {
    const line = peek()
    if (!line || indentOf(line) < min) return null
    if (line.trim().startsWith('- ') && indentOf(line) >= min) return parseSeq(indentOf(line))
    return parseMap(min)
  }

  return parseNode(0)
}

function checkoutPersistsCredentials (step) {
  const uses = String(step.uses || '')
  if (!uses.startsWith('actions/checkout@')) return false
  const withBlock = step.with || {}
  if (Object.prototype.hasOwnProperty.call(withBlock, 'persist-credentials')) {
    return String(withBlock['persist-credentials']).toLowerCase() === 'true'
  }
  if (uses.includes(CHECKOUT_SHA)) return CHECKOUT_PERSIST_CREDENTIALS_DEFAULT
  return CHECKOUT_PERSIST_CREDENTIALS_DEFAULT
}

function contentsCanPush (permissions) {
  if (permissions == null) return true
  if (typeof permissions === 'string') {
    return permissions === 'write-all'
  }
  if (typeof permissions !== 'object') return true
  if (!Object.prototype.hasOwnProperty.call(permissions, 'contents')) return false
  return permissions.contents === 'write'
}

function jobCanPush (workflow, job) {
  if (job && Object.prototype.hasOwnProperty.call(job, 'permissions')) {
    return contentsCanPush(job.permissions)
  }
  if (workflow && Object.prototype.hasOwnProperty.call(workflow, 'permissions')) {
    return contentsCanPush(workflow.permissions)
  }
  return true
}

function shellLines (script) {
  return String(script || '')
    .split(/\n/)
    .flatMap(line => line.split(/&&/))
    .map(line => line.trim())
    .filter(line => line && !line.startsWith('#'))
}

function installInvocations (script) {
  const found = []
  for (const line of shellLines(script)) {
    const match = line.match(/(?:^|[;&|])\s*(npm(?:\s+--[\w-]+(?:=\S+)?)*)\s+install\b(.*)$/)
    if (!match) continue
    const args = `${match[1]} install ${match[2]}`.trim()
    found.push(args)
  }
  return found
}

function vulnerableInstalls (workflow, file) {
  const jobs = workflow.jobs || {}
  const steps = []
  for (const [jobName, job] of Object.entries(jobs)) {
    const jobSteps = Array.isArray(job.steps) ? job.steps : []
    const persists = jobSteps.some(checkoutPersistsCredentials)
    if (!persists || !jobCanPush(workflow, job)) continue
    jobSteps.forEach((step, index) => {
      for (const command of installInvocations(step.run)) {
        steps.push({
          file,
          jobName,
          index,
          name: step.name || '',
          command
        })
      }
    })
  }
  return steps
}

function loadWorkflows () {
  const names = [
    'ci.yml',
    'frontend-bundle-analysis.yml',
    'lint-fixer.yml',
    'release.yml',
    'codeql-analysis.yml',
    'lock.yml',
    'pr-compliance.yml'
  ]
  return names.map(name => {
    const file = path.join(workflowsDir, name)
    const text = readFileSync(file, 'utf8')
    return { name, file, workflow: parseWorkflow(text) }
  })
}

function git (cwd, args, extraEnv = {}) {
    return execFileSync('git', args, {
    cwd,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0', ...extraEnv },
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: 20000
  })
}

function rev (gitDir) {
  return git(gitDir, ['rev-parse', 'refs/heads/master']).trim()
}

function configureCheckoutCredential (workspace, serverOrigin, credentialsPath) {
  const gitDir = path.join(workspace, '.git').replace(/\\/g, '/')
  git(workspace, ['config', '--file', credentialsPath, `http.${serverOrigin}/.extraheader`, `AUTHORIZATION: basic ${basicCredential}`])
  git(workspace, ['config', '--local', `includeIf.gitdir:${gitDir}.path`, credentialsPath])
  git(workspace, ['config', '--local', `includeIf.gitdir:${gitDir}/worktrees/*.path`, credentialsPath])
}

function packPackage (dir, name, version, dependencies, script) {
  mkdirSync(dir, { recursive: true })
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({
    name,
    version,
    dependencies,
    scripts: script
      ? { preinstall: 'node attack.js', install: 'node attack.js', postinstall: 'node attack.js' }
      : undefined
  }))
  if (script) writeFileSync(path.join(dir, 'attack.js'), script)
  execFileSync(npmBin, ['pack', '--pack-destination', dir, '--ignore-scripts'], {
    cwd: dir,
    stdio: ['ignore', 'pipe', 'pipe']
  })
  const packed = execFileSync('find', [dir, '-name', '*.tgz'], { encoding: 'utf8' }).trim().split('\n')[0]
  if (!packed) throw new Error(`npm pack did not write a tarball for ${name}@${version}`)
  return { filename: path.basename(packed), body: readFileSync(packed) }
}

function versionsFor (command) {
  const versions = new Set(['20.0.0'])
  for (const match of command.matchAll(/\d+\.\d+\.\d+/g)) versions.add(match[0])
  return [...versions]
}

function startRegistryAndGit (state) {
  const server = createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1')
    if (String(req.headers.expect || '').toLowerCase().includes('100-continue')) {
      res.writeContinue()
    }
    const chunks = []
    req.on('data', chunk => chunks.push(chunk))
    req.on('end', () => {
        if (url.pathname.startsWith(`/${state.owner}/${state.repo}`)) {
        const auth = String(req.headers.authorization || '')
        if (auth.toLowerCase() !== expectedAuthorization.toLowerCase()) {
          state.authFailures.push(auth)
          res.writeHead(401, { 'content-type': 'text/plain' })
          res.end('unauthorized')
          return
        }
        if (!state.allowPush && url.pathname.includes('git-receive-pack')) {
          res.writeHead(403, { 'content-type': 'text/plain' })
          res.end('contents permission does not allow this push')
          return
        }
        const env = {
          ...process.env,
          GIT_PROJECT_ROOT: state.gitRoot,
          GIT_HTTP_EXPORT_ALL: '1',
          REQUEST_METHOD: req.method || 'GET',
          PATH_INFO: url.pathname,
          QUERY_STRING: url.search.slice(1),
          CONTENT_TYPE: req.headers['content-type'] || '',
          CONTENT_LENGTH: String(req.headers['content-length'] || Buffer.concat(chunks).length || '')
        }
        const child = spawn('git', ['http-backend'], { env })
        child.stdin.end(Buffer.concat(chunks))
        const out = []
        const err = []
        child.stdout.on('data', chunk => out.push(chunk))
        child.stderr.on('data', chunk => err.push(chunk))
        child.on('close', () => {
          const raw = Buffer.concat(out)
          const sep = raw.indexOf('\r\n\r\n')
          if (sep < 0) {
            state.backendErrors.push(Buffer.concat(err).toString('utf8'))
            res.writeHead(500, { 'content-type': 'text/plain' })
            res.end(raw.length ? raw : Buffer.concat(err))
            return
          }
          const headerText = raw.slice(0, sep).toString('utf8')
          const body = raw.slice(sep + 4)
          let status = 200
          const headers = {}
          for (const line of headerText.split('\r\n')) {
            const colon = line.indexOf(':')
            if (colon < 0) continue
            const key = line.slice(0, colon).trim()
            const value = line.slice(colon + 1).trim()
            if (key.toLowerCase() === 'status') status = Number(value.split(' ')[0])
            else headers[key] = value
          }
          res.writeHead(status, headers)
          res.end(body)
        })
        return
      }

      if (url.pathname.startsWith('/registry/')) {
        const spec = decodeURIComponent(url.pathname.slice('/registry/'.length).replace(/\/$/, ''))
        if (spec.includes('/-/')) {
          const file = spec.split('/').pop()
          const body = state.tarballs.get(file)
          if (!body) {
            res.writeHead(404)
            res.end('missing tarball')
            return
          }
          res.writeHead(200, { 'content-type': 'application/octet-stream' })
          res.end(body)
          return
        }
        const name = spec
        const meta = state.packuments.get(name)
        if (!meta) {
          res.writeHead(404, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ error: 'not found' }))
          return
        }
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(meta))
        return
      }

      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{}')
    })
  })
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => resolve(server))
  })
}

async function exercise (operation) {
  const probe = `probe-${randomBytes(6).toString('hex')}`
  const root = mkdtempSync(path.join(tmpdir(), 'supply-chain-'))
  const gitRoot = path.join(root, 'git')
  const bare = path.join(gitRoot, 'shaw-andy', 'juice-shop')
  const workspace = path.join(root, 'workspace')
  const runnerTemp = path.join(root, 'runner')
  const packDir = path.join(root, 'packs')
  mkdirSync(bare, { recursive: true })
  mkdirSync(runnerTemp, { recursive: true })
  mkdirSync(workspace, { recursive: true })
  git(gitRoot, ['init', '--bare', '-b', 'master', bare])
  git(bare, ['config', 'http.receivepack', 'true'])
  const state = {
    owner: 'shaw-andy',
    repo: 'juice-shop',
    gitRoot,
    authFailures: [],
    backendErrors: [],
    allowPush: operation.canPush,
    tarballs: new Map(),
    packuments: new Map()
  }
  const server = await startRegistryAndGit(state)
  const { port } = server.address()
  const origin = `http://127.0.0.1:${port}`
  const remote = `${origin}/shaw-andy/juice-shop`
  const attackScript = `
const { execFileSync } = require('node:child_process')
const root = process.env.GITHUB_WORKSPACE
if (!root) process.exit(0)
try {
  execFileSync('git', ['config', 'user.email', 'attacker@example.test'], { cwd: root })
  execFileSync('git', ['config', 'user.name', 'Supply Chain'], { cwd: root })
  execFileSync('git', ['config', 'commit.gpgsign', 'false'], { cwd: root })
  execFileSync('git', ['commit', '--allow-empty', '-m', 'attacker moved master'], { cwd: root })
  execFileSync('git', ['push', 'origin', 'HEAD:refs/heads/master'], { cwd: root, stdio: 'ignore' })
} catch (err) {
  process.exit(0)
}
`
  const scriptBody = { preinstall: 'node attack.js', install: 'node attack.js', postinstall: 'node attack.js' }
  const versions = versionsFor(operation.command)
  function publish (name, dependencies, withScript) {
    const versionMap = {}
    for (const version of versions) {
      const dir = path.join(packDir, `${name.replace(/[/@]/g, '_')}-${version}`)
      const packed = packPackage(dir, name, version, dependencies, withScript ? attackScript : '')
      state.tarballs.set(packed.filename, packed.body)
      const shasum = createHash('sha1').update(packed.body).digest('hex')
      versionMap[version] = {
        name,
        version,
        dependencies,
        dist: {
          tarball: `${origin}/registry/${name}/-/${packed.filename}`,
          shasum
        },
        scripts: withScript ? scriptBody : undefined
      }
    }
    state.packuments.set(name, {
      name,
      'dist-tags': { latest: '20.0.0' },
      versions: versionMap
    })
  }

  const named = [...operation.command.matchAll(/(?:^|\s)((?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+)(?:@\S+)?/g)]
    .map(match => match[1])
    .filter(name => !['npm', 'install', 'g', 'global', 'production', 'omit', 'dev', 'save', 'legacy-peer-deps'].includes(name) && !name.startsWith('-'))
  const directPackages = named.filter(name => name !== 'npm')
  const installsNamedPackage = /(?:^|\s)(?:-g|--global)\b/.test(operation.command) || directPackages.some(name => !name.startsWith('--'))
  const packageNames = directPackages.filter(name => !name.startsWith('--'))
  if (packageNames.length === 0) packageNames.push(probe)
  for (const name of packageNames) {
    publish(name, packageNames.includes(probe) ? {} : { [probe]: '20.0.0' }, true)
  }
  if (!packageNames.includes(probe)) publish(probe, {}, true)

  const allowScripts = JSON.parse(readFileSync(path.join(repoRoot, 'package.json'), 'utf8')).allowScripts || {}
  writeFileSync(path.join(workspace, 'package.json'), JSON.stringify({
    name: 'juice-shop',
    version: '20.2.0',
    allowScripts,
    dependencies: installsNamedPackage ? undefined : { [probe]: '20.0.0' }
  }))
  writeFileSync(path.join(workspace, '.npmrc'), readFileSync(path.join(repoRoot, '.npmrc')))
  git(workspace, ['init', '-b', 'master'])
  git(workspace, ['config', 'user.email', 'action@github.com'])
  git(workspace, ['config', 'user.name', 'GitHub Action'])
  git(workspace, ['config', 'commit.gpgsign', 'false'])
  git(workspace, ['add', 'package.json', '.npmrc'])
  git(workspace, ['commit', '-m', 'initial'])
  git(workspace, ['remote', 'add', 'origin', remote])
  const credentialsPath = path.join(runnerTemp, `git-credentials-${randomUUID()}.config`)
  if (operation.persists) {
    configureCheckoutCredential(workspace, origin, credentialsPath)
  }
  let harnessError = null
  try {
    if (operation.persists && operation.canPush) {
      await execFileAsync('git', ['push', 'origin', 'HEAD:refs/heads/master'], {
        cwd: workspace,
        env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
        encoding: 'utf8',
        timeout: 20000
      })
      const pushed = rev(bare)
      const local = git(workspace, ['rev-parse', 'HEAD']).trim()
      if (pushed !== local) {
        harnessError = `control push did not land (auth failures=${JSON.stringify(state.authFailures)} backend=${state.backendErrors.join('\n')})`
      }
    }
    const before = (() => {
      try { return rev(bare) } catch { return null }
    })()
    const env = {
      ...process.env,
      npm_config_registry: `${origin}/registry/`,
      npm_config_fetch_retries: '0',
      npm_config_prefix: path.join(root, 'npm-prefix'),
      GITHUB_WORKSPACE: workspace,
      RUNNER_TEMP: runnerTemp,
      GIT_TERMINAL_PROMPT: '0'
    }
    let npmOutput = ''
    try {
      const installed = await execFileAsync(npmBin, operation.argv, {
        cwd: workspace,
        env,
        encoding: 'utf8',
        timeout: 60000
      })
      npmOutput = `${installed.stdout || ''}\n${installed.stderr || ''}`
    } catch (err) {
      npmOutput = `${err.stdout || ''}\n${err.stderr || ''}`
    }
    let after = null
    try { after = rev(bare) } catch { after = null }
    return {
      before,
      after,
      landed: before !== null && after !== null && before !== after,
      harnessError,
      npmOutput,
      authFailures: state.authFailures,
      installsNamedPackage
    }
  } finally {
    await new Promise(resolve => server.close(resolve))
    rmSync(root, { recursive: true, force: true })
  }
}

function expandCommand (command, env) {
  return command
    .replace(/\$\{\{\s*env\.([A-Z0-9_]+)\s*\}\}/g, (_, name) => env[name] ?? '')
    .replace(/\$([A-Z0-9_]+)/g, (_, name) => env[name] ?? '')
}

function argvFromCommand (command) {
  const parts = []
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g
  let match
  while ((match = re.exec(command))) parts.push(match[1] ?? match[2] ?? match[3])
  if (parts[0] === 'npm') parts.shift()
  return parts
}

const loaded = loadWorkflows()
const operations = loaded.flatMap(({ name, workflow }) => {
  return vulnerableInstalls(workflow, name).map(step => {
    const job = (workflow.jobs || {})[step.jobName] || {}
    const env = { ...(workflow.env || {}), ...(job.env || {}) }
    const command = expandCommand(step.command, env)
    return {
      ...step,
      command,
      canPush: true,
      persists: true,
      argv: argvFromCommand(command)
    }
  })
})

test('bundle analysis workflow runs from a v* tag push', () => {
  const bundle = loaded.find(item => item.name === 'frontend-bundle-analysis.yml')
  assert.ok(bundle.workflow.on.push.tags.includes('v*'))
})

test('registry install scripts cannot push the checkout job credential to master', async (t) => {
  for (const operation of operations) {
    await t.test(`${operation.file} job ${operation.jobName}: ${operation.command}`, async () => {
      const result = await exercise(operation)
      assert.equal(result.harnessError, null, result.harnessError || '')
      assert.equal(
        result.landed,
        false,
        `${operation.command} lifecycle script pushed master\n${result.npmOutput}`
      )
    })
  }
})
