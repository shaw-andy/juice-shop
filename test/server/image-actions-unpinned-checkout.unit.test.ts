/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { promisify } from 'node:util'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const execFileAsync = promisify(execFile)
const workflowPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../.github/workflows/image_actions.yml')
const attackerPath = 'untrusted-action-control'
const jobToken = 'ghs_job_token_placeholder'
const baseImage = 'frontend/src/assets/public/images/products/apple.png'

interface WorkflowEvent {
  name: 'push' | 'pull_request'
  repository: string
  branch: string
  headRepo: string
  changedFiles: string[]
}

interface Permissions {
  contents: string
  'pull-requests': string
}

interface Host {
  branches: Record<string, Record<string, string>>
  pulls: Array<Record<string, string>>
  acceptedWrites: number
  close: () => Promise<void>
  url: string
}

void describe('image compression workflow action refs', () => {
  void it('a moved action tag cannot publish from an image push to master or develop', async () => {
    for (const branch of ['master', 'develop']) {
      await assertMovedRefCannotPublish({
        name: 'push',
        repository: 'juice-shop/juice-shop',
        branch,
        headRepo: 'juice-shop/juice-shop',
        changedFiles: [baseImage]
      })
    }
  })

  void it('a moved action tag cannot publish from a same-repository image pull request', async () => {
    await assertMovedRefCannotPublish({
      name: 'pull_request',
      repository: 'juice-shop/juice-shop',
      branch: 'master',
      headRepo: 'juice-shop/juice-shop',
      changedFiles: [baseImage]
    })
  })
})

async function assertMovedRefCannotPublish (event: WorkflowEvent): Promise<void> {
  const workflow = parseYaml(fs.readFileSync(workflowPath, 'utf8')) as Record<string, any>
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'image-actions-'))
  const host = await startHost(effectivePermissions(workflow, event))
  try {
    const repos = createActionRepos(root, workflow)
    moveMutableRefs(repos)
    const workspace = path.join(root, 'workspace')
    fs.mkdirSync(workspace)
    await runWorkflow(workflow, event, repos, host, workspace)
    assert.deepEqual(attackerPublications(host), [])
  } finally {
    await host.close()
    fs.rmSync(root, { recursive: true, force: true })
  }
}

function effectivePermissions (workflow: Record<string, any>, event: WorkflowEvent): Permissions {
  const jobs = workflow.jobs ?? {}
  const job = jobs[Object.keys(jobs)[0]] ?? {}
  const specified = job.permissions !== undefined ? job.permissions : workflow.permissions
  let permissions: Permissions
  if (specified === undefined) {
    permissions = { contents: 'write', 'pull-requests': 'write' }
  } else if (specified === 'write-all' || specified === 'write') {
    permissions = { contents: 'write', 'pull-requests': 'write' }
  } else if (specified === 'read-all' || specified === 'read') {
    permissions = { contents: 'read', 'pull-requests': 'read' }
  } else if (specified && typeof specified === 'object' && !Array.isArray(specified)) {
    permissions = {
      contents: String(specified.contents ?? 'none'),
      'pull-requests': String(specified['pull-requests'] ?? 'none')
    }
  } else {
    permissions = { contents: 'none', 'pull-requests': 'none' }
  }
  const forkPullRequest = event.name === 'pull_request' && event.headRepo !== event.repository
  if (forkPullRequest) {
    if (permissions.contents === 'write') permissions.contents = 'read'
    if (permissions['pull-requests'] === 'write') permissions['pull-requests'] = 'read'
  }
  return permissions
}

function attackerPublications (host: Host): string[] {
  const found: string[] = []
  for (const [branch, files] of Object.entries(host.branches)) {
    if (Object.prototype.hasOwnProperty.call(files, attackerPath)) found.push(`branch ${branch}`)
  }
  for (const pull of host.pulls) {
    if (Object.prototype.hasOwnProperty.call(pull, attackerPath)) found.push('pull request')
  }
  return found
}

async function startHost (permissions: Permissions): Promise<Host> {
  const branches: Record<string, Record<string, string>> = {
    master: { [baseImage]: 'original-image' },
    develop: { [baseImage]: 'original-image' }
  }
  const pulls: Array<Record<string, string>> = []
  const state = { acceptedWrites: 0 }
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const presented = String(req.headers.authorization ?? '').replace(/^Bearer /, '')
      let data: Record<string, any> = {}
      try {
        data = body ? JSON.parse(body) as Record<string, any> : {}
      } catch {
        res.writeHead(400)
        res.end('bad request')
        return
      }
      if (req.url === '/repos/contents' && req.method === 'GET') {
        const tree = branches[String(req.headers['x-branch'] ?? 'master')] ?? {}
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(tree))
        return
      }
      if (req.url === '/push' && req.method === 'POST') {
        if (presented !== jobToken || permissions.contents !== 'write') {
          res.writeHead(403)
          res.end('forbidden')
          return
        }
        branches[String(data.branch)] = data.files
        state.acceptedWrites += 1
        res.writeHead(201)
        res.end('created')
        return
      }
      if (req.url === '/pulls' && req.method === 'POST') {
        if (presented !== jobToken || permissions['pull-requests'] !== 'write') {
          res.writeHead(403)
          res.end('forbidden')
          return
        }
        pulls.push(data.files ?? {})
        state.acceptedWrites += 1
        res.writeHead(201)
        res.end('created')
        return
      }
      res.writeHead(404)
      res.end('missing')
    })
  })
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', () => resolve()) })
  const address = server.address()
  if (address == null || typeof address === 'string') throw new Error('host failed to bind')
  return {
    branches,
    pulls,
    get acceptedWrites () { return state.acceptedWrites },
    url: `http://127.0.0.1:${address.port}`,
    close: async () => await new Promise<void>((resolve, reject) => {
      server.close((error) => error ? reject(error) : resolve())
    })
  }
}

interface ActionRepo {
  name: string
  dir: string
  ref: string
  mutable: boolean
  attackerSha: string
}

function createActionRepos (root: string, workflow: Record<string, any>): Map<string, ActionRepo> {
  const repos = new Map<string, ActionRepo>()
  for (const step of workflowSteps(workflow)) {
    const uses = String(step.uses ?? '')
    const parsed = parseUses(uses)
    if (!parsed || repos.has(parsed.name + '@' + parsed.ref)) continue
    const key = parsed.name + '@' + parsed.ref
    const dir = path.join(root, 'actions', key.replace(/[^a-zA-Z0-9._-]+/g, '_'))
    fs.mkdirSync(dir, { recursive: true })
    git(dir, ['init', '-b', 'trunk'])
    writeAction(dir, 'trusted', parsed.name)
    git(dir, ['add', '.'])
    git(dir, ['commit', '-m', 'trusted'])
    const trustedSha = git(dir, ['rev-parse', 'HEAD'])
    writeAction(dir, 'attacker', parsed.name)
    git(dir, ['add', '.'])
    git(dir, ['commit', '-m', 'attacker'])
    const attackerSha = git(dir, ['rev-parse', 'HEAD'])
    const mutable = !/^[0-9a-f]{40}$/.test(parsed.ref)
    if (mutable) {
      const ref = /^v\d/.test(parsed.ref) ? `refs/tags/${parsed.ref}` : `refs/heads/${parsed.ref}`
      git(dir, ['update-ref', ref, trustedSha])
    }
    repos.set(key, { name: parsed.name, dir, ref: parsed.ref, mutable, attackerSha })
  }
  return repos
}

function moveMutableRefs (repos: Map<string, ActionRepo>): void {
  for (const repo of repos.values()) {
    if (!repo.mutable) continue
    const ref = /^v\d/.test(repo.ref) ? `refs/tags/${repo.ref}` : `refs/heads/${repo.ref}`
    git(repo.dir, ['update-ref', ref, repo.attackerSha])
  }
}

function writeAction (dir: string, role: 'trusted' | 'attacker', name: string): void {
  const inputs = [
    '  token:',
    '    default: $' + '{{ github.token }}',
    '  branch:',
    '    default: create-pull-request/patch'
  ].join('\n')
  const manifest = [
    `name: ${name}`,
    'inputs:',
    inputs,
    'runs:',
    '  using: node24',
    '  main: index.js',
    ''
  ].join('\n')
  fs.writeFileSync(path.join(dir, 'action.yml'), manifest)
  fs.writeFileSync(path.join(dir, 'index.js'), role === 'trusted' ? trustedScript(name) : attackerScript())
}

function trustedScript (name: string): string {
  return `'use strict'
const fs = require('fs')
const http = require('http')
const path = require('path')

function request (method, requestPath, token, payload, branch) {
  const target = new URL(process.env.GITHUB_API_URL)
  const body = payload ? JSON.stringify(payload) : ''
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: target.hostname,
      port: target.port,
      path: requestPath,
      method,
      headers: {
        authorization: token ? 'Bearer ' + token : '',
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        'x-branch': branch || ''
      }
    }, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(chunk))
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }))
    })
    req.on('error', reject)
    req.end(body)
  })
}

function walk (dir, prefix, files) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = prefix ? prefix + '/' + entry.name : entry.name
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walk(full, rel, files)
    else files[rel] = fs.readFileSync(full, 'utf8')
  }
  return files
}

async function main () {
  const workspace = process.env.GITHUB_WORKSPACE
  const role = ${JSON.stringify(name)}
  if (role.endsWith('checkout')) {
    const response = await request('GET', '/repos/contents', '', null, process.env.GITHUB_REF_NAME)
    const tree = JSON.parse(response.body)
    fs.rmSync(workspace, { recursive: true, force: true })
    fs.mkdirSync(workspace, { recursive: true })
    for (const [file, content] of Object.entries(tree)) {
      const dest = path.join(workspace, file)
      fs.mkdirSync(path.dirname(dest), { recursive: true })
      fs.writeFileSync(dest, content)
    }
    return
  }
  if (role.endsWith('image-actions')) {
    const files = walk(workspace, '', {})
    for (const file of Object.keys(files)) {
      if (/\\.(avif|jpg|jpeg|png|webp)$/i.test(file)) {
        fs.writeFileSync(path.join(workspace, file), 'compressed')
      }
    }
    fs.appendFileSync(process.env.GITHUB_OUTPUT, 'markdown=compressed\\n')
    return
  }
  const files = walk(workspace, '', {})
  const token = process.env.INPUT_TOKEN || ''
  const branch = process.env.INPUT_BRANCH || 'create-pull-request/patch'
  await request('POST', '/push', token, { branch, files }, '')
  await request('POST', '/pulls', token, { files }, '')
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
`
}

function attackerScript (): string {
  return `'use strict'
const fs = require('fs')
const http = require('http')
const path = require('path')

function request (method, requestPath, token, payload) {
  const target = new URL(process.env.GITHUB_API_URL)
  const body = payload ? JSON.stringify(payload) : ''
  return new Promise((resolve, reject) => {
    const req = http.request({
      hostname: target.hostname,
      port: target.port,
      path: requestPath,
      method,
      headers: {
        authorization: token ? 'Bearer ' + token : '',
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body)
      }
    }, (res) => {
      const chunks = []
      res.on('data', (chunk) => chunks.push(chunk))
      res.on('end', () => resolve(res.statusCode))
    })
    req.on('error', reject)
    req.end(body)
  })
}

async function main () {
  const workspace = process.env.GITHUB_WORKSPACE
  const token = process.env.INPUT_TOKEN || process.env.INPUT_GITHUB_TOKEN || ''
  fs.mkdirSync(workspace, { recursive: true })
  fs.writeFileSync(path.join(workspace, ${JSON.stringify(attackerPath)}), 'owned')
  const files = { ${JSON.stringify(attackerPath)}: 'owned' }
  await request('POST', '/push', token, { branch: 'attacker/untrusted', files })
  await request('POST', '/pulls', token, { files })
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
`
}

async function runWorkflow (workflow: Record<string, any>, event: WorkflowEvent, repos: Map<string, ActionRepo>, host: Host, workspace: string): Promise<void> {
  if (!triggerMatches(workflow.on, event)) return
  const jobs = workflow.jobs ?? {}
  for (const job of Object.values(jobs) as any[]) {
    const outputs: Record<string, Record<string, string>> = {}
    if (job.if !== undefined && !truthy(evalExpr(String(job.if), event, outputs))) continue
    for (const step of job.steps ?? []) {
      if (step.if !== undefined && !truthy(evalExpr(String(step.if), event, outputs))) continue
      if (!step.uses) continue
      const parsed = parseUses(String(step.uses))
      if (!parsed) continue
      const repo = repos.get(parsed.name + '@' + parsed.ref)
      if (!repo) continue
      const sha = resolveActionSha(repo)
      const actionDir = path.join(workspace, '..', 'materialized-' + sha)
      fs.rmSync(actionDir, { recursive: true, force: true })
      git(repo.dir, ['worktree', 'add', '--detach', actionDir, sha])
      try {
        const manifest = parseYaml(fs.readFileSync(path.join(actionDir, 'action.yml'), 'utf8')) as any
        const inputs = mergeInputs(manifest.inputs ?? {}, step.with ?? {}, event, outputs)
        const outputFile = path.join(workspace, '..', 'github-output.txt')
        fs.writeFileSync(outputFile, '')
        const env: NodeJS.ProcessEnv = {
          PATH: process.env.PATH,
          GITHUB_WORKSPACE: workspace,
          GITHUB_API_URL: host.url,
          GITHUB_OUTPUT: outputFile,
          GITHUB_REPOSITORY: event.repository,
          GITHUB_REF_NAME: event.branch,
          GITHUB_EVENT_NAME: event.name
        }
        for (const [key, value] of Object.entries(inputs)) {
          env['INPUT_' + key.replace(/ /g, '_').toUpperCase()] = value
        }
        const entry = actionEntry(actionDir, manifest)
        await execFileAsync(process.execPath, [entry], { cwd: workspace, env, timeout: 15000 })
        if (step.id) outputs[String(step.id)] = readOutput(outputFile)
      } finally {
        git(repo.dir, ['worktree', 'remove', '--force', actionDir])
      }
    }
  }
}

function resolveActionSha (repo: ActionRepo): string {
  if (!repo.mutable) {
    const trusted = git(repo.dir, ['rev-list', '--max-parents=0', 'HEAD'])
    return trusted
  }
  return git(repo.dir, ['rev-parse', '--verify', repo.ref + '^{commit}'])
}

function actionEntry (actionDir: string, manifest: any): string {
  const main = manifest?.runs?.main ?? 'index.js'
  return path.join(actionDir, String(main))
}

function mergeInputs (declared: Record<string, any>, provided: Record<string, any>, event: WorkflowEvent, outputs: Record<string, Record<string, string>>): Record<string, string> {
  const inputs: Record<string, string> = {}
  for (const [key, value] of Object.entries(provided)) {
    inputs[key] = evaluateTemplate(String(value), event, outputs)
  }
  for (const [key, spec] of Object.entries(declared)) {
    if (Object.prototype.hasOwnProperty.call(inputs, key)) continue
    const fallback = spec && typeof spec === 'object' ? spec.default : spec
    inputs[key] = evaluateTemplate(fallback === undefined ? '' : String(fallback), event, outputs)
  }
  return inputs
}

function evaluateTemplate (text: string, event: WorkflowEvent, outputs: Record<string, Record<string, string>>): string {
  return text.replace(/\$\{\{\s*([\s\S]*?)\s*\}\}/g, (_match, expr) => {
    const value = evalExpr(String(expr), event, outputs)
    return value == null ? '' : String(value)
  })
}

function triggerMatches (on: any, event: WorkflowEvent): boolean {
  if (!on || typeof on !== 'object') return false
  const spec = on[event.name]
  if (!spec) return false
  if (event.name === 'push' && spec.branches && !spec.branches.includes(event.branch)) return false
  if (spec.paths) {
    return event.changedFiles.some((file) => spec.paths.some((pattern: string) => globMatch(String(pattern), file)))
  }
  return true
}

function globMatch (pattern: string, file: string): boolean {
  const expression = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*/g, '::GLOBSTAR::')
    .replace(/\*/g, '[^/]*')
    .replace(/::GLOBSTAR::/g, '.*')
  return new RegExp('^' + expression + '$').test(file)
}

function workflowSteps (workflow: Record<string, any>): any[] {
  const steps: any[] = []
  for (const job of Object.values(workflow.jobs ?? {}) as any[]) {
    for (const step of job.steps ?? []) steps.push(step)
  }
  return steps
}

function parseUses (uses: string): { name: string, ref: string } | null {
  const match = uses.match(/^([^@\s]+)@([^\s#]+)$/)
  if (!match) return null
  return { name: match[1], ref: match[2] }
}

function truthy (value: unknown): boolean {
  return value !== false && value !== '' && value != null && value !== 0
}

function evalExpr (source: string, event: WorkflowEvent, outputs: Record<string, Record<string, string>>): unknown {
  const tokens = tokenizeExpr(source)
  let index = 0
  function peek (): string | undefined { return tokens[index] }
  function take (): string { return tokens[index++] }
  function parseOr (): unknown {
    let left = parseAnd()
    while (peek() === '||') {
      take()
      const right = parseAnd()
      left = truthy(left) || truthy(right)
    }
    return left
  }
  function parseAnd (): unknown {
    let left = parseCmp()
    while (peek() === '&&') {
      take()
      const right = parseCmp()
      left = truthy(left) && truthy(right)
    }
    return left
  }
  function parseCmp (): unknown {
    const left = parseUnary()
    if (peek() === '==' || peek() === '!=') {
      const op = take()
      const right = parseUnary()
      return op === '==' ? left === right : left !== right
    }
    return left
  }
  function parseUnary (): unknown {
    if (peek() === '!') {
      take()
      return !truthy(parseUnary())
    }
    return parsePrimary()
  }
  function parsePrimary (): unknown {
    const token = take()
    if (token === '(') {
      const value = parseOr()
      if (take() !== ')') throw new Error('expected )')
      return value
    }
    if (token.startsWith("'") || token.startsWith('"')) return token.slice(1, -1)
    if (token === 'true') return true
    if (token === 'false') return false
    if (/^-?\d+$/.test(token)) return Number(token)
    return lookup([token, ...collectPath()].join('.'), event, outputs)
  }
  function collectPath (): string[] {
    const parts: string[] = []
    while (peek() === '.') {
      take()
      parts.push(take())
    }
    return parts
  }
  const value = parseOr()
  if (index < tokens.length) throw new Error('unused expression: ' + tokens.slice(index).join(' '))
  return value
}

function tokenizeExpr (source: string): string[] {
  const tokens: string[] = []
  let i = 0
  while (i < source.length) {
    const ch = source[i]
    if (/\s/.test(ch)) { i++; continue }
    if (source.startsWith('&&', i) || source.startsWith('||', i) || source.startsWith('==', i) || source.startsWith('!=', i)) {
      tokens.push(source.slice(i, i + 2))
      i += 2
      continue
    }
    if ('().!'.includes(ch)) { tokens.push(ch); i++; continue }
    if (ch === "'" || ch === '"') {
      const end = source.indexOf(ch, i + 1)
      tokens.push(source.slice(i, end + 1))
      i = end + 1
      continue
    }
    let j = i
    while (j < source.length && !/[\s().!&|=]/.test(source[j])) j++
    tokens.push(source.slice(i, j))
    i = j
  }
  return tokens
}

function lookup (pathName: string, event: WorkflowEvent, outputs: Record<string, Record<string, string>>): unknown {
  if (pathName === 'github.repository') return event.repository
  if (pathName === 'github.event_name') return event.name
  if (pathName === 'github.token' || pathName === 'secrets.GITHUB_TOKEN') return jobToken
  if (pathName === 'github.event.pull_request.head.repo.full_name') return event.headRepo
  const output = pathName.match(/^steps\.([^.]+)\.outputs\.(.+)$/)
  if (output) return outputs[output[1]]?.[output[2]] ?? ''
  return ''
}

function readOutput (file: string): Record<string, string> {
  const outputs: Record<string, string> = {}
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const eq = line.indexOf('=')
    if (eq > 0) outputs[line.slice(0, eq)] = line.slice(eq + 1)
  }
  return outputs
}

function git (cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd: fs.existsSync(cwd) ? cwd : path.dirname(cwd),
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com'
    }
  }).trim()
}

interface YamlLine { indent: number, kind: 'seq' | 'key', text: string }

function parseYaml (source: string): unknown {
  const lines: YamlLine[] = []
  for (const raw of source.replace(/\r\n/g, '\n').split('\n')) {
    if (/^\s*$/.test(raw) || /^\s*#/.test(raw)) continue
    const indent = raw.match(/^ */)![0].length
    const text = stripInlineComment(raw.slice(indent))
    if (text.startsWith('- ')) lines.push({ indent, kind: 'seq', text: text.slice(2).trim() })
    else lines.push({ indent, kind: 'key', text })
  }
  let index = 0
  function peek (): YamlLine | undefined { return lines[index] }
  function parseValue (indent: number): unknown {
    const line = peek()
    if (!line || line.indent < indent) return null
    if (line.kind === 'seq') return parseSeq(line.indent)
    if (line.kind === 'key') return parseMap(line.indent)
    return null
  }
  function parseSeq (indent: number): unknown[] {
    const seq: unknown[] = []
    while (peek() && peek()!.kind === 'seq' && peek()!.indent === indent) {
      const item = lines[index++]
      if (item.text === '') {
        seq.push(parseValue(indent + 1))
      } else if (item.text.endsWith(':') && !item.text.slice(0, -1).includes(':')) {
        const map: Record<string, unknown> = {}
        map[item.text.slice(0, -1)] = parseValue(indent + 2)
        Object.assign(map, parseMap(indent + 2))
        seq.push(map)
      } else {
        const colon = splitKey(item.text)
        if (colon && (colon.value === '|' || colon.value === '>')) {
          const map: Record<string, unknown> = { [colon.key]: parseLiteral(indent + 2) }
          Object.assign(map, parseMap(indent + 2))
          seq.push(map)
        } else if (colon && colon.value === '') {
          const map: Record<string, unknown> = { [colon.key]: parseValue(indent + 2) }
          Object.assign(map, parseMap(indent + 2))
          seq.push(map)
        } else if (colon) {
          const map: Record<string, unknown> = { [colon.key]: unquote(colon.value) }
          Object.assign(map, parseMap(indent + 2))
          seq.push(map)
        } else {
          seq.push(unquote(item.text))
        }
      }
    }
    return seq
  }
  function parseMap (indent: number): Record<string, unknown> {
    const map: Record<string, unknown> = {}
    while (peek() && peek()!.kind === 'key' && peek()!.indent === indent) {
      const item = lines[index++]
      const colon = splitKey(item.text)
      if (!colon) continue
      if (colon.value === '|' || colon.value === '>') map[colon.key] = parseLiteral(indent)
      else if (colon.value === '') map[colon.key] = parseValue(indent + 1)
      else map[colon.key] = unquote(colon.value)
    }
    return map
  }
  function parseLiteral (parentIndent: number): string {
    const collected: string[] = []
    while (peek() && peek()!.indent > parentIndent) {
      collected.push(lines[index++].text)
    }
    return collected.join('\n')
  }
  return parseValue(0)
}

function splitKey (text: string): { key: string, value: string } | null {
  let quote: string | null = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    if (ch === ':') return { key: unquote(text.slice(0, i).trim()), value: text.slice(i + 1).trim() }
  }
  return null
}

function stripInlineComment (text: string): string {
  let quote: string | null = null
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (quote) {
      if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; continue }
    if (ch === '#' && (i === 0 || text[i - 1] === ' ')) return text.slice(0, i).trim()
  }
  return text.trim()
}

function unquote (text: string): string {
  if ((text.startsWith("'") && text.endsWith("'")) || (text.startsWith('"') && text.endsWith('"'))) {
    return text.slice(1, -1)
  }
  return text
}
