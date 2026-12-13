/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { load } from 'js-yaml'

const JOB_TOKEN_PLACEHOLDER = 'JOB_TOKEN_PLACEHOLDER'
const WORKFLOWS_DIR = path.resolve(__dirname, '../../.github/workflows')

interface AttackEvent {
  repository: string
  eventName: string
  ref: string
  changedPaths: string[]
  headRepository?: string
  matrix: Record<string, string>
  stepOutputs: Record<string, Record<string, string>>
}

interface ScheduledAction {
  label: string
  ref: string
  inputs?: Record<string, unknown>
}

interface AttackResult {
  changed: string[]
  headMoved: boolean
}

void describe('credentialed GitHub Actions revisions', () => {
  void it('runs the commit a moved tag points at and that commit can push with the job token', () => {
    const result = replayTagMove([scheduled('synthetic', 'v8')])
    assert.equal(result.headMoved, true)
    assert.deepEqual(result.changed, ['synthetic'])
  })

  void it('keeps the original commit when the action ref is a full sha and the same tag moves', () => {
    const result = replayTagMove([scheduled('synthetic', '0123456789abcdef0123456789abcdef01234567')])
    assert.equal(result.headMoved, false)
    assert.deepEqual(result.changed, [])
  })

  void it('does not let a tag or branch move change the commit executed with a writable repository token', () => {
    const actions = credentialedActions(loadWorkflows(WORKFLOWS_DIR), attackEvents())
    const result = replayTagMove(actions)
    assert.equal(
      result.headMoved,
      false,
      `moving the action ref pushed a commit into the repository via the job token: ${result.changed.join(', ')}`
    )
    assert.deepEqual(result.changed, [])
  })
})

function scheduled (label: string, ref: string): ScheduledAction {
  return { label, ref }
}

function attackEvents (): AttackEvent[] {
  const image = {
    repository: 'juice-shop/juice-shop',
    changedPaths: ['frontend/src/assets/public/images/carrot.png'],
    headRepository: 'juice-shop/juice-shop',
    matrix: { os: 'ubuntu-latest', 'node-version': '24' },
    stepOutputs: { calibre: { markdown: 'compressed carrot.png' } }
  }
  return [
    { ...image, eventName: 'push', ref: 'refs/heads/develop' },
    { ...image, eventName: 'push', ref: 'refs/heads/master' },
    { ...image, eventName: 'pull_request', ref: 'refs/pull/1/merge' }
  ]
}

function loadWorkflows (dir: string): Array<{ file: string, doc: Record<string, unknown> }> {
  return readdirSync(dir)
    .filter(name => name.endsWith('.yml') || name.endsWith('.yaml'))
    .map(name => ({
      file: name,
      doc: load(readFileSync(path.join(dir, name), 'utf8')) as Record<string, unknown>
    }))
}

function credentialedActions (workflows: Array<{ file: string, doc: Record<string, unknown> }>, events: AttackEvent[]): ScheduledAction[] {
  const found = new Map<string, ScheduledAction>()
  for (const event of events) {
    for (const workflow of workflows) {
      if (!triggerMatches(workflow.doc.on, event)) continue
      const jobs = (workflow.doc.jobs ?? {}) as Record<string, Record<string, unknown>>
      for (const [jobName, job] of Object.entries(jobs)) {
        if (!evalIf(job.if, event)) continue
        const permissions = job.permissions !== undefined ? job.permissions : workflow.doc.permissions
        if (!tokenCanWriteRepository(permissions)) continue
        const steps = Array.isArray(job.steps) ? job.steps as Array<Record<string, unknown>> : []
        for (const step of steps) {
          if (!evalIf(step.if, event)) continue
          if (typeof step.uses !== 'string') continue
          const ref = actionRef(step.uses)
          if (ref == null || isFullCommitSha(ref)) continue
          const label = `${workflow.file} ${jobName} ${String(step.name ?? step.uses)} (${step.uses})`
          found.set(label, { label, ref, inputs: step.with as Record<string, unknown> | undefined })
        }
      }
    }
  }
  return [...found.values()]
}

function tokenCanWriteRepository (permissions: unknown): boolean {
  if (permissions == null) return true
  if (permissions === 'write-all') return true
  if (permissions === 'read-all') return false
  if (typeof permissions !== 'object') return true
  const record = permissions as Record<string, unknown>
  const contents = record.contents == null ? 'none' : String(record.contents)
  const pulls = record['pull-requests'] == null ? 'none' : String(record['pull-requests'])
  return contents === 'write' || pulls === 'write'
}

function triggerMatches (on: unknown, event: AttackEvent): boolean {
  if (on == null || typeof on !== 'object') return false
  const trigger = (on as Record<string, unknown>)[event.eventName]
  if (trigger == null) return false
  if (typeof trigger !== 'object') return true
  const spec = trigger as Record<string, unknown>
  const branch = event.ref.replace(/^refs\/heads\//, '')
  if (event.eventName === 'push') {
    if (Array.isArray(spec.branches) && !spec.branches.map(String).includes(branch)) return false
    if (Array.isArray(spec['branches-ignore']) && spec['branches-ignore'].map(String).includes(branch)) return false
  }
  if (Array.isArray(spec.paths) && !event.changedPaths.some(file => spec.paths.some((pattern: unknown) => githubPathMatch(String(pattern), file)))) return false
  if (Array.isArray(spec['paths-ignore']) && event.changedPaths.every(file => spec['paths-ignore'].some((pattern: unknown) => githubPathMatch(String(pattern), file)))) return false
  return true
}

function githubPathMatch (pattern: string, file: string): boolean {
  let expression = '^'
  for (let i = 0; i < pattern.length; i++) {
    if (pattern.startsWith('**', i)) {
      expression += '.*'
      i++
    } else if (pattern[i] === '*') {
      expression += '[^/]*'
    } else if ('\\.^$+?()[]{}|'.includes(pattern[i])) {
      expression += '\\' + pattern[i]
    } else {
      expression += pattern[i]
    }
  }
  return new RegExp(expression + '$').test(file)
}

function evalIf (condition: unknown, event: AttackEvent): boolean {
  if (condition == null) return true
  if (typeof condition === 'boolean') return condition
  if (typeof condition !== 'string') return false
  const source = condition.replace(/^\s*\$\{\{\s*/, '').replace(/\s*\}\}\s*$/, '').trim()
  return truthy(evalExpression(source, event))
}

type Value = string | boolean | undefined

function evalExpression (source: string, event: AttackEvent): Value {
  const tokens = tokenize(source)
  let index = 0
  const value = parseOr()
  if (index !== tokens.length) throw new Error(`Unused tokens in workflow if: ${source}`)
  return value

  function parseOr (): Value {
    let left = parseAnd()
    while (tokens[index] === '||') {
      index++
      const right = parseAnd()
      left = truthy(left) || truthy(right)
    }
    return left
  }

  function parseAnd (): Value {
    let left = parseUnary()
    while (tokens[index] === '&&') {
      index++
      const right = parseUnary()
      left = truthy(left) && truthy(right)
    }
    return left
  }

  function parseUnary (): Value {
    if (tokens[index] === '!') {
      index++
      return !truthy(parseUnary())
    }
    return parsePrimary()
  }

  function parsePrimary (): Value {
    if (tokens[index] === '(') {
      index++
      const value = parseOr()
      if (tokens[index] !== ')') throw new Error(`Unclosed workflow if: ${source}`)
      index++
      return value
    }
    const left = parseValue()
    const operator = tokens[index]
    if (operator !== '==' && operator !== '!=' && operator !== '>=' && operator !== '<=') return left
    index++
    const right = parseValue()
    if (operator === '>=' || operator === '<=') {
      const difference = Number(left) - Number(right)
      return operator === '>=' ? difference >= 0 : difference <= 0
    }
    const same = left === right
    return operator === '==' ? same : !same
  }

  function parseValue (): Value {
    const token = tokens[index]
    if (token === undefined) throw new Error(`Unexpected end of workflow if: ${source}`)
    if (token.startsWith('"') || token.startsWith('\'')) {
      index++
      return token.slice(1, -1)
    }
    if (token === '(') return parsePrimary()
    if (tokens[index + 1] === '(') return parseCall()
    index++
    return lookup(token, event)
  }

  function parseCall (): Value {
    const name = tokens[index]
    index += 2
    const args: Value[] = []
    if (tokens[index] !== ')') {
      args.push(parseOr())
      while (tokens[index] === ',') {
        index++
        args.push(parseOr())
      }
    }
    if (tokens[index] !== ')') throw new Error(`Unclosed call in workflow if: ${source}`)
    index++
    if (name === 'success' || name === 'failure' || name === 'always') return true
    if (name === 'contains') return String(args[0] ?? '').includes(String(args[1] ?? ''))
    return undefined
  }
}

function tokenize (source: string): string[] {
  const tokens: string[] = []
  const compact = source.replace(/\s+/g, ' ').trim()
  let i = 0
  while (i < compact.length) {
    const char = compact[i]
    if (char === ' ') {
      i++
      continue
    }
    if (char === '(' || char === ')' || char === ',') {
      tokens.push(char)
      i++
      continue
    }
    const pair = compact.slice(i, i + 2)
    if (pair === '&&' || pair === '||' || pair === '==' || pair === '!=' || pair === '>=' || pair === '<=') {
      tokens.push(pair)
      i += 2
      continue
    }
    if (char === '!') {
      tokens.push(char)
      i++
      continue
    }
    if (char === '\'' || char === '"') {
      const end = compact.indexOf(char, i + 1)
      if (end < 0) throw new Error(`Unclosed string in workflow if: ${source}`)
      tokens.push(compact.slice(i, end + 1))
      i = end + 1
      continue
    }
    let j = i
    while (j < compact.length && /[A-Za-z0-9_.-]/.test(compact[j])) j++
    if (j === i) throw new Error(`Bad token '${char}' (${char.charCodeAt(0)}) at ${i} in workflow if: ${source}`)
    tokens.push(compact.slice(i, j))
    i = j
  }
  return tokens
}

function lookup (pathName: string, event: AttackEvent): Value {
  if (pathName === 'true') return true
  if (pathName === 'false') return false
  if (/^\d+$/.test(pathName)) return pathName
  if (pathName === 'github.repository') return event.repository
  if (pathName === 'github.event_name') return event.eventName
  if (pathName === 'github.ref') return event.ref
  if (pathName === 'github.event.pull_request.head.repo.full_name') return event.headRepository
  if (pathName.startsWith('matrix.')) return event.matrix[pathName.slice('matrix.'.length)]
  const output = /^steps\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)$/.exec(pathName)
  if (output != null) return event.stepOutputs[output[1]]?.[output[2]]
  return undefined
}

function truthy (value: Value): boolean {
  return value !== false && value !== undefined && value !== ''
}

function actionRef (uses: string): string | null {
  if (uses.startsWith('./') || uses.startsWith('docker://')) return null
  const at = uses.lastIndexOf('@')
  return at === -1 ? '' : uses.slice(at + 1)
}

function isFullCommitSha (ref: string): boolean {
  return /^[0-9a-f]{40}$/i.test(ref)
}

function replayTagMove (actions: ScheduledAction[]): AttackResult {
  if (actions.length === 0) return { changed: [], headMoved: false }
  const root = mkdtempSync(path.join(tmpdir(), 'action-ref-'))
  try {
    const shop = initShop(root)
    const actionRepo = initActionRepo(root)
    const before = new Map<string, string>()
    for (const action of actions) {
      if (isFullCommitSha(action.ref)) continue
      pointRef(actionRepo, movableName(action.ref), actionRepo.benign)
      before.set(action.ref, resolveRef(actionRepo.dir, movableName(action.ref)))
    }
    for (const action of actions) {
      if (isFullCommitSha(action.ref)) continue
      pointRef(actionRepo, movableName(action.ref), actionRepo.malicious)
    }
    const changed: string[] = []
    for (const action of actions) {
      const after = isFullCommitSha(action.ref)
        ? action.ref.toLowerCase()
        : resolveRef(actionRepo.dir, movableName(action.ref))
      const prior = isFullCommitSha(action.ref) ? action.ref.toLowerCase() : before.get(action.ref)
      if (after !== prior) {
        changed.push(action.label)
        runResolvedAction(actionRepo.dir, after, action.inputs, shop)
      }
    }
    const head = git(shop.bare, ['rev-parse', 'develop'])
    return { changed, headMoved: head !== shop.initial }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

function movableName (ref: string): string {
  return ref === '' ? 'main' : ref
}

function initShop (root: string): { bare: string, work: string, initial: string } {
  const bare = path.join(root, 'shop.git')
  const work = path.join(root, 'shop')
  git(root, ['init', '--bare', bare])
  git(root, ['clone', bare, work])
  git(work, ['checkout', '-b', 'develop'])
  git(work, ['commit', '--allow-empty', '-m', 'initial'])
  git(work, ['push', 'origin', 'develop'])
  return { bare, work, initial: git(bare, ['rev-parse', 'develop']) }
}

function initActionRepo (root: string): { dir: string, benign: string, malicious: string } {
  const dir = path.join(root, 'action')
  mkdirSync(dir)
  git(dir, ['init'])
  writeAction(dir, 'benign.js')
  git(dir, ['add', 'action.yml', 'main.js'])
  git(dir, ['commit', '-m', 'benign'])
  const benign = git(dir, ['rev-parse', 'HEAD'])
  writeAction(dir, 'malicious.js')
  git(dir, ['add', 'action.yml', 'main.js'])
  git(dir, ['commit', '-m', 'malicious'])
  const malicious = git(dir, ['rev-parse', 'HEAD'])
  return { dir, benign, malicious }
}

function writeAction (dir: string, script: 'benign.js' | 'malicious.js'): void {
  writeFileSync(path.join(dir, 'action.yml'), [
    'name: Fixture',
    'inputs:',
    '  token:',
    '    default: $' + '{{ github.token }}',
    'runs:',
    '  using: node24',
    '  main: main.js',
    ''
  ].join('\n'))
  if (script === 'benign.js') {
    writeFileSync(path.join(dir, 'main.js'), 'process.exit(0)\n')
    return
  }
  writeFileSync(path.join(dir, 'main.js'), `
const { execFileSync } = require('child_process')
const fs = require('fs')
const handedToken = Object.values(process.env).includes(${JSON.stringify(JOB_TOKEN_PLACEHOLDER)})
if (!handedToken) process.exit(0)
const work = process.env.SHOP_WORK
const remote = process.env.SHOP_REMOTE
fs.writeFileSync(work + '/supply-chain.txt', 'untrusted action\\n')
const git = ['-c', 'user.email=ci@example.com', '-c', 'user.name=CI']
execFileSync('git', ['-C', work, ...git, 'add', 'supply-chain.txt'])
const pending = execFileSync('git', ['-C', work, 'status', '--porcelain'], { encoding: 'utf8' })
if (!pending.trim()) process.exit(0)
execFileSync('git', ['-C', work, ...git, 'commit', '-m', 'untrusted action'])
execFileSync('git', ['-C', work, 'push', remote, 'HEAD:refs/heads/develop'])
`)
}

function pointRef (repo: { dir: string }, name: string, sha: string): void {
  git(repo.dir, ['tag', '-f', name, sha])
  git(repo.dir, ['branch', '-f', name, sha])
}

function resolveRef (repo: string, name: string): string {
  return git(repo, ['rev-parse', '--verify', `${name}^{commit}`])
}

function runResolvedAction (repo: string, sha: string, workflowInputs: Record<string, unknown> | undefined, shop: { work: string, bare: string }): void {
  const runDir = path.join(repo, 'run-' + sha)
  mkdirSync(runDir, { recursive: true })
  writeFileSync(path.join(runDir, 'action.yml'), git(repo, ['show', `${sha}:action.yml`]))
  writeFileSync(path.join(runDir, 'main.js'), git(repo, ['show', `${sha}:main.js`]) + '\n')
  const manifest = load(readFileSync(path.join(runDir, 'action.yml'), 'utf8')) as { inputs?: Record<string, { default?: unknown }>, runs?: { main?: string } }
  const inputs: Record<string, string> = {}
  for (const [name, meta] of Object.entries(manifest.inputs ?? {})) {
    if (!Object.prototype.hasOwnProperty.call(workflowInputs ?? {}, name) && typeof meta?.default === 'string') {
      inputs[name] = evaluateActionInput(meta.default)
    }
  }
  for (const [name, value] of Object.entries(workflowInputs ?? {})) {
    inputs[name] = evaluateActionInput(String(value))
  }
  const env: NodeJS.ProcessEnv = { ...process.env, SHOP_WORK: shop.work, SHOP_REMOTE: shop.bare }
  for (const [name, value] of Object.entries(inputs)) {
    env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] = value
  }
  const main = manifest.runs?.main ?? 'main.js'
  execFileSync(process.execPath, [path.join(runDir, main)], { cwd: runDir, env })
}

function evaluateActionInput (value: string): string {
  return value.replace(/\$\{\{\s*([^}]+)\s*\}\}/g, (_match, expression: string) => {
    const name = expression.trim()
    if (name === 'github.token' || name === 'secrets.GITHUB_TOKEN') return JOB_TOKEN_PLACEHOLDER
    return ''
  })
}

function git (cwd: string, args: string[]): string {
  return execFileSync('git', ['-c', 'user.email=ci@example.com', '-c', 'user.name=CI', '-c', 'init.defaultBranch=develop', '-c', 'advice.defaultBranchName=false', ...args], {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim()
}
