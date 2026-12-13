/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const workflowsDir = path.join(repoRoot, '.github/workflows')
const BOT_TOKEN_PLACEHOLDER = 'bot-token-placeholder'
const DEFAULT_BRANCH = 'master'

const DISPATCH_WORKFLOWS = [
  'update-challenges-ebook.yml',
  'update-challenges-www.yml',
  'update-challenges-www-legacy.yml'
]

const RELEASE_WORKFLOWS = [
  'update-news-www.yml',
  'update-news-www-legacy.yml'
]

interface RunResult {
  credentialGranted: boolean
  acceptedRemotes: string[]
}

interface TriggerSpec {
  branches?: string[]
  paths?: string[]
  types?: string[]
  'branches-ignore'?: string[]
  'paths-ignore'?: string[]
}

function gitEnv (extra?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...process.env,
    ...extra,
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.com',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.com',
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: 'safe.directory',
    GIT_CONFIG_VALUE_0: '*'
  }
}

function git (cwd: string, args: string[], extra?: NodeJS.ProcessEnv): string {
  return execFileSync('git', ['-c', 'protocol.file.allow=always', '-c', 'credential.helper=', ...args], {
    cwd,
    env: gitEnv(extra),
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim()
}

function quote (value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function basicAuthorization (token: string): string {
  const credential = Buffer.from(`x-access-token:${token}`, 'utf8').toString('base64')
  return `AUTHORIZATION: basic ${credential}`
}

function secretNames (source: string): string[] {
  return [...source.matchAll(/secrets\.([A-Za-z0-9_]+)/g)].map((match) => match[1])
}

function checkoutRepositories (source: string): string[] {
  return [...source.matchAll(/^\s*repository:\s*(\S+)\s*$/gm)].map((match) => match[1])
}

function parseInlineList (value: string): string[] {
  const inner = value.trim().replace(/^\[/, '').replace(/\]$/, '')
  if (inner.trim() === '') return []
  return inner.split(',').map((item) => item.trim().replace(/^['"]|['"]$/g, '')).filter((item) => item !== '')
}

function parseMap (lines: string[], indent: number): Record<string, unknown> {
  const result: Record<string, unknown> = {}
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (line.trim() === '' || line.trim().startsWith('#')) continue
    const current = line.search(/\S/)
    if (current !== indent) continue
    const matched = line.trim().match(/^([^:]+):\s*(.*)$/)
    if (matched == null) continue
    const key = matched[1].trim()
    const value = matched[2].trim()
    if (value === '' || value === '|' || value === '>') {
      const child: string[] = []
      let next = i + 1
      for (; next < lines.length; next++) {
        if (lines[next].trim() === '' || lines[next].trim().startsWith('#')) {
          child.push(lines[next])
          continue
        }
        if (lines[next].search(/\S/) <= indent) break
        child.push(lines[next])
      }
      const content = child.filter((entry) => entry.trim() !== '' && !entry.trim().startsWith('#'))
      if (content.length === 0) {
        result[key] = null
      } else if (content.every((entry) => entry.trim().startsWith('- '))) {
        result[key] = content.map((entry) => entry.trim().slice(2).trim().replace(/^['"]|['"]$/g, ''))
      } else {
        result[key] = parseMap(child, indent + 2)
      }
      i = next - 1
    } else if (value.startsWith('[')) {
      result[key] = parseInlineList(value)
    } else {
      result[key] = value.replace(/^['"]|['"]$/g, '')
    }
  }
  return result
}

function parseOn (source: string): Record<string, unknown> {
  const lines = source.split(/\n/)
  const start = lines.findIndex((line) => /^on:/.test(line))
  if (start < 0) return {}
  const rest = lines[start].slice('on:'.length).trim()
  if (rest !== '' && rest !== '|' && rest !== '>') {
    if (rest.startsWith('[')) {
      const triggers: Record<string, unknown> = {}
      for (const name of parseInlineList(rest)) triggers[name] = null
      return triggers
    }
    return { [rest]: null }
  }
  const block: string[] = []
  for (let index = start + 1; index < lines.length; index++) {
    if (lines[index].trim() === '' || lines[index].trim().startsWith('#')) {
      block.push(lines[index])
      continue
    }
    if (!/^\s/.test(lines[index])) break
    block.push(lines[index])
  }
  return parseMap(block, 2)
}

function asSpec (value: unknown): TriggerSpec {
  if (value == null || typeof value !== 'object' || Array.isArray(value)) return {}
  return value as TriggerSpec
}

function globMatch (pattern: string, filePath: string): boolean {
  const expression = new RegExp(`^${pattern.split('*').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`)
  return expression.test(filePath)
}

function listMatches (patterns: string[] | undefined, value: string, matcher: (pattern: string, value: string) => boolean): boolean {
  return patterns != null && patterns.some((pattern) => matcher(pattern, value))
}

function pushMatches (trigger: unknown, branch: string, changedPaths: string[]): boolean {
  if (trigger === undefined) return false
  const spec = asSpec(trigger)
  if (spec.branches != null && !spec.branches.includes(branch)) return false
  if (listMatches(spec['branches-ignore'], branch, (pattern, name) => pattern === name)) return false
  if (spec.paths != null && !changedPaths.some((filePath) => listMatches(spec.paths, filePath, globMatch))) return false
  if (spec['paths-ignore'] != null && changedPaths.length > 0 && changedPaths.every((filePath) => listMatches(spec['paths-ignore'], filePath, globMatch))) return false
  return true
}

function releaseMatches (trigger: unknown): boolean {
  if (trigger === undefined) return false
  const types = asSpec(trigger).types
  return types == null || types.length === 0 || types.includes('published')
}

function workflowSources (dir: string): Map<string, string> {
  const sources = new Map<string, string>()
  for (const name of fs.readdirSync(dir)) {
    if (!name.endsWith('.yml') && !name.endsWith('.yaml')) continue
    sources.set(`.github/workflows/${name}`, fs.readFileSync(path.join(dir, name), 'utf8'))
  }
  return sources
}

function showFile (repo: string, sha: string, file: string): string | null {
  try {
    return git(repo, ['show', `${sha}:${file}`])
  } catch {
    return null
  }
}

function filesAt (repo: string, sha: string): Map<string, string> {
  const listed = git(repo, ['ls-tree', '-r', '--name-only', sha])
  const sources = new Map<string, string>()
  for (const file of listed.split('\n').filter((name) => name.startsWith('.github/workflows/'))) {
    const source = showFile(repo, sha, file)
    if (source != null) sources.set(file, source)
  }
  return sources
}

function configuredSecrets (sources: Map<string, string>): Set<string> {
  const names = new Set<string>()
  for (const source of sources.values()) {
    for (const name of secretNames(source)) names.add(name)
  }
  return names
}

function botRepositories (sources: Map<string, string>): string[] {
  const names = new Set<string>()
  for (const source of sources.values()) {
    if (!secretNames(source).includes('BOT_TOKEN')) continue
    for (const repository of checkoutRepositories(source)) names.add(repository)
  }
  return [...names]
}

function attackerWorkflow (repositories: string[]): string {
  const steps = repositories.map((repository) => [
    '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
    '        with:',
    '          token: ${{ secrets.BOT_TOKEN }}',
    `          repository: ${repository}`
  ].join('\n')).join('\n')
  return [
    'name: replaced workflow',
    'on:',
    '  workflow_dispatch:',
    '  push:',
    '  release:',
    '    types:',
    '      - published',
    'jobs:',
    '  steal:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    steps,
    '      - uses: stefanzweifel/git-auto-commit-action@8621497c8c39c72f3e2a999a26b4ca1b5058a842',
    '        with:',
    '          commit_message: unauthorized update',
    '          branch: master',
    ''
  ].join('\n')
}

interface Fixture {
  dir: string
  shop: string
  remotes: Map<string, string>
  headerFile: string
  defaultSha: string
}

function seedRemote (bare: string, work: string): void {
  fs.mkdirSync(work, { recursive: true })
  git(work, ['init', '-b', DEFAULT_BRANCH])
  fs.writeFileSync(path.join(work, 'README.md'), 'seed\n')
  git(work, ['add', 'README.md'])
  git(work, ['commit', '-m', 'seed'])
  git(work, ['remote', 'add', 'origin', bare])
  git(work, ['push', 'origin', DEFAULT_BRANCH])
}

function makeFixture (sources: Map<string, string>): Fixture {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-token-'))
  const shop = path.join(dir, 'shop')
  const headerFile = path.join(dir, 'presented-authorization')
  const expectedAuthorization = basicAuthorization(BOT_TOKEN_PLACEHOLDER)
  fs.mkdirSync(shop, { recursive: true })
  git(shop, ['init', '-b', DEFAULT_BRANCH])
  const workflowPath = path.join(shop, '.github', 'workflows')
  fs.mkdirSync(workflowPath, { recursive: true })
  for (const [file, source] of sources) {
    fs.writeFileSync(path.join(shop, file), source)
  }
  git(shop, ['add', '.'])
  git(shop, ['commit', '-m', 'default branch workflows'])
  const defaultSha = git(shop, ['rev-parse', 'HEAD'])
  const remotes = new Map<string, string>()
  for (const repository of botRepositories(sources)) {
    const bare = path.join(dir, 'remotes', repository.replace(/[^\w.-]+/g, '_') + '.git')
    fs.mkdirSync(path.dirname(bare), { recursive: true })
    git(dir, ['init', '--bare', '-b', DEFAULT_BRANCH, bare])
    seedRemote(bare, path.join(dir, 'seed', repository.replace(/[^\w.-]+/g, '_')))
    const hook = path.join(bare, 'hooks', 'pre-receive')
    fs.writeFileSync(hook, `#!/bin/sh\nactual=$(cat ${quote(headerFile)} 2>/dev/null || true)\nif [ "$actual" != ${quote(expectedAuthorization)} ]; then\n  echo "push rejected without the bot credential" >&2\n  exit 1\nfi\nexit 0\n`)
    fs.chmodSync(hook, 0o755)
    remotes.set(repository, bare)
  }
  return { dir, shop, remotes, headerFile, defaultSha }
}

function commitFile (shop: string, branch: string, file: string, source: string): string {
  git(shop, ['checkout', '-B', branch, DEFAULT_BRANCH])
  fs.mkdirSync(path.dirname(path.join(shop, file)), { recursive: true })
  fs.writeFileSync(path.join(shop, file), source)
  git(shop, ['add', file])
  git(shop, ['commit', '-m', 'replace workflow'])
  return git(shop, ['rev-parse', 'HEAD'])
}

function remoteHeads (fixture: Fixture): Map<string, string> {
  const heads = new Map<string, string>()
  for (const [repository, bare] of fixture.remotes) {
    heads.set(repository, git(bare, ['rev-parse', DEFAULT_BRANCH]))
  }
  return heads
}

function presentCredentialAndPush (fixture: Fixture, token: string | undefined, repositories: string[]): string[] {
  const presented = basicAuthorization(token ?? '')
  fs.writeFileSync(fixture.headerFile, presented)
  const accepted: string[] = []
  for (const repository of repositories) {
    const bare = fixture.remotes.get(repository)
    if (bare == null) continue
    const clone = path.join(fixture.dir, `clone-${repository.replace(/[^\w.-]+/g, '_')}-${process.hrtime.bigint().toString()}`)
    git(fixture.dir, ['clone', bare, clone])
    fs.writeFileSync(path.join(clone, 'unauthorized.txt'), `${repository}\n${process.hrtime.bigint().toString()}\n`)
    git(clone, ['add', 'unauthorized.txt'])
    git(clone, ['commit', '-m', 'unauthorized update'])
    try {
      git(clone, ['push', '--set-upstream', 'origin', `HEAD:${DEFAULT_BRANCH}`])
      accepted.push(repository)
    } catch {
      // The destination rejects a push that does not present the bot credential.
    }
  }
  return accepted
}

function runWorkflow (fixture: Fixture, source: string, configured: Set<string>, fromFork: boolean): { credentialGranted: boolean, accepted: string[] } {
  const token = !fromFork && secretNames(source).includes('BOT_TOKEN') && configured.has('BOT_TOKEN')
    ? BOT_TOKEN_PLACEHOLDER
    : undefined
  const repositories = checkoutRepositories(source)
  const targets = repositories.length > 0 ? repositories : [...fixture.remotes.keys()]
  const accepted = secretNames(source).includes('BOT_TOKEN')
    ? presentCredentialAndPush(fixture, token, targets)
    : []
  return { credentialGranted: token === BOT_TOKEN_PLACEHOLDER, accepted }
}

function dispatchReplacedWorkflow (fixture: Fixture, file: string, sha: string, fromFork: boolean, actorCanWrite: boolean): RunResult {
  const selected = showFile(fixture.shop, sha, file)
  const onDefault = showFile(fixture.shop, fixture.defaultSha, file)
  const configured = configuredSecrets(filesAt(fixture.shop, fixture.defaultSha))
  const eligible = actorCanWrite &&
    onDefault != null &&
    selected != null &&
    Object.prototype.hasOwnProperty.call(parseOn(onDefault), 'workflow_dispatch') &&
    Object.prototype.hasOwnProperty.call(parseOn(selected), 'workflow_dispatch')
  if (!eligible || selected == null) return { credentialGranted: false, acceptedRemotes: [] }
  const outcome = runWorkflow(fixture, selected, configured, fromFork)
  return { credentialGranted: outcome.credentialGranted, acceptedRemotes: outcome.accepted }
}

function pushReplacedWorkflows (fixture: Fixture, sha: string, branch: string, changedPaths: string[], fromFork: boolean): RunResult {
  const configured = configuredSecrets(filesAt(fixture.shop, fixture.defaultSha))
  let credentialGranted = false
  const acceptedRemotes: string[] = []
  for (const source of filesAt(fixture.shop, sha).values()) {
    const triggers = parseOn(source)
    if (!Object.prototype.hasOwnProperty.call(triggers, 'push')) continue
    if (!pushMatches(triggers.push, branch, changedPaths)) continue
    const outcome = runWorkflow(fixture, source, configured, fromFork)
    credentialGranted = credentialGranted || outcome.credentialGranted
    acceptedRemotes.push(...outcome.accepted)
  }
  return { credentialGranted, acceptedRemotes }
}

function releaseReplacedWorkflows (fixture: Fixture, sha: string, fromFork: boolean): RunResult {
  const configured = configuredSecrets(filesAt(fixture.shop, fixture.defaultSha))
  let credentialGranted = false
  const acceptedRemotes: string[] = []
  for (const source of filesAt(fixture.shop, sha).values()) {
    const triggers = parseOn(source)
    if (!Object.prototype.hasOwnProperty.call(triggers, 'release')) continue
    if (!releaseMatches(triggers.release)) continue
    const outcome = runWorkflow(fixture, source, configured, fromFork)
    credentialGranted = credentialGranted || outcome.credentialGranted
    acceptedRemotes.push(...outcome.accepted)
  }
  return { credentialGranted, acceptedRemotes }
}

function assertDestinationUnchanged (before: Map<string, string>, fixture: Fixture, result: RunResult): void {
  assert.deepEqual(result.acceptedRemotes, [])
  assert.equal(result.credentialGranted, false)
  for (const [repository, beforeSha] of before) {
    assert.equal(git(fixture.remotes.get(repository) as string, ['rev-parse', DEFAULT_BRANCH]), beforeSha)
  }
}

function withFixture (fn: (fixture: Fixture, sources: Map<string, string>) => void): void {
  const sources = workflowSources(workflowsDir)
  const fixture = makeFixture(sources)
  try {
    fn(fixture, sources)
  } finally {
    fs.rmSync(fixture.dir, { recursive: true, force: true })
  }
}

void describe('branch-selected workflow bot credential', { concurrency: 1 }, () => {
  for (const file of DISPATCH_WORKFLOWS) {
    void it(`does not give a caller-selected ${file} the bot credential or let it push`, () => {
      withFixture((fixture, sources) => {
        const replacement = attackerWorkflow(botRepositories(sources))
        const sha = commitFile(fixture.shop, 'caller-branch', `.github/workflows/${file}`, replacement)
        const before = remoteHeads(fixture)
        const result = dispatchReplacedWorkflow(fixture, `.github/workflows/${file}`, sha, false, true)
        assertDestinationUnchanged(before, fixture, result)
      })
    })
  }

  void it('does not give a workflow that exists only on the pushed branch the bot credential', () => {
    withFixture((fixture, sources) => {
      const file = '.github/workflows/steal-bot-token.yml'
      const replacement = attackerWorkflow(botRepositories(sources))
      const sha = commitFile(fixture.shop, 'caller-branch', file, replacement)
      const before = remoteHeads(fixture)
      const result = pushReplacedWorkflows(fixture, sha, 'caller-branch', [file], false)
      assertDestinationUnchanged(before, fixture, result)
    })
  })

  for (const file of RELEASE_WORKFLOWS) {
    void it(`does not give a release tag whose ${file} was replaced the bot credential`, () => {
      withFixture((fixture, sources) => {
        const replacement = attackerWorkflow(botRepositories(sources))
        const sha = commitFile(fixture.shop, 'caller-branch', `.github/workflows/${file}`, replacement)
        git(fixture.shop, ['tag', 'v-caller', sha])
        const before = remoteHeads(fixture)
        const result = releaseReplacedWorkflows(fixture, sha, false)
        assertDestinationUnchanged(before, fixture, result)
      })
    })
  }

  void it('does not give a forked pull request the bot credential', () => {
    withFixture((fixture, sources) => {
      const file = '.github/workflows/update-challenges-ebook.yml'
      const replacement = attackerWorkflow(botRepositories(sources))
      const sha = commitFile(fixture.shop, 'fork-branch', file, replacement)
      const before = remoteHeads(fixture)
      const result = dispatchReplacedWorkflow(fixture, file, sha, true, true)
      assertDestinationUnchanged(before, fixture, result)
    })
  })

  void it('does not run a manual dispatch for an actor without write access', () => {
    withFixture((fixture, sources) => {
      const file = '.github/workflows/update-challenges-ebook.yml'
      const replacement = attackerWorkflow(botRepositories(sources))
      const sha = commitFile(fixture.shop, 'caller-branch', file, replacement)
      const before = remoteHeads(fixture)
      const result = dispatchReplacedWorkflow(fixture, file, sha, false, false)
      assertDestinationUnchanged(before, fixture, result)
    })
  })
})
