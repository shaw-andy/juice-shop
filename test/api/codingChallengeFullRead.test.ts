/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { after, before, describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import type { createApp as CreateApp } from '../../server'
import type * as CodingChallenges from '../../lib/codingChallenges'
import type { retrieveChallengesWithCodeSnippet as RetrieveKeys, retrieveCodeSnippet as RetrieveSnippet } from '../../routes/vulnCodeSnippet'

// Larger than every challenge source file under the snippet roots, and far
// below a database big enough to exhaust the shop container.
const MAX_SNIPPET_FILE_BYTES = 256 * 1024

const startupFiles = [
  'build/server.js',
  'frontend/dist/frontend/index.html',
  'frontend/dist/frontend/styles.css',
  'frontend/dist/frontend/main.js',
  'frontend/dist/frontend/polyfills.js',
  'frontend/dist/frontend/hacking-instructor-stub.js'
]

interface RecordedRead {
  filePath: string
  bytes: number
}

function isDatabasePath (filePath: string) {
  const base = path.basename(filePath).toLowerCase()
  return base === 'juiceshop.sqlite' ||
    base.endsWith('.sqlite') ||
    base.endsWith('.sqlite3') ||
    base.endsWith('.db') ||
    base.includes('.sqlite-')
}

void describe('public coding-challenge load', () => {
  let app: Express
  let reads: RecordedRead[]
  let readFileUnspied: typeof fs.readFile = fs.readFile
  let restoreReadFile: (() => void) | null = null
  let codingChallenges: typeof CodingChallenges
  let retrieveCodeSnippet: typeof RetrieveSnippet
  let retrieveChallengesWithCodeSnippet: typeof RetrieveKeys
  const oversizePath = path.join('data', 'snippet-scan-oversize.bin')

  before(async () => {
    for (const file of startupFiles) {
      await fs.mkdir(path.dirname(file), { recursive: true })
      await fs.writeFile(file, '', { flag: 'a' })
    }
    const server = await import('../../server')
    codingChallenges = await import('../../lib/codingChallenges')
    const snippets = await import('../../routes/vulnCodeSnippet')
    const createApp: typeof CreateApp = server.createApp
    retrieveCodeSnippet = snippets.retrieveCodeSnippet
    retrieveChallengesWithCodeSnippet = snippets.retrieveChallengesWithCodeSnippet

    await fs.writeFile(oversizePath, Buffer.alloc(MAX_SNIPPET_FILE_BYTES + 4096, 0x44))
    reads = []
    const originalReadFile = fs.readFile
    readFileUnspied = originalReadFile
    const mocked = mock.method(fs, 'readFile', async function (this: unknown, ...args: Parameters<typeof fs.readFile>) {
      const result = await originalReadFile.apply(fs, args)
      const filePath = typeof args[0] === 'string' ? args[0] : String(args[0])
      const bytes = typeof result === 'string' ? Buffer.byteLength(result) : result.byteLength
      reads.push({ filePath, bytes })
      return result
    })
    restoreReadFile = () => { mocked.mock.restore() }
    const started = await createApp({ inMemoryDb: false })
    app = started.app
  }, { timeout: 60000 })

  after(async () => {
    restoreReadFile?.()
    await fs.rm(oversizePath, { force: true })
  })

  void it('does not read the database grown by a public registration when serving snippets', async () => {
    const marker = 'codeloadmarker' + 'm'.repeat(3000)
    const email = `${marker}@example.test`
    const registered = await request(app)
      .post('/api/Users/')
      .set('content-type', 'application/json')
      .send({ email, password: 'password1', passwordRepeat: 'password1' })

    assert.equal(registered.status, 201)
    assert.equal(registered.body?.data?.email, email)
    const database = await readFileUnspied(path.join('data', 'juiceshop.sqlite'))
    assert.equal(database.includes(Buffer.from(marker)), true)

    const snippet = await request(app).get('/snippets/loginAdminChallenge')
    assert.equal(snippet.status, 200)
    assert.equal(typeof snippet.body.snippet, 'string')
    assert.ok(snippet.body.snippet.includes('SELECT * FROM Users'))

    const verdict = await request(app)
      .post('/snippets/verdict')
      .send({ selectedLines: [1], key: 'loginAdminChallenge' })
    assert.equal(verdict.status, 200)
    assert.equal(typeof verdict.body.verdict, 'boolean')

    const keys = await retrieveChallengesWithCodeSnippet()
    assert.ok(keys.includes('loginAdminChallenge'))
    const loaded = await retrieveCodeSnippet('loginAdminChallenge')
    assert.ok(loaded?.snippet.includes('SELECT * FROM Users'))

    await codingChallenges.findFilesWithCodeChallenges(['./data/juiceshop.sqlite', './data'])

    const databaseReads = reads.filter(read => isDatabasePath(read.filePath))
    assert.deepEqual(databaseReads, [])
    const oversized = reads.filter(read => read.bytes > MAX_SNIPPET_FILE_BYTES)
    assert.deepEqual(oversized, [])
  })
})
