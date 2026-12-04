/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { after, describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import * as codingChallenges from '../../lib/codingChallenges'

// Larger than every challenge source file under the snippet roots, and far
// below a database big enough to exhaust the shop container.
const MAX_SNIPPET_FILE_BYTES = 256 * 1024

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

async function recordReads<T> (fn: () => Promise<T>) {
  const reads: RecordedRead[] = []
  const originalReadFile = fs.readFile
  const mocked = mock.method(fs, 'readFile', async function (this: unknown, ...args: Parameters<typeof fs.readFile>) {
    const result = await originalReadFile.apply(fs, args)
    const filePath = typeof args[0] === 'string' ? args[0] : String(args[0])
    const bytes = typeof result === 'string' ? Buffer.byteLength(result) : result.byteLength
    reads.push({ filePath, bytes })
    return result
  })
  try {
    const value = await fn()
    return { value, reads }
  } finally {
    mocked.mock.restore()
  }
}

function assertReadsStayBounded (reads: RecordedRead[]) {
  const databaseReads = reads.filter(read => isDatabasePath(read.filePath))
  assert.deepEqual(databaseReads, [])
  const oversized = reads.filter(read => read.bytes > MAX_SNIPPET_FILE_BYTES)
  assert.deepEqual(oversized, [])
}

void describe('coding challenge file scan', () => {
  void it('keeps challenge snippets and does not load database or oversized files', async () => {
    const root = await fs.mkdtemp(path.join(os.tmpdir(), 'snippet-scan-'))
    const growPath = path.join(root, 'grow.ts')
    try {
      await fs.mkdir(path.join(root, 'nested'))
      await fs.writeFile(path.join(root, 'nested', 'ok.ts'), [
        '// vuln-code-snippet start loaderBoundChallenge',
        'export const token = \'loader-bound-snippet\'',
        '// vuln-code-snippet end loaderBoundChallenge',
        ''
      ].join('\n'))
      await fs.writeFile(path.join(root, 'juiceshop.sqlite'), Buffer.from('sentinel-sqlite-small'))
      await fs.writeFile(path.join(root, 'also.sqlite3'), Buffer.alloc(64, 0x7f))
      await fs.writeFile(path.join(root, 'payload.bin'), Buffer.alloc(MAX_SNIPPET_FILE_BYTES + 4096, 0x42))
      await fs.writeFile(growPath, 'export const pending = true\n')

      const originalLstat = fs.lstat
      const lstatMock = mock.method(fs, 'lstat', async function (this: unknown, ...args: Parameters<typeof fs.lstat>) {
        const result = await originalLstat.apply(fs, args)
        const filePath = typeof args[0] === 'string' ? args[0] : String(args[0])
        // Enlarge the file after its size has been observed so a check that
        // does not bound the later read still loads the whole file.
        if (path.resolve(filePath) === growPath) {
          await fs.writeFile(growPath, Buffer.alloc(MAX_SNIPPET_FILE_BYTES + 4096, 0x41))
        }
        return result
      })
      try {
        const { value: matches, reads } = await recordReads(async () => {
          return await codingChallenges.findFilesWithCodeChallenges([root])
        })
        assert.ok(matches.some(match => match.content.includes('loader-bound-snippet')))
        assertReadsStayBounded(reads)
      } finally {
        lstatMock.mock.restore()
      }
    } finally {
      await fs.rm(root, { recursive: true, force: true })
    }
  })

  void it('does not read the shop database while loading snippets from the real scan roots', async () => {
    const databasePath = path.join('data', 'juiceshop.sqlite')
    const oversizePath = path.join('data', 'snippet-scan-oversize.bin')
    const previousDatabase = await fs.readFile(databasePath).catch(() => null)
    await fs.writeFile(databasePath, Buffer.from('sentinel-live-database'))
    await fs.writeFile(oversizePath, Buffer.alloc(MAX_SNIPPET_FILE_BYTES + 4096, 0x43))
    try {
      const { value: challenges, reads } = await recordReads(async () => {
        return await codingChallenges.getCodeChallenges()
      })
      assert.ok(challenges.has('loginAdminChallenge'))
      const snippet = challenges.get('loginAdminChallenge')?.snippet ?? ''
      assert.ok(snippet.includes('SELECT * FROM Users'))
      assertReadsStayBounded(reads)
    } finally {
      await fs.rm(oversizePath, { force: true })
      if (previousDatabase == null) {
        await fs.rm(databasePath, { force: true })
      } else {
        await fs.writeFile(databasePath, previousDatabase)
      }
    }
  })
})

after(() => {
  mock.restoreAll()
})
