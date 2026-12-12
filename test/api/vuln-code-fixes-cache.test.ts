/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import fs from 'node:fs'
import v8 from 'node:v8'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express
const fixesDirCalls: string[] = []
const restored: Array<() => void> = []

const FIXES_DIR = 'codefixes'

function collectGarbage () {
  const collect = (globalThis as { gc?: () => void }).gc
  if (typeof collect !== 'function') {
    throw new Error('Run this file with node --expose-gc so unretained fix keys are actually collected')
  }
  collect()
  collect()
}

function noteFixesAccess (op: string, target: unknown) {
  const text = String(target)
  if (text.includes(FIXES_DIR)) {
    fixesDirCalls.push(`${op} ${text}`)
  }
}

function patchMethod (object: Record<string, unknown>, name: string) {
  const original = object[name] as (...args: unknown[]) => unknown
  object[name] = function (this: unknown, path: unknown, ...rest: unknown[]) {
    noteFixesAccess(name, path)
    return original.call(this, path, ...rest)
  }
  restored.push(() => {
    object[name] = original
  })
}

function watchFixesDirectory () {
  const syncFs = fs as unknown as Record<string, unknown>
  const promiseFs = fs.promises as unknown as Record<string, unknown>
  for (const name of ['readdirSync', 'readdir', 'readFileSync', 'readFile', 'existsSync', 'statSync']) {
    patchMethod(syncFs, name)
  }
  for (const name of ['readdir', 'readFile', 'stat']) {
    patchMethod(promiseFs, name)
  }
}

function heapStringsContaining (needle: string): Promise<string[]> {
  return new Promise((resolve, reject) => {
    const stream = v8.getHeapSnapshot()
    const chunks: Buffer[] = []
    stream.on('data', (chunk: Buffer) => chunks.push(chunk))
    stream.on('end', () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { strings: string[] }
      resolve(parsed.strings.filter((value) => value.includes(needle)))
    })
    stream.on('error', reject)
  })
}

async function settleHeap () {
  await new Promise((resolve) => setImmediate(resolve))
  collectGarbage()
  await new Promise((resolve) => setImmediate(resolve))
  collectGarbage()
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  watchFixesDirectory()
}, { timeout: 60000 })

after(() => {
  for (const restore of restored) restore()
})

void describe('unbounded coding-challenge fix cache', { concurrency: 1 }, () => {
  void it('does not read the fixes directory for an unauthenticated long GET key', async () => {
    const key = `unknown-get-${randomUUID()}${'A'.repeat(8000)}`
    fixesDirCalls.length = 0
    const res = await request(app).get(`/snippets/fixes/${key}`)

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
    assert.deepEqual(fixesDirCalls, [])
  })

  void it('does not read the fixes directory for an unauthenticated POST key', async () => {
    const key = `unknown-post-${randomUUID()}`
    fixesDirCalls.length = 0
    const res = await request(app)
      .post('/snippets/fixes')
      .set('Content-Type', 'application/json')
      .send({ key, selectedFix: 0 })

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
    assert.deepEqual(fixesDirCalls, [])
  })

  void it('does not retain distinct unauthenticated POST keys for the life of the process', async () => {
    const prefixes = [
      `retained-a-${randomUUID()}`,
      `retained-b-${randomUUID()}`
    ]
    fixesDirCalls.length = 0

    for (const prefix of prefixes) {
      const key = prefix + 'K'.repeat(8000)
      const res = await request(app)
        .post('/snippets/fixes')
        .set('Content-Type', 'application/json')
        .send({ key, selectedFix: 1 })
      assert.equal(res.status, 404)
      assert.equal(res.body.error, 'No fixes found for the snippet!')
      assert.equal(JSON.stringify(res.body).includes(prefix), false)
    }

    assert.deepEqual(fixesDirCalls, [])
    await settleHeap()

    for (const prefix of prefixes) {
      const hits = await heapStringsContaining(prefix)
      const retainedKeys = hits.filter((value) => value.length > prefix.length)
      assert.equal(retainedKeys.length, 0, `process still holds ${retainedKeys.length} string(s) for an unknown fix key`)
    }
  })

  void it('still returns fix options for a known challenge', async () => {
    const res = await request(app).get('/snippets/fixes/resetPasswordBenderChallenge')

    assert.equal(res.status, 200)
    assert.equal(res.body.fixes.length, 3)
  })
})
