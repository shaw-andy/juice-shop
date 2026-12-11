/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { createTestApp } from './helpers/setup'

let app: Express

const NESTING_ROUTES = [
  '/file-upload',
  '/profile/image/file',
  '/profile/image/url',
  '/rest/memories'
]

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

function fieldName (prefix: string, depth: number): string {
  return prefix + '[b]'.repeat(depth)
}

function multipartBody (fields: Array<[string, string]>): { boundary: string, body: Buffer } {
  const boundary = '----juiceNestingTest'
  const chunks: Buffer[] = []
  for (const [name, value] of fields) {
    chunks.push(Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
    ))
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`))
  return { boundary, body: Buffer.concat(chunks) }
}

async function postFields (url: string, fields: Array<[string, string]>): Promise<{ res: Response, heapDelta: number }> {
  const { boundary, body } = multipartBody(fields)
  const before = process.memoryUsage().heapUsed
  const res = await request(app)
    .post(url)
    .set('Content-Type', `multipart/form-data; boundary=${boundary}`)
    .set('Accept', 'application/json')
    .redirects(0)
    .send(body)
  const heapDelta = process.memoryUsage().heapUsed - before
  return { res, heapDelta }
}

function nestingCode (res: Response): string | undefined {
  const error = res.body?.error
  if (error != null && typeof error === 'object' && typeof error.code === 'string') {
    return error.code
  }
  return undefined
}

void describe('multipart field nesting limit', () => {
  for (const url of NESTING_ROUTES) {
    void it(`POST ${url} refuses a bracketed field name before the upload handler`, async () => {
      const { res, heapDelta } = await postFields(url, [[fieldName('note', 1), 'x']])
      assert.equal(
        nestingCode(res),
        'LIMIT_FIELD_NESTING',
        `${url} accepted a nested field name (status ${res.status}, heapDelta ${heapDelta}): ${JSON.stringify(res.body).slice(0, 300)}`
      )
    })
  }

  for (const url of ['/file-upload', '/rest/memories']) {
    void it(`POST ${url} refuses deeply nested field names before they are expanded`, async () => {
      const depth = 3000
      const count = 20
      const nested: Array<[string, string]> = []
      const flat: Array<[string, string]> = []
      for (let i = 0; i < count; i++) {
        const name = fieldName('k' + i, depth)
        nested.push([name, 'x'])
        flat.push([('f' + i).padEnd(name.length, 'c'), 'x'])
      }

      const flatResult = await postFields(url, flat)
      const nestedResult = await postFields(url, nested)
      const extraHeap = nestedResult.heapDelta - flatResult.heapDelta

      assert.equal(
        nestingCode(nestedResult.res),
        'LIMIT_FIELD_NESTING',
        `${url} parsed deeply nested field names (status ${nestedResult.res.status}, extraHeap ${extraHeap}): ${JSON.stringify(nestedResult.res.body).slice(0, 300)}`
      )
      assert.ok(
        extraHeap < 4 * 1024 * 1024,
        `${url} expanded nested field names before refusing them (extraHeap ${extraHeap})`
      )
    })
  }
})
