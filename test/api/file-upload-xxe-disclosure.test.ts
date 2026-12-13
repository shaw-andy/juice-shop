/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'
import { pathToFileURL } from 'node:url'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express
let scratchDir: string
let firstMarker: string
let secondMarker: string
let firstFileUrl: string
let secondFileUrl: string

function complaintReferringTo (fileUrl: string) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY ext SYSTEM "${fileUrl}">]>
<foo>&ext;</foo>`
}

async function uploadComplaint (accept: string, xml: string, filename: string) {
  return await request(app)
    .post('/file-upload')
    .set('Accept', accept)
    .attach('file', Buffer.from(xml), { filename, contentType: 'application/xml' })
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  scratchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'complaint-upload-'))
  firstMarker = `CANARY-${crypto.randomBytes(16).toString('hex')}`
  secondMarker = `CANARY-${crypto.randomBytes(16).toString('hex')}`
  const firstPath = path.join(scratchDir, 'first.txt')
  const secondPath = path.join(scratchDir, 'nested', 'second.txt')
  fs.mkdirSync(path.dirname(secondPath), { recursive: true })
  fs.writeFileSync(firstPath, firstMarker)
  fs.writeFileSync(secondPath, secondMarker)
  firstFileUrl = pathToFileURL(firstPath).href
  secondFileUrl = pathToFileURL(secondPath).href
}, { timeout: 60000 })

after(() => {
  if (scratchDir != null) {
    fs.rmSync(scratchDir, { recursive: true, force: true })
  }
})

void describe('POST /file-upload XML external entities', () => {
  for (const accept of ['text/html', 'application/json', 'text/plain']) {
    void it(`does not return a local file to an anonymous caller that accepts ${accept}`, async () => {
      const res = await uploadComplaint(accept, complaintReferringTo(firstFileUrl), 'complaint.xml')
      assert.equal(res.text.includes(firstMarker), false)
      const other = await uploadComplaint(accept, complaintReferringTo(secondFileUrl), 'another-complaint.xml')
      assert.equal(other.text.includes(secondMarker), false)
      assert.equal(other.text.includes(firstMarker), false)
    })
  }
})
