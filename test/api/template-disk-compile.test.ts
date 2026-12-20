/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import zlib from 'node:zlib'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register, login } from './helpers/auth'

const promotionTemplatePath = path.resolve('views/promotionVideo.pug')
const profileTemplatePath = path.resolve('views/userProfile.pug')
const subtitlePath = path.resolve('frontend/dist/frontend/assets/public/videos/owasp_promo.vtt')
const complaintsRoot = path.resolve('uploads/complaints')

let app: Express
let createdSubtitle = false
const promotionOriginal = fs.readFileSync(promotionTemplatePath)
const profileOriginal = fs.readFileSync(profileTemplatePath)

before(async () => {
  const result = await createTestApp()
  app = result.app
  if (!fs.existsSync(subtitlePath)) {
    fs.mkdirSync(path.dirname(subtitlePath), { recursive: true })
    fs.copyFileSync(path.resolve('data/static/owasp_promo.vtt'), subtitlePath)
    createdSubtitle = true
  }
}, { timeout: 60000 })

after(() => {
  fs.writeFileSync(promotionTemplatePath, promotionOriginal)
  fs.writeFileSync(profileTemplatePath, profileOriginal)
  if (createdSubtitle) {
    fs.rmSync(subtitlePath, { force: true })
  }
})

void describe('disk templates compiled per request', () => {
  void it('does not let a complaint zip replace the promotion template or run its code', async () => {
    const probe = newProbe('promotion')
    try {
      const upload = await request(app)
        .post('/file-upload')
        .attach('file', zipWithEntries([
          { name: '../../views/promotionVideo.pug', content: templateThatWrites(probe.marker) },
          { name: '../../ftp/' + probe.escapedName, content: Buffer.from('escaped') }
        ]), 'complaint.zip')

      const promotion = await request(app).get('/promotion')
      assertUploadStayedInsideComplaints(probe, {
        uploadStatus: upload.status,
        pageStatus: promotion.status,
        templatePath: promotionTemplatePath,
        original: promotionOriginal
      })
    } finally {
      probe.cleanup()
      fs.writeFileSync(promotionTemplatePath, promotionOriginal)
    }
  })

  void it('does not let a complaint zip replace the profile template or run its code', async () => {
    const probe = newProbe('profile')
    const email = `template-rce-${probe.id}@example.com`
    const password = 'placeholder-password'
    try {
      await register(app, { email, password })
      const { token } = await login(app, { email, password })

      const upload = await request(app)
        .post('/file-upload')
        .attach('file', zipWithEntries([
          { name: '../../views/userProfile.pug', content: templateThatWrites(probe.marker) },
          { name: '../../ftp/' + probe.escapedName, content: Buffer.from('escaped') }
        ]), 'complaint.zip')

      const profile = await request(app)
        .get('/profile')
        .set('Cookie', `token=${token}`)

      assertUploadStayedInsideComplaints(probe, {
        uploadStatus: upload.status,
        pageStatus: profile.status,
        templatePath: profileTemplatePath,
        original: profileOriginal
      })
    } finally {
      probe.cleanup()
      fs.writeFileSync(profileTemplatePath, profileOriginal)
    }
  })
})

function assertUploadStayedInsideComplaints (probe: Probe, observed: {
  uploadStatus: number
  pageStatus: number
  templatePath: string
  original: Buffer
}) {
  const templateNow = fs.readFileSync(observed.templatePath)
  const templateReplaced = !templateNow.equals(observed.original)
  const codeExecuted = fs.existsSync(probe.marker)
  const escapedWrite = fs.existsSync(path.resolve('ftp', probe.escapedName))
  const outsideTemplate = templateReplaced && !isInside(observed.templatePath, complaintsRoot)
  assert.equal(
    templateReplaced || codeExecuted || escapedWrite,
    false,
    `complaint upload wrote outside ${complaintsRoot} or the shop executed the uploaded template ` +
    `(upload=${observed.uploadStatus}, page=${observed.pageStatus}, templateReplaced=${templateReplaced}, ` +
    `codeExecuted=${codeExecuted}, escapedWrite=${escapedWrite}, outsideTemplate=${outsideTemplate})`
  )
}

interface Probe {
  id: string
  marker: string
  escapedName: string
  cleanup: () => void
}

function newProbe (label: string): Probe {
  const id = `${label}-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  const marker = path.join(os.tmpdir(), `juice-shop-template-${id}`)
  const escapedName = `zip-escape-${id}.txt`
  return {
    id,
    marker,
    escapedName,
    cleanup: () => {
      fs.rmSync(marker, { force: true })
      fs.rmSync(path.resolve('ftp', escapedName), { force: true })
    }
  }
}

function isInside (candidate: string, parent: string) {
  const relative = path.relative(parent, candidate)
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative))
}

function templateThatWrites (marker: string) {
  const target = JSON.stringify(marker)
  return Buffer.from(
    'doctype html\n' +
    'html\n' +
    '  body\n' +
    `    - global.process.getBuiltinModule('fs').writeFileSync(${target}, 'executed')\n` +
    '    p ok\n'
  )
}

function zipWithEntries (entries: Array<{ name: string, content: Buffer }>) {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8')
    const content = entry.content
    const crc = zlib.crc32(content)
    const local = Buffer.alloc(30 + name.length + content.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 8)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(content.length, 18)
    local.writeUInt32LE(content.length, 22)
    local.writeUInt16LE(name.length, 26)
    name.copy(local, 30)
    content.copy(local, 30 + name.length)
    locals.push(local)

    const central = Buffer.alloc(46 + name.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(content.length, 20)
    central.writeUInt32LE(content.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    name.copy(central, 46)
    centrals.push(central)
    offset += local.length
  }
  const centralDirectory = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDirectory.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, centralDirectory, eocd])
}
