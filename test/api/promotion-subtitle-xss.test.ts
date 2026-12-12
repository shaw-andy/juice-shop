/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { crc32 } from 'node:zlib'
import config from 'config'
import request from 'supertest'
import type { Express } from 'express'
import { challenges } from '../../data/datacache'
import { createTestApp } from './helpers/setup'

const marker = 'promoSubtitleBreakout'
const subtitleRelative = path.join(
  'frontend/dist/frontend/assets/public/videos',
  config.get<string>('application.promotion.subtitles')
)
const subtitlePath = path.resolve(subtitleRelative)

let app: Express
let originalSubtitle: Buffer | null = null
let subtitleExisted = false

before(async () => {
  const result = await createTestApp()
  app = result.app
  // Extraction runs only while this challenge is enabled. That is the default
  // outside Docker, Heroku, and safety mode; pin the request-time flag on so
  // the assertion still sees that configuration.
  challenges.fileWriteChallenge.disabledEnv = null
  fs.mkdirSync(path.dirname(subtitlePath), { recursive: true })
  subtitleExisted = fs.existsSync(subtitlePath)
  originalSubtitle = subtitleExisted
    ? fs.readFileSync(subtitlePath)
    : fs.readFileSync(path.resolve('data/static/owasp_promo.vtt'))
  if (!subtitleExisted) {
    fs.writeFileSync(subtitlePath, originalSubtitle)
  }
}, { timeout: 60000 })

after(() => {
  if (originalSubtitle == null) return
  if (subtitleExisted) {
    fs.writeFileSync(subtitlePath, originalSubtitle)
  } else if (fs.existsSync(subtitlePath)) {
    fs.unlinkSync(subtitlePath)
  }
})

void describe('promotion subtitle stored script injection', () => {
  for (const closingTag of ['</script>', '</SCRIPT>']) {
    void it(`does not execute a subtitle planted by an unauthenticated zip upload (${closingTag})`, async () => {
      const payload = `${closingTag}<script>${marker}</script>`
      const entryName = path.relative('uploads/complaints', subtitleRelative).split(path.sep).join('/')
      const zip = storedZip([{ name: entryName, data: Buffer.from(payload, 'utf8') }])

      const upload = await request(app)
        .post('/file-upload')
        .attach('file', zip, { filename: 'complaint.zip', contentType: 'application/zip' })

      assert.ok(upload.status < 500, `upload failed with ${upload.status}`)

      const page = await request(app).get('/promotion')
      assert.equal(page.status, 200)

      const executable = executableScriptBodies(page.text)
      const planted = executable.filter(body => body.includes(marker))
      assert.deepEqual(planted, [])
    })
  }
})

function executableScriptBodies (html: string): string[] {
  const bodies: string[] = []
  const lower = html.toLowerCase()
  let index = 0
  while (index < html.length) {
    const start = lower.indexOf('<script', index)
    if (start < 0) break
    const boundary = lower[start + 7]
    if (boundary !== undefined && boundary !== '>' && boundary !== '/' && !/\s/.test(boundary)) {
      index = start + 7
      continue
    }
    const tagEnd = html.indexOf('>', start)
    if (tagEnd < 0) break
    const openTag = html.slice(start, tagEnd + 1)
    if (openTag.endsWith('/>')) {
      index = tagEnd + 1
      continue
    }
    const end = lower.indexOf('</script', tagEnd + 1)
    const text = html.slice(tagEnd + 1, end < 0 ? html.length : end)
    if (isExecutableScriptType(scriptType(openTag))) bodies.push(text)
    index = end < 0 ? html.length : end + '</script'.length
  }
  return bodies
}

function scriptType (openTag: string): string | null {
  const match = /\stype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(openTag)
  if (match == null) return null
  return (match[1] ?? match[2] ?? match[3] ?? '').trim()
}

function isExecutableScriptType (type: string | null): boolean {
  if (type == null || type === '') return true
  const normalized = type.toLowerCase()
  return normalized === 'text/javascript' ||
    normalized === 'application/javascript' ||
    normalized === 'text/ecmascript' ||
    normalized === 'application/ecmascript' ||
    normalized === 'module'
}

function storedZip (files: Array<{ name: string, data: Buffer }>): Buffer {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const file of files) {
    const name = Buffer.from(file.name, 'utf8')
    const checksum = crc32(file.data) >>> 0
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 8)
    local.writeUInt32LE(checksum, 14)
    local.writeUInt32LE(file.data.length, 18)
    local.writeUInt32LE(file.data.length, 22)
    local.writeUInt16LE(name.length, 26)
    const localRecord = Buffer.concat([local, name, file.data])
    locals.push(localRecord)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt32LE(checksum, 16)
    central.writeUInt32LE(file.data.length, 20)
    central.writeUInt32LE(file.data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    centrals.push(Buffer.concat([central, name]))
    offset += localRecord.length
  }
  const centralDir = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(files.length, 8)
  end.writeUInt16LE(files.length, 10)
  end.writeUInt32LE(centralDir.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, centralDir, end])
}
