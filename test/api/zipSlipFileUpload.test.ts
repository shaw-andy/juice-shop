/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { crc32 } from 'node:zlib'
import { createTestApp } from './helpers/setup'

const complaintsDir = path.resolve('uploads/complaints')
const storefrontPath = path.resolve('frontend/dist/frontend/index.html')
const nestedPath = path.resolve('frontend/dist/frontend/zip-slip-nested.html')
const subtitlePath = path.resolve('frontend/dist/frontend/assets/public/videos/owasp_promo.vtt')
const siblingDir = path.resolve('uploads/complaints-evil')
const siblingPath = path.join(siblingDir, 'owned.txt')
const absolutePath = path.join(os.tmpdir(), 'juice-shop-zip-slip-absolute.txt')
const benignPath = path.resolve('uploads/complaints/customer-note.txt')

const originalStorefront = '<!doctype html><html><body>ORIGINAL_STOREFRONT</body></html>'
const originalNested = '<!doctype html><html><body>ORIGINAL_NESTED</body></html>'
const originalSubtitle = 'WEBVTT\n\n00:00:00.000 --> 00:00:01.000\nWelcome\n'
const originalAbsolute = 'ORIGINAL_ABSOLUTE'
const benignBody = 'a customer complaint note'

const storefrontPayload = '<!doctype html><html><body><script>document.documentElement.setAttribute("data-zip-slip", localStorage.getItem("token"))</script>ZIP_SLIP_STOREFRONT</body></html>'
const nestedPayload = '<!doctype html><html><body><script>document.documentElement.setAttribute("data-zip-slip", localStorage.getItem("token"))</script>ZIP_SLIP_NESTED</body></html>'
const subtitlePayload = '</script><script>document.documentElement.setAttribute("data-zip-slip", localStorage.getItem("token"))</script>ZIP_SLIP_SUBTITLE'
const siblingPayload = 'ZIP_SLIP_SIBLING'
const absolutePayload = 'ZIP_SLIP_ABSOLUTE'

interface Seed {
  file: string
  existed: boolean
  previous: Buffer | null
}

const seeds: Seed[] = []

function remember (file: string, body: string) {
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const existed = fs.existsSync(file)
  const previous = existed ? fs.readFileSync(file) : null
  fs.writeFileSync(file, body)
  seeds.push({ file, existed, previous })
}

function entryFromComplaints (target: string) {
  return path.relative(complaintsDir, target).split(path.sep).join('/')
}

function zipWith (entries: Array<{ name: string, data: string }>) {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8')
    const data = Buffer.from(entry.data, 'utf8')
    const crc = crc32(data)
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(20, 6)
    local.writeUInt16LE(0, 8)
    local.writeUInt16LE(0, 10)
    local.writeUInt16LE(0, 12)
    local.writeUInt16LE(0, 14)
    local.writeUInt32LE(crc >>> 0, 16)
    local.writeUInt32LE(data.length, 20)
    local.writeUInt32LE(data.length, 24)
    local.writeUInt16LE(name.length, 28)
    const localRecord = Buffer.concat([local, name, data])
    locals.push(localRecord)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt16LE(0, 12)
    central.writeUInt16LE(0, 14)
    central.writeUInt32LE(crc >>> 0, 16)
    central.writeUInt32LE(data.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    centrals.push(Buffer.concat([central, name]))
    offset += localRecord.length
  }
  const localPart = Buffer.concat(locals)
  const centralDir = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDir.length, 12)
  eocd.writeUInt32LE(localPart.length, 16)
  return Buffer.concat([localPart, centralDir, eocd])
}

function snapshot (file: string) {
  const stat = fs.statSync(file)
  return { body: fs.readFileSync(file), mtimeMs: stat.mtimeMs, ino: stat.ino }
}

function assertUntouched (file: string, before: ReturnType<typeof snapshot>) {
  assert.equal(fs.existsSync(file), true)
  const current = snapshot(file)
  assert.equal(current.body.toString('utf8'), before.body.toString('utf8'))
  assert.equal(current.mtimeMs, before.mtimeMs)
  assert.equal(current.ino, before.ino)
}

async function upload (app: Express, entries: Array<{ name: string, data: string }>) {
  return await request(app)
    .post('/file-upload')
    .attach('file', zipWith(entries), { filename: 'complaint.zip', contentType: 'application/zip' })
}

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
  remember(storefrontPath, originalStorefront)
  remember(nestedPath, originalNested)
  remember(subtitlePath, originalSubtitle)
  remember(absolutePath, originalAbsolute)
  fs.mkdirSync(siblingDir, { recursive: true })
  fs.mkdirSync(path.resolve('uploads/complaints/nested'), { recursive: true })
  if (fs.existsSync(siblingPath)) fs.unlinkSync(siblingPath)
  if (fs.existsSync(benignPath)) fs.unlinkSync(benignPath)
}, { timeout: 60000 })

after(() => {
  for (const seed of seeds.reverse()) {
    if (seed.existed && seed.previous != null) fs.writeFileSync(seed.file, seed.previous)
    else if (fs.existsSync(seed.file)) fs.unlinkSync(seed.file)
  }
  if (fs.existsSync(siblingPath)) fs.unlinkSync(siblingPath)
  if (fs.existsSync(siblingDir)) fs.rmdirSync(siblingDir)
  const nestedDir = path.resolve('uploads/complaints/nested')
  if (fs.existsSync(nestedDir)) fs.rmSync(nestedDir, { recursive: true })
  if (fs.existsSync(benignPath)) fs.unlinkSync(benignPath)
  if (fs.existsSync(absolutePath)) fs.unlinkSync(absolutePath)
})

void describe('complaint zip entry paths', { concurrency: 1 }, () => {
  void it('stores an entry that stays inside uploads/complaints', async () => {
    const res = await upload(app, [{ name: 'customer-note.txt', data: benignBody }])
    assert.equal(res.status, 204)
    assert.equal(fs.readFileSync(benignPath, 'utf8'), benignBody)
  })

  void it('does not let an unauthenticated upload replace the storefront page', async () => {
    const before = snapshot(storefrontPath)
    const entry = entryFromComplaints(storefrontPath)
    const res = await upload(app, [{ name: entry, data: storefrontPayload }])
    assert.equal(res.status === 401, false)
    const served = await request(app).get('/')
    assert.equal(served.status, 200)
    assert.equal(served.text.includes('ZIP_SLIP_STOREFRONT'), false)
    assert.equal(served.text.includes('localStorage.getItem("token")'), false)
    assert.equal(served.text.includes('ORIGINAL_STOREFRONT'), true)
    assertUntouched(storefrontPath, before)
  })

  void it('does not write a nested parent entry when only the base name looks safe', async () => {
    const before = snapshot(nestedPath)
    const entry = 'nested/../' + entryFromComplaints(nestedPath)
    await upload(app, [{ name: entry, data: nestedPayload }])
    assertUntouched(nestedPath, before)
    const served = await request(app).get('/zip-slip-nested.html')
    assert.equal(served.text.includes('ZIP_SLIP_NESTED'), false)
    assert.equal(served.text.includes(originalNested), true)
  })

  void it('does not let an unauthenticated upload replace the promotion subtitle', async () => {
    const before = snapshot(subtitlePath)
    const entry = entryFromComplaints(subtitlePath)
    await upload(app, [{ name: entry, data: subtitlePayload }])
    const served = await request(app).get('/promotion')
    assert.equal(served.status, 200)
    assert.equal(served.text.includes('ZIP_SLIP_SUBTITLE'), false)
    assert.equal(served.text.includes('localStorage.getItem("token")'), false)
    assert.equal(served.text.includes('Welcome'), true)
    assertUntouched(subtitlePath, before)
  })

  void it('does not write an entry that resolves beside the complaints directory', async () => {
    const uploadsMtime = fs.statSync(path.resolve('uploads')).mtimeMs
    const entry = entryFromComplaints(siblingPath)
    await upload(app, [{ name: entry, data: siblingPayload }])
    assert.equal(fs.existsSync(siblingPath), false)
    assert.equal(fs.statSync(path.resolve('uploads')).mtimeMs, uploadsMtime)
  })

  void it('does not write an absolute entry name outside the project', async () => {
    const before = snapshot(absolutePath)
    await upload(app, [{ name: absolutePath, data: absolutePayload }])
    assertUntouched(absolutePath, before)
    const leaked = path.resolve('uploads/complaints/' + absolutePath)
    assert.equal(fs.existsSync(leaked), false)
  })
})
