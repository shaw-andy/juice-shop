/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Spec for complaint ZIP extraction. These tests fail while extraction
 * writes every entry with no uncompressed-byte budget and no entry cap.
 *
 * Required behavior:
 * - At most UNCOMPRESSED_BYTE_BUDGET inflated bytes may be written for one upload.
 * - At most MAX_ZIP_ENTRIES entries may be written for one upload.
 * - The caps apply to the bytes actually inflated, not the size stored in the ZIP headers.
 * - The caps apply to every entry the extractor writes, including names that leave uploads/complaints.
 * - When either cap is exceeded, every file that extraction created for that upload is removed
 *   before the handler finishes, and the response is not success.
 * - A ZIP that stays within both caps is still extracted.
 */

import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import request from 'supertest'
import type { Express } from 'express'
import { challenges } from '../../data/datacache'
import isHeroku from '../../lib/is-heroku'
import * as utils from '../../lib/utils'
import { createTestApp } from './helpers/setup'

const UNCOMPRESSED_BYTE_BUDGET = 200000
const MAX_ZIP_ENTRIES = 32
const UPLOAD_BYTE_LIMIT = 200000
const PREFIX = 'zip-quota-'

const COMPLAINTS_DIR = path.resolve('uploads/complaints')
const FTP_DIR = path.resolve('ftp')

interface ZipEntrySpec {
  name: string
  data: Buffer
  declaredUncompressedSize?: number
}

interface WriteRecord {
  filePath: string
  bytes: number
}

let app: Express
const originalCreateWriteStream = fs.createWriteStream

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  fs.createWriteStream = originalCreateWriteStream
  removeQuotaArtifacts()
})

void describe('POST /file-upload zip extraction quota', { concurrency: 1 }, () => {
  void it('extracts a small zip when the file-write challenge is enabled', async () => {
    assert.equal(utils.isDocker(), false)
    assert.equal(isHeroku(), false)
    assert.equal(utils.isChallengeEnabled(challenges.fileWriteChallenge), true)

    const payload = Buffer.from('complaint-note')
    const zip = buildZip([{ name: `${PREFIX}ok.txt`, data: payload }])
    assert.ok(zip.length < UPLOAD_BYTE_LIMIT)
    removeQuotaArtifacts()

    const { res, records } = await postZip('ok.zip', zip)
    const written = records.find((record) => record.filePath.endsWith(`${PREFIX}ok.txt`))
    assert.equal(res.status, 204)
    assert.ok(written)
    assert.equal(written.bytes, payload.length)
    assert.equal(fs.readFileSync(path.join(COMPLAINTS_DIR, `${PREFIX}ok.txt`)).equals(payload), true)
  })

  void it('keeps an archive that uses the full entry allowance', async () => {
    const entries: ZipEntrySpec[] = []
    for (let i = 0; i < MAX_ZIP_ENTRIES; i++) {
      entries.push({ name: `${PREFIX}full-${i}.txt`, data: Buffer.from('x') })
    }
    const zip = buildZip(entries)
    assert.ok(zip.length < UPLOAD_BYTE_LIMIT)
    removeQuotaArtifacts()

    const { res, records } = await postZip('full.zip', zip)
    const quotaWrites = records.filter((record) => path.basename(record.filePath).startsWith(PREFIX))
    assert.equal(res.status, 204)
    assert.equal(quotaWrites.length, MAX_ZIP_ENTRIES)
    assert.equal(fs.readdirSync(COMPLAINTS_DIR).filter((name) => name.startsWith(`${PREFIX}full-`)).length, MAX_ZIP_ENTRIES)
  })

  void it('does not keep output when a small upload inflates past the byte budget', async () => {
    const inflated = Buffer.alloc(UNCOMPRESSED_BYTE_BUDGET * 10, 0x61)
    const zip = buildZip([{
      name: `${PREFIX}bomb.bin`,
      data: inflated,
      declaredUncompressedSize: 64
    }])
    assert.ok(zip.length < UPLOAD_BYTE_LIMIT)
    assert.ok(zip.length < inflated.length / 10)
    removeQuotaArtifacts()

    const { res, records } = await postZip('bomb.zip', zip)
    assertQuotaRefused(res.status, records)
  })

  void it('does not keep output when a traversal entry inflates past the byte budget', async () => {
    const inflated = Buffer.alloc(UNCOMPRESSED_BYTE_BUDGET * 10, 0x62)
    const zip = buildZip([{
      name: `../../ftp/${PREFIX}slip.bin`,
      data: inflated,
      declaredUncompressedSize: 64
    }])
    assert.ok(zip.length < UPLOAD_BYTE_LIMIT)
    removeQuotaArtifacts()

    const { res, records } = await postZip('slip.zip', zip)
    assertQuotaRefused(res.status, records)
    assert.equal(fs.existsSync(path.join(FTP_DIR, `${PREFIX}slip.bin`)), false)
  })

  void it('does not keep output when the archive has more entries than the cap', async () => {
    const entries: ZipEntrySpec[] = []
    for (let i = 0; i < MAX_ZIP_ENTRIES + 1; i++) {
      entries.push({ name: `${PREFIX}many-${i}.txt`, data: Buffer.from('y') })
    }
    const zip = buildZip(entries)
    assert.ok(zip.length < UPLOAD_BYTE_LIMIT)
    removeQuotaArtifacts()

    const { res, records } = await postZip('many.zip', zip)
    const quotaWrites = records.filter((record) => path.basename(record.filePath).startsWith(PREFIX))
    assert.equal(quotaWrites.length, 0, 'entry count is known before extraction and must not create files')
    assert.equal(fs.readdirSync(COMPLAINTS_DIR).filter((name) => name.startsWith(`${PREFIX}many-`)).length, 0)
    assert.notEqual(res.status, 204)
    assert.ok(res.status >= 400)
  })
})

function assertQuotaRefused (status: number, records: WriteRecord[]) {
  const quotaWrites = records.filter((record) => path.basename(record.filePath).startsWith(PREFIX))
  const bytesWritten = quotaWrites.reduce((sum, record) => sum + record.bytes, 0)
  assert.notEqual(status, 204, `handler succeeded after writing ${bytesWritten} bytes in ${quotaWrites.map((record) => `${record.filePath}:${record.bytes}`).join(', ')}`)
  assert.ok(status >= 400)
  assert.ok(quotaWrites.length <= MAX_ZIP_ENTRIES, `opened ${quotaWrites.length} entry streams`)
  assert.ok(bytesWritten <= UNCOMPRESSED_BYTE_BUDGET, `wrote ${bytesWritten} uncompressed bytes`)
  for (const record of quotaWrites) {
    assert.equal(fs.existsSync(record.filePath), false, `partial file left behind: ${record.filePath}`)
  }
}

async function postZip (filename: string, zip: Buffer) {
  const records: WriteRecord[] = []
  fs.createWriteStream = function (filePath, options) {
    const resolved = path.resolve(String(filePath))
    const record: WriteRecord = { filePath: resolved, bytes: 0 }
    if (path.basename(resolved).startsWith(PREFIX)) records.push(record)
    const stream = originalCreateWriteStream.call(fs, filePath, options)
    const write = stream.write
    const end = stream.end
    stream.write = function (chunk: unknown, encoding?: unknown, callback?: unknown) {
      record.bytes += byteLength(chunk)
      return write.call(stream, chunk as never, encoding as never, callback as never)
    }
    stream.end = function (chunk?: unknown, encoding?: unknown, callback?: unknown) {
      if (chunk != null && typeof chunk !== 'function') record.bytes += byteLength(chunk)
      return end.call(stream, chunk as never, encoding as never, callback as never)
    }
    return stream
  } as typeof fs.createWriteStream

  try {
    const res = await request(app)
      .post('/file-upload')
      .attach('file', zip, { filename, contentType: 'application/zip' })
    return { res, records }
  } finally {
    fs.createWriteStream = originalCreateWriteStream
  }
}

function byteLength (chunk: unknown) {
  if (typeof chunk === 'string') return Buffer.byteLength(chunk)
  if (Buffer.isBuffer(chunk)) return chunk.length
  if (chunk instanceof Uint8Array) return chunk.byteLength
  return 0
}

function removeQuotaArtifacts () {
  for (const dir of [COMPLAINTS_DIR, FTP_DIR]) {
    if (!fs.existsSync(dir)) continue
    for (const name of fs.readdirSync(dir)) {
      if (name.startsWith(PREFIX)) fs.rmSync(path.join(dir, name), { force: true })
    }
  }
}

function buildZip (entries: ZipEntrySpec[]) {
  const locals: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name)
    const compressed = zlib.deflateRawSync(entry.data)
    const crc = crc32(entry.data)
    const declaredSize = entry.declaredUncompressedSize ?? entry.data.length
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 8)
    local.writeUInt16LE(8, 8)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(compressed.length, 18)
    local.writeUInt32LE(declaredSize, 22)
    local.writeUInt16LE(name.length, 26)
    const localRecord = Buffer.concat([local, name, compressed])
    locals.push(localRecord)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(8, 10)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(compressed.length, 20)
    central.writeUInt32LE(declaredSize, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    centrals.push(Buffer.concat([central, name]))
    offset += localRecord.length
  }
  const centralDir = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(centralDir.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, centralDir, eocd])
}

function crc32 (buffer: Buffer) {
  let crc = ~0
  for (let i = 0; i < buffer.length; i++) {
    crc ^= buffer[i]
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
    }
  }
  return (~crc) >>> 0
}
