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

import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'
import { createTestApp } from './helpers/setup'

const sentinelPath = path.join(os.tmpdir(), 'juice-shop-yaml-load-sentinel')
const probeKey = 'yamlLoadSentinelProbe'
const plantedInfoPath = path.resolve('data/static/codefixes', probeKey + '.info.yml')
const plantedFixPath = path.resolve('data/static/codefixes', probeKey + '_1.txt')

let app: Express

function javascriptFunctionTag (body: string) {
  const source = 'function () { ' + body + ' }'
  const escaped = source.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
  return '!!js/function "' + escaped + '"'
}

function sentinelBody (returnExpression: string) {
  return 'process.getBuiltinModule("node:fs").writeFileSync(process.env.JS_YAML_SENTINEL, "1"); return ' + returnExpression + ';'
}

function storedZip (entries: Array<{ name: string, data: Buffer }>) {
  const parts: Buffer[] = []
  const centrals: Buffer[] = []
  let offset = 0
  for (const entry of entries) {
    const name = Buffer.from(entry.name)
    const crc = zlib.crc32(entry.data) >>> 0
    const local = Buffer.alloc(30 + name.length)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(0, 6)
    local.writeUInt16LE(0, 8)
    local.writeUInt16LE(0, 10)
    local.writeUInt16LE(0, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(entry.data.length, 18)
    local.writeUInt32LE(entry.data.length, 22)
    local.writeUInt16LE(name.length, 26)
    local.writeUInt16LE(0, 28)
    name.copy(local, 30)
    parts.push(local, entry.data)
    const central = Buffer.alloc(46 + name.length)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(0, 8)
    central.writeUInt16LE(0, 10)
    central.writeUInt16LE(0, 12)
    central.writeUInt16LE(0, 14)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(entry.data.length, 20)
    central.writeUInt32LE(entry.data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt16LE(0, 30)
    central.writeUInt16LE(0, 32)
    central.writeUInt16LE(0, 34)
    central.writeUInt16LE(0, 36)
    central.writeUInt32LE(0, 38)
    central.writeUInt32LE(offset, 42)
    name.copy(central, 46)
    centrals.push(central)
    offset += local.length + entry.data.length
  }
  const centralDirectory = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(0, 4)
  end.writeUInt16LE(0, 6)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(centralDirectory.length, 12)
  end.writeUInt32LE(offset, 16)
  end.writeUInt16LE(0, 20)
  return Buffer.concat([...parts, centralDirectory, end])
}

function clearSentinel () {
  fs.rmSync(sentinelPath, { force: true })
}

function clearPlantedFiles () {
  fs.rmSync(plantedInfoPath, { force: true })
  fs.rmSync(plantedFixPath, { force: true })
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  assert.equal(utils.isChallengeEnabled(challenges.fileWriteChallenge), true)
  assert.equal(utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge), true)
}, { timeout: 120000 })

after(() => {
  clearSentinel()
  clearPlantedFiles()
  delete process.env.JS_YAML_SENTINEL
})

void describe('unsafe YAML code execution', () => {
  void it('does not run code when a complaint ZIP plants a fix-submission info file', async () => {
    clearSentinel()
    clearPlantedFiles()
    process.env.JS_YAML_SENTINEL = sentinelPath
    const info = 'fixes:\n  find: ' + javascriptFunctionTag(sentinelBody('[]')) + '\n'
    const zip = storedZip([
      { name: '../../data/static/codefixes/' + probeKey + '_1.txt', data: Buffer.from('placeholder\n') },
      { name: '../../data/static/codefixes/' + probeKey + '.info.yml', data: Buffer.from(info) }
    ])
    try {
      const upload = await request(app)
        .post('/file-upload')
        .attach('file', zip, { filename: 'complaint.zip', contentType: 'application/zip' })
      assert.equal(upload.status, 204)
      await request(app)
        .post('/snippets/fixes')
        .send({ key: probeKey, selectedFix: 0 })
      assert.equal(fs.existsSync(sentinelPath), false)
    } finally {
      clearSentinel()
      clearPlantedFiles()
    }
  })

  void it('does not run code when a complaint YAML file is parsed', async () => {
    clearSentinel()
    process.env.JS_YAML_SENTINEL = sentinelPath
    const document = 'toJSON: ' + javascriptFunctionTag(sentinelBody('1')) + '\n'
    try {
      await request(app)
        .post('/file-upload')
        .attach('file', Buffer.from(document), { filename: 'complaint.yml', contentType: 'text/yaml' })
      assert.equal(fs.existsSync(sentinelPath), false)
    } finally {
      clearSentinel()
    }
  })
})
