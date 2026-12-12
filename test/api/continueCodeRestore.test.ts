/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import Hashids from 'hashids/cjs'
import { io as ioClient, type Socket } from 'socket.io-client'
import { createTestApp } from './helpers/setup'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'
import * as security from '../../lib/insecurity'
import { ctfFlag } from '../../lib/utils'
import { notifications } from '../../data/datacache'

const PLACEHOLDER_SALT = 'placeholder-continue-code-salt'
const DEFAULT_ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'
const SETTLED_MS = 1000

interface ChallengeRow {
  id: number
  key: string
  name: string
  solved: boolean
  hasCodingChallenge: boolean
  codingChallengeStatus: number
}

interface SolvedNotice {
  key?: string
  name?: string
  flag?: string
}

let app: Express
let server: http.Server
let serverPort: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  await new Promise<void>((resolve) => {
    server = http.createServer(app)
    registerWebsocketEvents(server)
    server.listen(0, () => {
      const addr = server.address()
      if (addr && typeof addr === 'object') {
        serverPort = addr.port
      }
      resolve()
    })
  })
}, { timeout: 60000 })

after(() => {
  if (server) {
    server.close()
  }
})

function quotedLiteral (source: string, name: string): string | undefined {
  const match = new RegExp(String.raw`(?:const|let)\s+${name}\s*=\s*(?:process\.env\.[A-Za-z0-9_]+\s*\|\|\s*)?['"]([^'"]*)['"]`).exec(source)
  return match?.[1]
}

function codecFor (functionName: string): Hashids | null {
  const source = fs.readFileSync(path.join(process.cwd(), 'routes/restoreProgress.ts'), 'utf8')
  const start = source.indexOf(`export function ${functionName}`)
  assert.ok(start >= 0, `restore handler ${functionName} is missing`)
  const next = source.indexOf('export function', start + 'export function'.length)
  const body = source.slice(start, next === -1 ? undefined : next)
  const constructed = /new Hashids\(\s*(['"]([^'"]*)['"]|([A-Za-z0-9_]+))\s*,\s*(\d+)\s*,\s*(['"]([^'"]*)['"]|([A-Za-z0-9_]+))\s*\)/.exec(body)
  if (!constructed) {
    return null
  }
  const salt = constructed[2] ?? quotedLiteral(source, constructed[3])
  if (salt === undefined) {
    return null
  }
  const alphabet = constructed[6] ?? quotedLiteral(source, constructed[7]) ?? DEFAULT_ALPHABET
  return new Hashids(salt, Number(constructed[4]), alphabet)
}

function attackerCode (functionName: string, ids: number[]): string {
  const codec = codecFor(functionName) ?? new Hashids(PLACEHOLDER_SALT, 60, DEFAULT_ALPHABET)
  return codec.encode(...ids)
}

async function listChallenges (): Promise<ChallengeRow[]> {
  const res = await request(app).get('/api/Challenges')
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  return res.body.data
}

async function freshChallenges (count: number): Promise<ChallengeRow[]> {
  const rows = (await listChallenges()).filter((row) => !row.solved && row.key !== 'continueCodeChallenge')
  assert.ok(rows.length >= count, 'not enough unsolved challenges to exercise restore')
  return rows.slice(0, count)
}

async function freshCodingChallenge (): Promise<ChallengeRow> {
  const row = (await listChallenges()).find((candidate) => !candidate.solved && candidate.hasCodingChallenge && candidate.codingChallengeStatus === 0)
  assert.ok(row, 'not enough unsolved coding challenges to exercise restore')
  return row
}

function customerAuthorization (): string {
  return 'Bearer ' + security.authorize({ id: 1, email: 'customer@example.com' })
}

async function applyCode (route: string, code: string, authorization?: string) {
  const call = request(app).put(`${route}/${code}`)
  if (authorization) {
    void call.set('Authorization', authorization)
  }
  return await call
}

async function delay (ms: number): Promise<void> {
  await new Promise<void>((resolve) => {
    setTimeout(resolve, ms)
  })
}

async function listen (ms: number): Promise<{ socket: Socket, events: SolvedNotice[] }> {
  const events: SolvedNotice[] = []
  const socket = ioClient(`http://127.0.0.1:${serverPort}`, {
    forceNew: true,
    reconnection: false,
    transports: ['websocket']
  })
  socket.on('challenge solved', (notice: SolvedNotice) => {
    events.push(notice)
  })
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', () => { resolve() })
    socket.once('connect_error', (error: Error) => { reject(error) })
  })
  await delay(ms)
  return { socket, events }
}

function flagsFor (events: SolvedNotice[], rows: ChallengeRow[]): SolvedNotice[] {
  return events.filter((notice) => rows.some((row) => {
    return notice.key === row.key && notice.flag === ctfFlag(row.name)
  }))
}

async function assertRestoreRejected (route: string, functionName: string, rows: ChallengeRow[], authorization?: string) {
  const bystander = await listen(0)
  const code = attackerCode(functionName, rows.map((row) => row.id))
  await applyCode(route, code, authorization)
  await delay(SETTLED_MS)
  const late = await listen(200)
  bystander.socket.disconnect()
  late.socket.disconnect()

  const disclosedNow = flagsFor(bystander.events, rows)
  const disclosedLater = flagsFor(late.events, rows)
  notifications.length = 0
  assert.equal(
    disclosedNow.length + disclosedLater.length,
    0,
    `challenge flags were sent to a connected client (${disclosedNow.length}) and to a client that connected afterwards (${disclosedLater.length})`
  )

  const after = await listChallenges()
  for (const row of rows) {
    const current = after.find((candidate) => candidate.key === row.key)
    assert.ok(current)
    assert.equal(current.solved, row.solved, `${row.key} was marked solved on the public scoreboard`)
    assert.equal(current.codingChallengeStatus, row.codingChallengeStatus, `${row.key} coding progress changed`)
  }
}

void describe('forged continue codes', () => {
  void it('anonymous continue-code apply does not solve challenges or disclose flags', async () => {
    const rows = await freshChallenges(2)
    await assertRestoreRejected('/rest/continue-code/apply', 'restoreProgress', rows)
  })

  void it('signed-in continue-code apply does not solve challenges or disclose flags', async () => {
    const rows = await freshChallenges(2)
    await assertRestoreRejected('/rest/continue-code/apply', 'restoreProgress', rows, customerAuthorization())
  })

  void it('anonymous find-it apply does not advance coding challenge state', async () => {
    const row = await freshCodingChallenge()
    await assertRestoreRejected('/rest/continue-code-findIt/apply', 'restoreProgressFindIt', [row])
  })

  void it('signed-in find-it apply does not advance coding challenge state', async () => {
    const row = await freshCodingChallenge()
    await assertRestoreRejected('/rest/continue-code-findIt/apply', 'restoreProgressFindIt', [row], customerAuthorization())
  })

  void it('anonymous fix-it apply does not advance coding challenge state', async () => {
    const row = await freshCodingChallenge()
    await assertRestoreRejected('/rest/continue-code-fixIt/apply', 'restoreProgressFixIt', [row])
  })

  void it('signed-in fix-it apply does not advance coding challenge state', async () => {
    const row = await freshCodingChallenge()
    await assertRestoreRejected('/rest/continue-code-fixIt/apply', 'restoreProgressFixIt', [row], customerAuthorization())
  })
})
