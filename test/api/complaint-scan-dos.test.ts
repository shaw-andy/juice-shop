/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { monitorEventLoopDelay } from 'node:perf_hooks'
import request from 'supertest'
import type { Express } from 'express'
import type { Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { ComplaintModel } from '../../models/complaint'

const concurrentRequests = 8
const complaintLength = 4096
const volumeComplaints = 800
const marker = 'a'.repeat(complaintLength)

let app: Express
let sequelize: Sequelize
let token = ''

const fullFindOptions = new WeakSet<object>()
let activeFullReads = 0
let maxActiveFullReads = 0
let ormFullReads = 0
let unboundedSelects = 0
let loadsContainingMarker = 0

function resetScanObservations () {
  activeFullReads = 0
  maxActiveFullReads = 0
  ormFullReads = 0
  unboundedSelects = 0
  loadsContainingMarker = 0
}

function isFullComplaintRead (options: { where?: unknown, limit?: unknown }) {
  return options.where == null && options.limit == null
}

function isUnboundedComplaintSelect (sql: string) {
  const statement = sql.replace(/^executing \([^)]*\):\s*/i, '').trim().toLowerCase()
  if (!statement.startsWith('select')) return false
  if (!/\bfrom\s+["'`]?complaints["'`]?/.test(statement)) return false
  if (/\bwhere\b/.test(statement)) return false
  if (/\blimit\b/.test(statement)) return false
  return true
}

function noteFullRead (options: object) {
  if (fullFindOptions.has(options)) return
  fullFindOptions.add(options)
  ormFullReads++
  activeFullReads++
  maxActiveFullReads = Math.max(maxActiveFullReads, activeFullReads)
}

function messagesOf (results: unknown) {
  if (!Array.isArray(results)) return []
  return results.map((row) => {
    if (row != null && typeof row === 'object' && 'message' in row) {
      const message = (row as { message?: unknown }).message
      return typeof message === 'string' ? message : ''
    }
    return ''
  })
}

async function drainScans () {
  await new Promise((resolve) => setTimeout(resolve, 50))
}

async function getPublic (path: string) {
  return await request(app).get(path)
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
  sequelize.options.logging = (sql: unknown) => {
    if (typeof sql === 'string' && isUnboundedComplaintSelect(sql)) unboundedSelects++
  }
  ComplaintModel.addHook('beforeFind', 'complaint-scan-dos', (options: { where?: unknown, limit?: unknown }) => {
    if (isFullComplaintRead(options)) noteFullRead(options)
  })
  ComplaintModel.addHook('afterFind', 'complaint-scan-dos', (results: unknown, options: { where?: unknown, limit?: unknown }) => {
    if (!isFullComplaintRead(options) && !fullFindOptions.has(options)) return
    if (fullFindOptions.has(options) && activeFullReads > 0) activeFullReads--
    if (messagesOf(results).includes(marker)) loadsContainingMarker++
  })

  const email = `complaint-scan-${Date.now()}@example.test`
  const password = 'placeholder-password'
  await register(app, { email, password })
  const authentication = await login(app, { email, password })
  token = authentication.token
  const created = await request(app)
    .post('/api/Complaints')
    .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
    .send({ message: marker })
  assert.equal(created.status, 201)
  assert.equal(created.body?.data?.message?.length, complaintLength)
  await drainScans()
  resetScanObservations()
}, { timeout: 60000 })

after(() => {
  ComplaintModel.removeHook('beforeFind', 'complaint-scan-dos')
  ComplaintModel.removeHook('afterFind', 'complaint-scan-dos')
  sequelize.options.logging = false
})

void describe('unbounded complaint scans', () => {
  void it('does not load every complaint for each concurrent public product-list request', async () => {
    resetScanObservations()
    const responses = await Promise.all(
      Array.from({ length: concurrentRequests }, () => getPublic('/api/Products'))
    )
    await drainScans()

    for (const res of responses) {
      assert.equal(res.status, 200)
      assert.ok(Array.isArray(res.body?.data))
    }
    const observed = `orm=${ormFullReads} sql=${unboundedSelects} overlap=${maxActiveFullReads} markerLoads=${loadsContainingMarker}`
    assert.ok(ormFullReads <= 1, `product requests started ${ormFullReads} full complaint loads (${observed})`)
    assert.ok(unboundedSelects <= 1, `product requests issued ${unboundedSelects} unbounded complaint queries (${observed})`)
    assert.ok(maxActiveFullReads <= 1, `product requests overlapped ${maxActiveFullReads} complaint loads (${observed})`)
    assert.ok(loadsContainingMarker <= 1, `attacker complaint text was loaded ${loadsContainingMarker} times (${observed})`)
  })

  void it('does not load every complaint for each other request that shares the challenge middleware', async () => {
    resetScanObservations()
    const paths = [
      '/api/Feedbacks',
      '/api/Challenges',
      '/api/SecurityQuestions',
      '/rest/products/search?q=apple',
      '/rest/captcha',
      '/metrics'
    ]
    const responses = await Promise.all(paths.map(async (path) => await getPublic(path)))
    const posted = await request(app)
      .post('/api/Complaints')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ message: 'b'.repeat(complaintLength) })
    await drainScans()

    for (const res of responses) assert.equal(res.status, 200)
    assert.equal(posted.status, 201)
    const requestsMade = paths.length + 1
    const observed = `orm=${ormFullReads} sql=${unboundedSelects} overlap=${maxActiveFullReads}`
    assert.ok(ormFullReads <= 1, `${requestsMade} requests started ${ormFullReads} full complaint loads (${observed})`)
    assert.ok(unboundedSelects <= 1, `${requestsMade} requests issued ${unboundedSelects} unbounded complaint queries (${observed})`)
    assert.ok(maxActiveFullReads <= 1, `${requestsMade} requests overlapped ${maxActiveFullReads} complaint loads (${observed})`)
  })

  void it('does not let stored complaints stall the public product list', async () => {
    async function burst () {
      const histogram = monitorEventLoopDelay({ resolution: 10 })
      histogram.enable()
      const started = performance.now()
      const responses = await Promise.all(
        Array.from({ length: concurrentRequests }, () => getPublic('/api/Products'))
      )
      const elapsed = performance.now() - started
      histogram.disable()
      for (const res of responses) assert.equal(res.status, 200)
      return { elapsed, loopDelayMs: histogram.max / 1e6 }
    }

    await burst()
    await drainScans()
    const before = await burst()
    await ComplaintModel.bulkCreate(
      Array.from({ length: volumeComplaints }, () => ({ UserId: 1, message: marker }))
    )
    const afterVolume = await burst()

    assert.ok(
      afterVolume.loopDelayMs < before.loopDelayMs * 2 + 80,
      `event-loop delay grew from ${Math.round(before.loopDelayMs)}ms to ${Math.round(afterVolume.loopDelayMs)}ms after ${volumeComplaints} complaints`
    )
    assert.ok(
      afterVolume.elapsed < before.elapsed * 2 + 150,
      `product-list burst grew from ${Math.round(before.elapsed)}ms to ${Math.round(afterVolume.elapsed)}ms after ${volumeComplaints} complaints`
    )
  }, { timeout: 60000 })
})
