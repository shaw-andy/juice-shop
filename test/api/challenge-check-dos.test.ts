/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { Op, type Sequelize } from 'sequelize'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { FeedbackModel } from '../../models/feedback'

const marker = 'customer-note-md5'
const jsonHeader = { 'content-type': 'application/json' }

let app: Express
let sequelize: Sequelize

interface Sample {
  whereReads: number
  markerRows: number
  maxInFlight: number
}

let active: Sample | null = null
let inFlightReads = 0

function sqlText (sql: unknown): string {
  if (typeof sql === 'string') return sql
  if (sql && typeof sql === 'object' && 'query' in sql) {
    const query = (sql as { query?: unknown }).query
    if (typeof query === 'string') return query
  }
  return ''
}

function isChallengeTableRead (sql: string): boolean {
  return /^select\b/i.test(sql.trim()) &&
    /from\s+`?(Feedbacks|Complaints)`?/i.test(sql) &&
    /\bwhere\b/i.test(sql)
}

function commentText (row: unknown): string {
  if (!row || typeof row !== 'object') return ''
  const record = row as { comment?: unknown, dataValues?: { comment?: unknown } }
  if (typeof record.comment === 'string') return record.comment
  if (typeof record.dataValues?.comment === 'string') return record.dataValues.comment
  return ''
}

function rowsFrom (result: unknown): unknown[] {
  if (!Array.isArray(result)) return []
  if (result.length === 2 && Array.isArray(result[0])) return result[0]
  return result
}

function blankSample (): Sample {
  return { whereReads: 0, markerRows: 0, maxInFlight: 0 }
}

async function settle (): Promise<void> {
  const deadline = Date.now() + 5000
  while (Date.now() < deadline) {
    if (inFlightReads === 0) return
    await new Promise(resolve => setTimeout(resolve, 20))
  }
}

async function postMarkedFeedback (): Promise<void> {
  const captchaRes = await request(app).get('/rest/captcha')
  assert.equal(captchaRes.status, 200)
  const posted = await request(app)
    .post('/api/Feedbacks')
    .set(jsonHeader)
    .send({
      comment: `${marker} reported from the public feedback form`,
      rating: 5,
      captchaId: captchaRes.body.captchaId,
      captcha: captchaRes.body.answer
    })
  assert.equal(posted.status, 201)
}

async function measureProductRequests (count: number): Promise<Sample> {
  await settle()
  const sample = blankSample()
  active = sample
  try {
    const responses = await Promise.all(
      Array.from({ length: count }, async () => await request(app).get('/api/Products'))
    )
    for (const response of responses) {
      assert.equal(response.status, 200)
    }
    await settle()
    return sample
  } finally {
    active = null
  }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
  const originalQuery = sequelize.query.bind(sequelize)
  sequelize.query = (async (sql: unknown, options?: unknown) => {
    const text = sqlText(sql)
    const track = isChallengeTableRead(text)
    if (track) {
      inFlightReads++
      if (active) {
        active.whereReads++
        active.maxInFlight = Math.max(active.maxInFlight, inFlightReads)
      }
    }
    try {
      const queryResult = await originalQuery(sql as string, options as never)
      if (track && active) {
        for (const row of rowsFrom(queryResult)) {
          if (commentText(row).includes(marker)) active.markerRows++
        }
      }
      return queryResult
    } finally {
      if (track) inFlightReads--
    }
  }) as typeof sequelize.query
}, { timeout: 60000 })

void describe('challenge checks on the request path', { concurrency: false }, () => {
  void it('does not reload stored feedback or repeat table scans for every product request', async () => {
    const posts = 4
    for (let i = 0; i < posts; i++) {
      await postMarkedFeedback()
    }
    await settle()

    const stored = await FeedbackModel.count({
      where: { comment: { [Op.like]: `%${marker}%` } }
    })
    assert.equal(stored, posts)

    const single = await measureProductRequests(1)
    const later = await measureProductRequests(1)
    const burst = await measureProductRequests(4)

    const problems: string[] = []
    if (!(single.markerRows < stored)) {
      problems.push(`one product request materialized ${single.markerRows} stored feedback comments (stored ${stored})`)
    }
    if (!(later.markerRows < stored)) {
      problems.push(`a later product request materialized ${later.markerRows} stored feedback comments again (stored ${stored})`)
    }
    if (!(burst.whereReads <= single.whereReads)) {
      problems.push(`4 concurrent product requests started ${burst.whereReads} feedback/complaint reads; one request started ${single.whereReads}`)
    }
    if (!(burst.markerRows <= single.markerRows)) {
      problems.push(`4 concurrent product requests materialized ${burst.markerRows} feedback comments; one request materialized ${single.markerRows}`)
    }
    assert.equal(problems.length, 0, problems.join('\n'))
  })

  void it('does not leave a failed feedback or complaint read as an unhandled rejection', async () => {
    await settle()
    const unhandled: unknown[] = []
    const onUnhandled = (reason: unknown) => {
      unhandled.push(reason)
    }
    process.on('unhandledRejection', onUnhandled)
    try {
      await sequelize.query('DROP TABLE `Feedbacks`')
      await request(app).get('/api/Products')
      await settle()
      await new Promise(resolve => setTimeout(resolve, 200))
      assert.equal(unhandled.length, 0)
    } finally {
      process.off('unhandledRejection', onUnhandled)
    }
  })
})
