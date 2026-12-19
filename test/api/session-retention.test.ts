/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'

let app: Express
const originalDateNow = Date.now
let clock = originalDateNow()

function advanceClock () {
  clock += 1500
  Date.now = () => clock
}

function retainedSessions (tokens: string[]): number {
  let kept = 0
  for (const token of tokens) {
    if (security.authenticatedUsers.get(token) !== undefined) {
      kept++
    }
  }
  return kept
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(() => {
  Date.now = originalDateNow
})

void describe('session retention on login', () => {
  void it('repeated POST /rest/user/login does not keep a session record for every distinct login', async () => {
    const email = `session-retention-${clock}@juice-sh.op`
    const password = 'session-retention-placeholder'

    const registration = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({ email, password })
    assert.equal(registration.status, 201)

    const attempts = 8
    const tokens: string[] = []
    try {
      for (let i = 0; i < attempts; i++) {
        advanceClock()
        const res = await request(app)
          .post('/rest/user/login')
          .set({ 'content-type': 'application/json' })
          .send({ email, password })
        assert.equal(res.status, 200)
        const token = res.body?.authentication?.token
        assert.equal(typeof token, 'string')
        tokens.push(token)
      }
    } finally {
      Date.now = originalDateNow
    }

    const distinct = new Set(tokens)
    assert.equal(distinct.size, attempts)
    const kept = retainedSessions(tokens)
    const latest = tokens[tokens.length - 1]
    assert.notEqual(security.authenticatedUsers.get(latest), undefined)
    assert.ok(kept < distinct.size, `retained ${kept} session records for ${distinct.size} distinct logins`)
  })

  void it('reloading a bearer token or cookie does not keep every newly accepted session', async () => {
    const email = `session-reload-${clock}@juice-sh.op`
    const password = 'session-retention-placeholder'

    const registration = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({ email, password })
    assert.equal(registration.status, 201)

    const login = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email, password })
    assert.equal(login.status, 200)
    const userId = security.authenticatedUsers.get(login.body.authentication.token)?.data?.id
    assert.equal(typeof userId, 'number')

    const presented: string[] = []
    try {
      for (let i = 0; i < 8; i++) {
        advanceClock()
        presented.push(security.authorize({
          data: { id: userId, email, role: 'customer' },
          bid: i + 1
        }))
      }
    } finally {
      Date.now = originalDateNow
    }
    assert.equal(new Set(presented).size, presented.length)

    const bearerTokens: string[] = []
    const cookieTokens: string[] = []
    for (let i = 0; i < presented.length; i++) {
      const token = presented[i]
      const req = request(app).get('/metrics')
      if (i % 2 === 0) {
        bearerTokens.push(token)
        await req.set('Authorization', `Bearer ${token}`).expect(200)
      } else {
        cookieTokens.push(token)
        await req.set('Cookie', `token=${token}`).expect(200)
      }
    }

    const bearerKept = retainedSessions(bearerTokens)
    const cookieKept = retainedSessions(cookieTokens)
    const latest = presented[presented.length - 1]
    assert.notEqual(security.authenticatedUsers.get(latest), undefined)
    assert.ok(bearerKept < bearerTokens.length, `retained ${bearerKept} bearer sessions for ${bearerTokens.length} accepted tokens`)
    assert.ok(cookieKept < cookieTokens.length, `retained ${cookieKept} cookie sessions for ${cookieTokens.length} accepted tokens`)
  })
})
