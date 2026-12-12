/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'

let app: Express
let authHeader: Record<string, string>

before(async () => {
  const result = await createTestApp()
  app = result.app
  authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }
}, { timeout: 60000 })

const jsonHeader = { 'content-type': 'application/json' }

function assertStoredEmailIsNotMarkup (email: unknown) {
  const value = String(email ?? '')
  assert.equal(value.includes('<'), false, 'stored email still contains HTML markup')
  assert.equal(/javascript\s*:/i.test(value), false, 'stored email still contains a javascript URL')
  assert.equal(/onerror\s*=/i.test(value), false, 'stored email still contains an event handler')
}

async function registerAndReadBack (payload: string) {
  const created = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({
      email: payload,
      password: 'does.not.matter'
    })

  if (created.status === 201) {
    assertStoredEmailIsNotMarkup(created.body?.data?.email)
  } else {
    assert.equal(created.status, 400)
  }

  const listed = await request(app)
    .get('/rest/user/authentication-details')
    .set(authHeader)
  assert.equal(listed.status, 200)
  for (const user of listed.body.data) {
    assertStoredEmailIsNotMarkup(user.email)
  }
}

void describe('account email stored XSS', () => {
  void it('does not keep an iframe javascript URL from a public registration', async () => {
    await registerAndReadBack('<iframe src="javascript:alert(`xss`)">')
  })

  void it('does not keep an event-handler payload from a public registration', async () => {
    await registerAndReadBack('user-event<img src=x onerror=alert(1)>@example.test')
  })
})
