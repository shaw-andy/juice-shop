/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSecret } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }
const sensitiveFields = ['password', 'totpSecret', 'deluxeToken'] as const

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function assertNoSensitiveFields (user: Record<string, unknown>) {
  for (const field of sensitiveFields) {
    assert.equal(Object.hasOwn(user, field), false, `whoami response included ${field}`)
  }
}

void describe('GET /rest/user/whoami selectable fields', () => {
  void it('does not copy password, authenticator secret, or deluxe token from the session cookie', async () => {
    const email = `whoami-fields-${crypto.randomBytes(8).toString('hex')}@juice-sh.op`
    const password = 'placeholder-password'
    const totpSecret = generateSecret()
    await register(app, { email, password, totpSecret })
    const { token } = await login(app, { email, password, totpSecret })

    const description = '<em>catalog-description-marker</em>'
    const updated = await request(app)
      .put('/api/Products/1')
      .set(jsonHeader)
      .send({ description })
    assert.equal(updated.status, 200)
    const stored = await request(app).get('/api/Products/1')
    assert.equal(stored.status, 200)
    assert.equal(stored.body.data.description, description)

    const res = await request(app)
      .get('/rest/user/whoami')
      .query({ fields: 'id, email, password, totpSecret, deluxeToken' })
      .set({ Cookie: `token=${token}` })

    assert.equal(res.status, 200)
    assert.equal(res.body.user.email, email)
    assert.equal(typeof res.body.user.id, 'number')
    assertNoSensitiveFields(res.body.user)
  })

  void it('omits sensitive fields when only those fields are requested', async () => {
    const email = `whoami-only-sensitive-${crypto.randomBytes(8).toString('hex')}@juice-sh.op`
    const password = 'placeholder-password'
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .get('/rest/user/whoami')
      .query({ fields: 'password,totpSecret,deluxeToken' })
      .set({ Cookie: `token=${token}` })

    assert.equal(res.status, 200)
    assertNoSensitiveFields(res.body.user)
    assert.equal(res.body.user.password, undefined)
    assert.equal(res.body.user.totpSecret, undefined)
    assert.equal(res.body.user.deluxeToken, undefined)
  })

  void it('omits sensitive fields from the JSONP response as well', async () => {
    const email = `whoami-jsonp-${crypto.randomBytes(8).toString('hex')}@juice-sh.op`
    const password = 'placeholder-password'
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const res = await request(app)
      .get('/rest/user/whoami')
      .query({ fields: 'password,totpSecret,deluxeToken', callback: 'identity' })
      .set({ Cookie: `token=${token}` })

    assert.equal(res.status, 200)
    const start = res.text.indexOf('{')
    const end = res.text.lastIndexOf('}')
    const parsed = JSON.parse(res.text.slice(start, end + 1))
    assertNoSensitiveFields(parsed.user)
  })

  void it('omits the deluxe token after the session is replaced by a deluxe upgrade', async () => {
    const email = `whoami-deluxe-${crypto.randomBytes(8).toString('hex')}@juice-sh.op`
    const password = 'placeholder-password'
    await register(app, { email, password })
    const { token } = await login(app, { email, password })

    const upgraded = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: `Bearer ${token}`, 'content-type': 'application/json' })
      .send({ paymentMode: 'none' })
    assert.equal(upgraded.status, 200)
    const upgradedToken = upgraded.body.data.token
    assert.equal(typeof upgradedToken, 'string')

    const res = await request(app)
      .get('/rest/user/whoami')
      .query({ fields: 'email,password,totpSecret,deluxeToken' })
      .set({ Cookie: `token=${upgradedToken}` })

    assert.equal(res.status, 200)
    assert.equal(res.body.user.email, email)
    assertNoSensitiveFields(res.body.user)
  })

  void it('does not reveal sensitive fields when the session cookie is absent', async () => {
    const res = await request(app)
      .get('/rest/user/whoami')
      .query({ fields: 'password,totpSecret,deluxeToken' })

    assert.equal(res.status, 200)
    assertNoSensitiveFields(res.body.user ?? {})
  })
})
