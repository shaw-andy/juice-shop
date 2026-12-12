/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

let app: Express
const testPassword = 'placeholder-test-password'
const adminEmail = 'authentication-details-admin@example.test'
let adminToken: string

before(async () => {
  const result = await createTestApp()
  app = result.app
  const created = await request(app)
    .post('/api/Users/')
    .set({ 'content-type': 'application/json' })
    .send({ email: adminEmail, password: testPassword, role: security.roles.admin })
  assert.equal(created.status, 201)
  adminToken = (await login(app, { email: adminEmail, password: testPassword })).token
}, { timeout: 60000 })

void describe('/rest/user/authentication-details', () => {
  void it('GET all users without password, TOTP secret or deluxe token for an admin', async () => {
    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set('Authorization', `Bearer ${adminToken}`)

    assert.equal(res.status, 200)
    assert.ok(res.body.data.length > 1)
    for (const user of res.body.data) {
      assert.equal(user.password, undefined)
      assert.equal(user.totpSecret, undefined)
      assert.equal(user.deluxeToken, undefined)
    }
  })

  void it('GET returns lastLoginTime only for the calling admin', async () => {
    const customerEmail = 'authentication-details-customer@example.test'
    await register(app, { email: customerEmail, password: testPassword })
    await login(app, { email: customerEmail, password: testPassword })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set('Authorization', `Bearer ${adminToken}`)

    assert.equal(res.status, 200)
    const admin = res.body.data.find((user: any) => user.email === adminEmail)
    const customer = res.body.data.find((user: any) => user.email === customerEmail)
    assert.equal(typeof admin.lastLoginTime, 'number')
    assert.equal(customer.lastLoginTime, null)
  })

  void it('GET is forbidden for a non-admin user', async () => {
    const customerEmail = 'authentication-details-forbidden@example.test'
    await register(app, { email: customerEmail, password: testPassword })
    const { token } = await login(app, { email: customerEmail, password: testPassword })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set('Authorization', `Bearer ${token}`)

    assert.equal(res.status, 403)
    assert.equal(res.body.data, undefined)
  })

  void it('GET is forbidden for a signed token claiming admin role without a matching admin account', async () => {
    const token = security.authorize({ data: { email: 'admin@juice-sh.op', role: security.roles.admin } })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set('Authorization', `Bearer ${token}`)

    assert.ok(res.status === 401 || res.status === 403)
    assert.equal(res.body.data, undefined)
  })
})
