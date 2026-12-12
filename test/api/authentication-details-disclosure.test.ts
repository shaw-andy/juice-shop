/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSecret } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

let app: Express

const placeholderPassword = 'placeholder-customer-password'
const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function rowsFrom (body: any): any[] {
  if (Array.isArray(body?.data)) {
    return body.data
  }
  if (body?.data != null && typeof body.data === 'object') {
    return [body.data]
  }
  return []
}

function directoryLeak (body: any, callerEmail: string): string[] {
  const problems: string[] = []
  const raw = JSON.stringify(body ?? {})
  if (/\*{8,}/.test(raw)) {
    problems.push('length-preserving secret mask')
  }
  for (const row of rowsFrom(body)) {
    const otherAccount = row?.email !== callerEmail
    if (otherAccount && (row.email != null || row.role != null || row.lastLoginIp != null)) {
      problems.push('another account email, role, or last login address')
    }
    if (typeof row?.password === 'string') {
      problems.push('password field')
    }
    if (typeof row?.totpSecret === 'string') {
      problems.push('authenticator field')
    }
    if (otherAccount && row?.lastLoginTime != null) {
      problems.push('another account live session time')
    }
  }
  return [...new Set(problems)]
}

function secretLeak (body: any, callerEmail: string): string[] {
  const problems: string[] = []
  const raw = JSON.stringify(body ?? {})
  if (/\*{8,}/.test(raw)) {
    problems.push('length-preserving secret mask')
  }
  for (const row of rowsFrom(body)) {
    if (typeof row?.password === 'string') {
      problems.push('password field')
    }
    if (typeof row?.totpSecret === 'string') {
      problems.push('authenticator field')
    }
    if (row?.email !== callerEmail && row?.lastLoginTime != null) {
      problems.push('another account live session time')
    }
  }
  return [...new Set(problems)]
}

void describe('GET /rest/user/authentication-details disclosure', () => {
  void it('rejects a caller with no session and returns no account rows', async () => {
    const res = await request(app)
      .get('/rest/user/authentication-details')
      .set('Accept', 'application/json')

    assert.equal(res.status, 401)
    assert.deepEqual(directoryLeak(res.body, 'nobody@example.test'), [])
  })

  void it('does not let a registered customer distinguish other accounts 2FA or sessions', async () => {
    const customerEmail = 'customer-directory@example.test'
    await register(app, { email: customerEmail, password: placeholderPassword })
    const customer = await login(app, { email: customerEmail, password: placeholderPassword })

    const offlineEmail = 'offline-directory@example.test'
    const offline = await register(app, { email: offlineEmail, password: placeholderPassword })

    const sessionEmail = 'session-directory@example.test'
    await register(app, { email: sessionEmail, password: placeholderPassword })
    await login(app, { email: sessionEmail, password: placeholderPassword })

    const authenticatorEmail = 'authenticator-directory@example.test'
    await register(app, {
      email: authenticatorEmail,
      password: placeholderPassword,
      totpSecret: generateSecret()
    })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .query({
        id: offline.body.data.id,
        userId: offline.body.data.id,
        email: authenticatorEmail
      })
      .set({
        Authorization: 'Bearer ' + customer.token,
        Accept: 'application/json',
        'x-user-email': sessionEmail
      })

    const leaks = directoryLeak(res.body, customerEmail)
    assert.equal(leaks.length, 0, leaks.join('; '))
    assert.ok(res.status === 401 || res.status === 403 || res.status === 200)
    const raw = JSON.stringify(res.body ?? {})
    assert.equal(raw.includes(offlineEmail), false)
    assert.equal(raw.includes(sessionEmail), false)
    assert.equal(raw.includes(authenticatorEmail), false)
  })

  void it('does not return secret masks or other live sessions to an administrator', async () => {
    const adminEmail = 'admin-directory@example.test'
    const created = await request(app)
      .post('/api/Users/')
      .set(jsonHeader)
      .send({
        email: adminEmail,
        password: placeholderPassword,
        role: 'admin'
      })
    assert.equal(created.status, 201)
    const admin = await login(app, { email: adminEmail, password: placeholderPassword })

    const sessionEmail = 'admin-view-session@example.test'
    await register(app, { email: sessionEmail, password: placeholderPassword })
    await login(app, { email: sessionEmail, password: placeholderPassword })

    const res = await request(app)
      .get('/rest/user/authentication-details')
      .query({ email: sessionEmail })
      .set({
        Authorization: 'Bearer ' + admin.token,
        Accept: 'application/json',
        'x-user-email': sessionEmail
      })

    const leaks = secretLeak(res.body, adminEmail)
    assert.equal(leaks.length, 0, leaks.join('; '))
  })
})
