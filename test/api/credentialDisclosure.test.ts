/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSecret, generateSync } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { SecurityAnswerModel } from '../../models/securityAnswer'

const jsonHeader = { 'content-type': 'application/json' }

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function collectStrings (value: unknown, found: string[] = []): string[] {
  if (typeof value === 'string') {
    found.push(value)
  } else if (Array.isArray(value)) {
    for (const entry of value) {
      collectStrings(entry, found)
    }
  } else if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value)) {
      collectStrings(entry, found)
    }
  }
  return found
}

function authorization (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function storeDeluxeToken (email: string) {
  const membershipToken = security.deluxeToken(email)
  const [updated] = await UserModel.update({ deluxeToken: membershipToken, role: 'deluxe' }, { where: { email } })
  assert.equal(updated, 1)
  return membershipToken
}

async function responseLogsInWithSecondFactor (body: unknown, email: string, password: string) {
  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })

  if (loginRes.body?.status !== 'totp_token_required') {
    return false
  }

  const tmpToken = loginRes.body.data.tmpToken as string
  for (const candidate of collectStrings(body)) {
    if (candidate.length < 16) {
      continue
    }
    let code: string
    try {
      code = generateSync({ secret: candidate })
    } catch {
      continue
    }
    const verifyRes = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({ tmpToken, totpToken: code })
    if (verifyRes.status === 200) return true
  }
  return false
}

function assertOmitsCredentials (body: unknown, password: string, membershipToken: string) {
  const values = collectStrings(body)
  assert.equal(values.includes(security.hash(password)), false)
  assert.equal(values.includes(membershipToken), false)
}

void describe('account responses omit authenticator secret, password hash, and deluxe token', () => {
  void it('change-password does not disclose credentials for a signed-in customer', async () => {
    const email = `change-${Date.now()}@example.test`
    const password = 'placeholder-password'
    const nextPassword = 'placeholder-next-password'
    const totpSecret = generateSecret()

    await register(app, { email, password, totpSecret })
    const membershipToken = await storeDeluxeToken(email)
    const { token } = await login(app, { email, password, totpSecret })

    const res = await request(app)
      .get('/rest/user/change-password?' + new URLSearchParams({ new: nextPassword, repeat: nextPassword }).toString())
      .set(authorization(token))

    assert.equal(res.status, 200)
    assertOmitsCredentials(res.body, nextPassword, membershipToken)
    assert.equal(await responseLogsInWithSecondFactor(res.body, email, nextPassword), false)

    const stillProtected = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: nextPassword })
    assert.equal(stillProtected.body?.status, 'totp_token_required')
  })

  void it('change-password does not disclose a secret enrolled after the session was issued', async () => {
    const email = `enroll-${Date.now()}@example.test`
    const password = 'placeholder-password'
    const nextPassword = 'placeholder-next-password'

    await register(app, { email, password })
    const { token } = await login(app, { email, password })
    const membershipToken = await storeDeluxeToken(email)

    const statusRes = await request(app)
      .get('/rest/2fa/status')
      .set(authorization(token))
    assert.equal(statusRes.body.setup, false)

    const setupRes = await request(app)
      .post('/rest/2fa/setup')
      .set(authorization(token))
      .send({
        password,
        setupToken: statusRes.body.setupToken,
        initialToken: generateSync({ secret: statusRes.body.secret })
      })
    assert.equal(setupRes.status, 200)

    const res = await request(app)
      .get('/rest/user/change-password?' + new URLSearchParams({ new: nextPassword, repeat: nextPassword }).toString())
      .set(authorization(token))

    assert.equal(res.status, 200)
    assertOmitsCredentials(res.body, nextPassword, membershipToken)
    assert.equal(await responseLogsInWithSecondFactor(res.body, email, nextPassword), false)
  })

  void it('reset-password does not disclose credentials to the security-answer holder', async () => {
    const email = `reset-${Date.now()}@example.test`
    const password = 'placeholder-password'
    const nextPassword = 'placeholder-next-password'
    const totpSecret = generateSecret()
    const answer = 'placeholder-answer'

    await register(app, { email, password, totpSecret })
    const membershipToken = await storeDeluxeToken(email)
    const user = await UserModel.findOne({ where: { email } })
    assert.ok(user)
    await SecurityAnswerModel.create({
      UserId: user.id,
      SecurityQuestionId: 1,
      answer
    })

    const res = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({ email, answer, new: nextPassword, repeat: nextPassword })

    assert.equal(res.status, 200)
    assertOmitsCredentials(res.body, nextPassword, membershipToken)
    assert.equal(await responseLogsInWithSecondFactor(res.body, email, nextPassword), false)

    const stillProtected = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: nextPassword })
    assert.equal(stillProtected.body?.status, 'totp_token_required')
  })

  void it('save-login-ip does not disclose credentials for the signed-in customer', async () => {
    const email = `ip-${Date.now()}@example.test`
    const password = 'placeholder-password'
    const totpSecret = generateSecret()

    await register(app, { email, password, totpSecret })
    const membershipToken = await storeDeluxeToken(email)
    const { token } = await login(app, { email, password, totpSecret })

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set(authorization(token))

    assert.equal(res.status, 200)
    assertOmitsCredentials(res.body, password, membershipToken)
    assert.equal(await responseLogsInWithSecondFactor(res.body, email, password), false)
  })

  void it('authenticated user listings do not disclose deluxe tokens, password hashes, or authenticator secrets', async () => {
    const email = `list-${Date.now()}@example.test`
    const password = 'placeholder-password'
    const totpSecret = generateSecret()

    await register(app, { email, password, totpSecret })
    const membershipToken = await storeDeluxeToken(email)
    const { token } = await login(app, { email, password, totpSecret })

    const listing = await request(app)
      .get('/api/Users')
      .set(authorization(token))
    assert.equal(listing.status, 200)

    const details = await request(app)
      .get('/rest/user/authentication-details')
      .set(authorization(token))
    assert.equal(details.status, 200)

    const values = collectStrings(listing.body).concat(collectStrings(details.body))
    assert.equal(values.includes(membershipToken), false)
    assert.equal(values.includes(security.hash(password)), false)
    assert.equal(values.includes(totpSecret), false)
    assert.equal(await responseLogsInWithSecondFactor(listing.body, email, password), false)
    assert.equal(await responseLogsInWithSecondFactor(details.body, email, password), false)
  })
})
