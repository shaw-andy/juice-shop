/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSync } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function unsignedPayloadJson (token: string) {
  const parts = token.split('.')
  assert.equal(parts.length, 3)
  return Buffer.from(parts[1], 'base64url').toString('utf8')
}

function hasField (value: unknown, name: string): boolean {
  if (Array.isArray(value)) {
    return value.some((item) => hasField(item, name))
  }
  if (value !== null && typeof value === 'object') {
    return Object.entries(value).some(([key, child]) => key === name || hasField(child, name))
  }
  return false
}

function sessionTokenExposesCredentials (token: string, password: string, totpSecret?: string) {
  const json = unsignedPayloadJson(token)
  const parsed: unknown = JSON.parse(json)
  const digest = crypto.createHash('md5').update(password).digest('hex')
  if (json.includes(digest)) {
    return true
  }
  if (hasField(parsed, 'password') || hasField(parsed, 'totpSecret')) {
    return true
  }
  if (totpSecret !== undefined && totpSecret !== '' && json.includes(totpSecret)) {
    return true
  }
  return false
}

function tokenFromSetCookie (setCookie: string | string[] | undefined) {
  const cookies = Array.isArray(setCookie) ? setCookie : setCookie !== undefined ? [setCookie] : []
  const tokenCookie = cookies.find((cookie) => cookie.startsWith('token='))
  assert.ok(tokenCookie)
  return decodeURIComponent(tokenCookie.slice('token='.length).split(';')[0])
}

void describe('session tokens omit password hashes', () => {
  void it('password login token payload does not contain the unsalted password hash', async () => {
    const email = `login-token-${crypto.randomBytes(8).toString('hex')}@example.test`
    const password = `placeholder-${crypto.randomBytes(16).toString('hex')}`
    await register(app, { email, password })

    const res = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })

    assert.equal(res.status, 200)
    assert.equal(sessionTokenExposesCredentials(res.body.authentication.token, password), false)
  })

  void it('two-factor verify token payload does not contain the unsalted password hash or authenticator secret', async () => {
    const email = `login-token-2fa-${crypto.randomBytes(8).toString('hex')}@example.test`
    const password = `placeholder-${crypto.randomBytes(16).toString('hex')}`
    await register(app, { email, password })

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })
    assert.equal(loginRes.status, 200)
    const loginToken = loginRes.body.authentication.token

    const statusRes = await request(app)
      .get('/rest/2fa/status')
      .set({ Authorization: 'Bearer ' + loginToken, 'content-type': 'application/json' })
    assert.equal(statusRes.status, 200)
    const totpSecret = statusRes.body.secret
    assert.equal(typeof totpSecret, 'string')

    const setupRes = await request(app)
      .post('/rest/2fa/setup')
      .set({ Authorization: 'Bearer ' + loginToken, 'content-type': 'application/json' })
      .send({
        password,
        setupToken: statusRes.body.setupToken,
        initialToken: generateSync({ secret: totpSecret })
      })
    assert.equal(setupRes.status, 200)

    const secondLogin = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })
    assert.equal(secondLogin.status, 401)
    assert.equal(secondLogin.body.status, 'totp_token_required')

    const verifyRes = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: secondLogin.body.data.tmpToken,
        totpToken: generateSync({ secret: totpSecret })
      })
    assert.equal(verifyRes.status, 200)
    assert.equal(sessionTokenExposesCredentials(verifyRes.body.authentication.token, password, totpSecret), false)
  })

  void it('profile update token payload does not contain the unsalted password hash', async () => {
    const email = `login-token-profile-${crypto.randomBytes(8).toString('hex')}@example.test`
    const password = `placeholder-${crypto.randomBytes(16).toString('hex')}`
    await register(app, { email, password })

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })
    assert.equal(loginRes.status, 200)

    const profileRes = await request(app)
      .post('/profile')
      .set('Cookie', `token=${loginRes.body.authentication.token}`)
      .type('form')
      .send({ username: 'renamed-customer' })

    assert.equal(profileRes.status, 302)
    const updatedToken = tokenFromSetCookie(profileRes.headers['set-cookie'])
    assert.equal(sessionTokenExposesCredentials(updatedToken, password), false)
  })

  void it('deluxe upgrade token payload does not contain the unsalted password hash', async () => {
    const email = `login-token-deluxe-${crypto.randomBytes(8).toString('hex')}@example.test`
    const password = `placeholder-${crypto.randomBytes(16).toString('hex')}`
    await register(app, { email, password })

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })
    assert.equal(loginRes.status, 200)

    const deluxeRes = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + loginRes.body.authentication.token, 'content-type': 'application/json' })
      .send({ paymentMode: 'invoice' })

    assert.equal(deluxeRes.status, 200)
    assert.equal(sessionTokenExposesCredentials(deluxeRes.body.data.token, password), false)
  })
})
