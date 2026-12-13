/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { generateSync } from 'otplib'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const PASSWORD = 'placeholder-password'
const TOTP_SECRET = 'PLACEHOLDER22222PLACEHOLDER22222'
const DELUXE_TOKEN = 'placeholder-deluxe-token'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function decodePayloadSegment (token: string): string {
  const parts = token.split('.')
  if (parts.length < 2) {
    return ''
  }
  const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4)
  return Buffer.from(padded, 'base64').toString('utf8')
}

function cookieHeaders (res: Response): string[] {
  const raw = res.headers['set-cookie']
  if (raw == null) {
    return []
  }
  return Array.isArray(raw) ? raw : [raw]
}

function tokenFromCookieHeader (header: string): { value: string, scriptReadable: boolean } | undefined {
  const [pair, ...attrs] = header.split(';').map(part => part.trim())
  const eq = pair.indexOf('=')
  if (eq === -1 || pair.slice(0, eq) !== 'token') {
    return undefined
  }
  const scriptReadable = !attrs.some(attr => attr.toLowerCase() === 'httponly')
  return { value: decodeURIComponent(pair.slice(eq + 1)), scriptReadable }
}

function stringsIn (value: unknown, found: string[]) {
  if (typeof value === 'string') {
    found.push(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) stringsIn(item, found)
    return
  }
  if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) stringsIn(item, found)
  }
}

// Material a page script can read: non-HttpOnly cookies and response JSON.
function scriptReadableTokens (res: Response): string[] {
  const tokens = []
  for (const header of cookieHeaders(res)) {
    const cookie = tokenFromCookieHeader(header)
    if (cookie?.scriptReadable === true) {
      tokens.push(cookie.value)
    }
  }
  const bodyStrings: string[] = []
  stringsIn(res.body, bodyStrings)
  for (const value of bodyStrings) {
    if (value.split('.').length >= 3) {
      tokens.push(value)
    }
  }
  return tokens
}

function payloadExposes (tokens: string[], secret: string): boolean {
  return tokens.some(token => decodePayloadSegment(token).includes(secret))
}

function assertSessionHidesAccountSecrets (tokens: string[], account: { password?: string, totpSecret?: string, deluxeToken?: string }) {
  const secrets = [account.password, account.totpSecret, account.deluxeToken].filter((secret): secret is string => Boolean(secret))
  assert.ok(secrets.length > 0)
  for (const secret of secrets) {
    assert.equal(payloadExposes(tokens, secret), false)
  }
}

async function accountByEmail (email: string) {
  const account = await UserModel.findOne({ where: { email } })
  assert.ok(account)
  return account
}

void describe('session tokens issued to the browser', () => {
  void it('hides the password hash, authenticator secret, and deluxe token from a script after a profile username change', async () => {
    const email = 'profile-session@juice-sh.op'
    await register(app, { email, password: PASSWORD })
    const { token } = await login(app, { email, password: PASSWORD })
    const account = await accountByEmail(email)
    account.totpSecret = TOTP_SECRET
    account.deluxeToken = DELUXE_TOKEN
    await account.save()

    const res = await request(app)
      .post('/profile')
      .set('Cookie', `token=${token}`)
      .type('form')
      .send({ username: 'Profile Session' })
      .redirects(0)

    const updated = await accountByEmail(email)
    assert.equal(updated.username, 'Profile Session')
    assert.equal(updated.password, account.password)
    assert.equal(updated.totpSecret, TOTP_SECRET)
    assert.equal(updated.deluxeToken, DELUXE_TOKEN)
    assertSessionHidesAccountSecrets(scriptReadableTokens(res), updated)
  })

  void it('hides the password hash from a script in the login session token', async () => {
    const email = 'login-session@juice-sh.op'
    await register(app, { email, password: PASSWORD })
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email, password: PASSWORD })

    assert.equal(res.status, 200)
    const account = await accountByEmail(email)
    assert.ok(account.password)
    assert.equal(payloadExposes(scriptReadableTokens(res), account.password), false)
  })

  void it('hides the authenticator secret and password hash from a script in the token issued after a second factor', async () => {
    const email = 'totp-session@juice-sh.op'
    await register(app, { email, password: PASSWORD, totpSecret: TOTP_SECRET })
    const res = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email, password: PASSWORD })

    assert.equal(res.body.status, 'totp_token_required')
    const verifyRes = await request(app)
      .post('/rest/2fa/verify')
      .set({ 'content-type': 'application/json' })
      .send({
        tmpToken: res.body.data.tmpToken,
        totpToken: generateSync({ secret: TOTP_SECRET })
      })

    assert.equal(verifyRes.status, 200)
    const account = await accountByEmail(email)
    assert.equal(account.totpSecret, TOTP_SECRET)
    assert.ok(account.password)
    assertSessionHidesAccountSecrets(scriptReadableTokens(verifyRes), {
      password: account.password,
      totpSecret: account.totpSecret
    })
  })

  void it('hides the password hash and deluxe token from a script in the token issued by a deluxe upgrade', async () => {
    const email = 'deluxe-session@juice-sh.op'
    await register(app, { email, password: PASSWORD })
    const { token } = await login(app, { email, password: PASSWORD })
    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: `Bearer ${token}`, 'content-type': 'application/json' })
      .send({ paymentMode: 'invoice' })

    assert.equal(res.status, 200)
    const account = await accountByEmail(email)
    assert.equal(account.role, 'deluxe')
    assert.ok(account.password)
    assert.ok(account.deluxeToken)
    assertSessionHidesAccountSecrets(scriptReadableTokens(res), {
      password: account.password,
      deluxeToken: account.deluxeToken
    })
  })

  void it('does not copy a session token that still carries account secrets into a script-readable cookie when the server session map has dropped it', async () => {
    const email = 'reissued-session@juice-sh.op'
    await register(app, { email, password: PASSWORD })
    const { token } = await login(app, { email, password: PASSWORD })
    const account = await accountByEmail(email)
    account.totpSecret = TOTP_SECRET
    account.deluxeToken = DELUXE_TOKEN
    await account.save()

    const profileRes = await request(app)
      .post('/profile')
      .set('Cookie', `token=${token}`)
      .type('form')
      .send({ username: 'Reissued Session' })
      .redirects(0)

    const issued = cookieHeaders(profileRes)
      .map(tokenFromCookieHeader)
      .find(cookie => cookie !== undefined)
    assert.ok(issued)

    delete security.authenticatedUsers.tokenMap[issued.value]

    const res = await request(app)
      .get('/rest/admin/application-version')
      .set({ Authorization: `Bearer ${issued.value}` })

    assert.equal(res.status, 200)
    const updated = await accountByEmail(email)
    assertSessionHidesAccountSecrets(scriptReadableTokens(res), updated)
  })
})
