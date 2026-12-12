/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSync } from 'otplib'
import jwt from 'jsonwebtoken'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { UserModel } from '../../models/user'
import { SecurityAnswerModel } from '../../models/securityAnswer'
import * as security from '../../lib/insecurity'

const jsonHeader = { 'content-type': 'application/json' }

const PLACEHOLDER_AUTHENTICATOR_SECRET = 'PLACEHOLDERAUTHENTICATORSECRETAA'
const PLACEHOLDER_OTHER_AUTHENTICATOR_SECRET = 'PLACEHOLDEROTHERAUTHENTICATORAAAA'
const PLACEHOLDER_DELUXE_TOKEN = 'placeholder-deluxe-token'
const PLACEHOLDER_ORIGINAL_PASSWORD = 'placeholder-original-password'
const PLACEHOLDER_RESET_PASSWORD = 'placeholder-reset-password'
const PLACEHOLDER_SECURITY_ANSWER = 'placeholder-security-answer'
const PLACEHOLDER_OTHER_SECURITY_ANSWER = 'placeholder-other-security-answer'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function collectStrings (value: unknown, found: string[] = []): string[] {
  if (typeof value === 'string') {
    found.push(value)
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, found)
  } else if (value !== null && typeof value === 'object') {
    for (const item of Object.values(value)) collectStrings(item, found)
  }
  return found
}

function assertSerializedOmits (serialized: string, secrets: string[]) {
  for (const secret of secrets) {
    assert.equal(serialized.includes(secret), false, 'serialized user included a secret column value')
  }
}

function tokenPayloadText (token: string) {
  return JSON.stringify(jwt.decode(token))
}

async function createAccount (options: {
  email: string
  password: string
  answer: string
  totpSecret: string
  deluxeToken: string
  role?: string
}) {
  const user = await UserModel.create({
    email: options.email,
    password: options.password,
    role: options.role ?? 'admin',
    totpSecret: options.totpSecret,
    deluxeToken: options.deluxeToken
  })
  await SecurityAnswerModel.create({
    UserId: user.id,
    SecurityQuestionId: 1,
    answer: options.answer
  })
  return user
}

async function authenticatorCodeFrom (secret: string) {
  try {
    return generateSync({ secret })
  } catch {
    return undefined
  }
}

void describe('password reset authenticator disclosure', () => {
  void it('POST /rest/user/reset-password does not disclose secrets or let the caller finish two-factor login', async () => {
    const email = 'reset-disclosure-admin@example.test'
    const bystanderEmail = 'reset-disclosure-bystander@example.test'
    const victim = await createAccount({
      email,
      password: PLACEHOLDER_ORIGINAL_PASSWORD,
      answer: PLACEHOLDER_SECURITY_ANSWER,
      totpSecret: PLACEHOLDER_AUTHENTICATOR_SECRET,
      deluxeToken: PLACEHOLDER_DELUXE_TOKEN,
      role: 'admin'
    })
    const bystander = await createAccount({
      email: bystanderEmail,
      password: PLACEHOLDER_ORIGINAL_PASSWORD,
      answer: PLACEHOLDER_OTHER_SECURITY_ANSWER,
      totpSecret: PLACEHOLDER_OTHER_AUTHENTICATOR_SECRET,
      deluxeToken: 'placeholder-other-deluxe-token',
      role: 'customer'
    })

    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email,
        answer: PLACEHOLDER_SECURITY_ANSWER,
        new: PLACEHOLDER_RESET_PASSWORD,
        repeat: PLACEHOLDER_RESET_PASSWORD
      })

    assert.equal(resetRes.status, 200)
    const resetBody = JSON.stringify(resetRes.body)
    assertSerializedOmits(resetBody, [
      PLACEHOLDER_AUTHENTICATOR_SECRET,
      PLACEHOLDER_OTHER_AUTHENTICATOR_SECRET,
      PLACEHOLDER_DELUXE_TOKEN,
      'placeholder-other-deluxe-token',
      security.hash(PLACEHOLDER_RESET_PASSWORD),
      security.hash(PLACEHOLDER_ORIGINAL_PASSWORD)
    ])
    assert.equal(resetRes.body?.user?.totpSecret, undefined)
    assert.equal(resetRes.body?.user?.password, undefined)
    assert.equal(resetRes.body?.user?.deluxeToken, undefined)

    const updatedVictim = await UserModel.findByPk(victim.id)
    const updatedBystander = await UserModel.findByPk(bystander.id)
    assert.equal(updatedVictim?.password, security.hash(PLACEHOLDER_RESET_PASSWORD))
    assert.equal(updatedBystander?.password, security.hash(PLACEHOLDER_ORIGINAL_PASSWORD))
    assert.equal(updatedBystander?.id, bystander.id)

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: PLACEHOLDER_RESET_PASSWORD })

    const passwordAccepted = loginRes.status === 200 || loginRes.body?.status === 'totp_token_required'
    assert.equal(passwordAccepted, true)

    if (loginRes.body?.status === 'totp_token_required') {
      const tmpToken = loginRes.body.data.tmpToken as string
      for (const candidate of collectStrings(resetRes.body)) {
        const code = await authenticatorCodeFrom(candidate)
        if (code === undefined) continue
        const verifyRes = await request(app)
          .post('/rest/2fa/verify')
          .set(jsonHeader)
          .send({ tmpToken, totpToken: code })
        assert.notEqual(verifyRes.status, 200)
        assert.equal(verifyRes.body?.authentication, undefined)
      }

      const enrolledCode = generateSync({ secret: PLACEHOLDER_AUTHENTICATOR_SECRET })
      const enrolledVerify = await request(app)
        .post('/rest/2fa/verify')
        .set(jsonHeader)
        .send({ tmpToken, totpToken: enrolledCode })
      assert.notEqual(enrolledVerify.status, 200)
      assert.equal(enrolledVerify.body?.authentication, undefined)
    } else {
      const token = loginRes.body?.authentication?.token as string
      assert.ok(token)
      assertSerializedOmits(tokenPayloadText(token), [
        PLACEHOLDER_AUTHENTICATOR_SECRET,
        PLACEHOLDER_DELUXE_TOKEN,
        security.hash(PLACEHOLDER_RESET_PASSWORD)
      ])
    }
  })

  void it('GET /rest/user/change-password does not return the user secret columns', async () => {
    const email = 'change-password-disclosure@example.test'
    const password = 'placeholder-change-password'
    const totpSecret = 'PLACEHOLDERCHANGEAUTHENTICATORAA'
    await createAccount({
      email,
      password,
      answer: 'placeholder-change-answer',
      totpSecret,
      deluxeToken: 'placeholder-change-deluxe-token'
    })
    const { token } = await login(app, { email, password, totpSecret })

    const res = await request(app)
      .get('/rest/user/change-password')
      .query({
        current: password,
        new: 'placeholder-changed-password',
        repeat: 'placeholder-changed-password'
      })
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 200)
    assertSerializedOmits(JSON.stringify(res.body), [
      totpSecret,
      'placeholder-change-deluxe-token',
      security.hash('placeholder-changed-password'),
      security.hash(password)
    ])
    assert.equal(res.body?.user?.totpSecret, undefined)
    assert.equal(res.body?.user?.password, undefined)
    assert.equal(res.body?.user?.deluxeToken, undefined)
  })

  void it('GET /rest/saveLoginIp does not return the user secret columns', async () => {
    const email = 'save-login-ip-disclosure@example.test'
    const password = 'placeholder-ip-password'
    const totpSecret = 'PLACEHOLDERIPAUTHENTICATORSECRET'
    await createAccount({
      email,
      password,
      answer: 'placeholder-ip-answer',
      totpSecret,
      deluxeToken: 'placeholder-ip-deluxe-token'
    })
    const { token } = await login(app, { email, password, totpSecret })

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set({ Authorization: 'Bearer ' + token, 'True-Client-IP': '203.0.113.5' })

    assert.equal(res.status, 200)
    assertSerializedOmits(JSON.stringify(res.body), [
      totpSecret,
      'placeholder-ip-deluxe-token',
      security.hash(password)
    ])
    assert.equal(res.body?.totpSecret, undefined)
    assert.equal(res.body?.password, undefined)
    assert.equal(res.body?.deluxeToken, undefined)
  })

  void it('login and two-factor tokens do not carry secret user columns', async () => {
    const email = 'token-disclosure@example.test'
    const password = 'placeholder-token-password'
    const totpSecret = 'PLACEHOLDERTOKENAUTHENTICATORAAA'
    const deluxeToken = 'placeholder-token-deluxe-token'
    await createAccount({
      email,
      password,
      answer: 'placeholder-token-answer',
      totpSecret,
      deluxeToken
    })

    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password })
    assert.equal(loginRes.body?.status, 'totp_token_required')

    const code = generateSync({ secret: totpSecret })
    const verifyRes = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: loginRes.body.data.tmpToken,
        totpToken: code
      })
    assert.equal(verifyRes.status, 200)
    assertSerializedOmits(tokenPayloadText(verifyRes.body.authentication.token), [
      totpSecret,
      deluxeToken,
      security.hash(password)
    ])
  })

  void it('profile update and deluxe upgrade tokens do not carry secret user columns', async () => {
    const email = 'profile-disclosure@example.test'
    const password = 'placeholder-profile-password'
    const totpSecret = 'PLACEHOLDERPROFILEAUTHENTICATORA'
    const deluxeToken = 'placeholder-profile-deluxe-token'
    await createAccount({
      email,
      password,
      answer: 'placeholder-profile-answer',
      totpSecret,
      deluxeToken,
      role: 'customer'
    })
    const { token } = await login(app, { email, password, totpSecret })

    const profileRes = await request(app)
      .post('/profile')
      .set({ Cookie: 'token=' + token, 'content-type': 'application/x-www-form-urlencoded' })
      .send('username=placeholder-name')
    assert.ok(profileRes.status === 302 || profileRes.status === 200)
    const setCookie = profileRes.headers['set-cookie']
    const cookieList = Array.isArray(setCookie) ? setCookie : (setCookie ? [setCookie] : [])
    const tokenCookie = cookieList.find((entry) => entry.startsWith('token='))
    assert.ok(tokenCookie)
    const profileToken = decodeURIComponent(tokenCookie.split(';')[0].slice('token='.length))
    assertSerializedOmits(tokenPayloadText(profileToken), [
      totpSecret,
      deluxeToken,
      security.hash(password)
    ])

    const upgradeRes = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ paymentMode: 'none' })
    assert.equal(upgradeRes.status, 200)
    assertSerializedOmits(tokenPayloadText(upgradeRes.body.data.token), [
      totpSecret,
      security.hash(password)
    ])
  })

  void it('user list serializations omit authenticator secrets, password hashes, and deluxe tokens', async () => {
    const email = 'list-disclosure@example.test'
    const password = 'placeholder-list-password'
    const totpSecret = 'PLACEHOLDERLISTAUTHENTICATORSECR'
    const deluxeToken = 'placeholder-list-deluxe-token'
    await createAccount({
      email,
      password,
      answer: 'placeholder-list-answer',
      totpSecret,
      deluxeToken,
      role: 'deluxe'
    })
    const { token } = await login(app, { email, password, totpSecret })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const apiUsers = await request(app).get('/api/Users').set(authHeader)
    assert.equal(apiUsers.status, 200)
    const listed = JSON.stringify(apiUsers.body)
    assertSerializedOmits(listed, [totpSecret, deluxeToken, security.hash(password)])
    for (const user of apiUsers.body.data) {
      assert.equal(user.password, undefined)
      assert.equal(user.totpSecret, undefined)
      assert.ok(user.deluxeToken == null || user.deluxeToken === '')
    }

    const oneUser = await request(app).get('/api/Users/' + (apiUsers.body.data[0].id as number)).set(authHeader)
    assert.equal(oneUser.status, 200)
    assertSerializedOmits(JSON.stringify(oneUser.body), [totpSecret, deluxeToken, security.hash(password)])
    assert.equal(oneUser.body.data.password, undefined)
    assert.equal(oneUser.body.data.totpSecret, undefined)
    assert.ok(oneUser.body.data.deluxeToken == null || oneUser.body.data.deluxeToken === '')

    const details = await request(app).get('/rest/user/authentication-details').set(authHeader)
    assert.equal(details.status, 200)
    assertSerializedOmits(JSON.stringify(details.body), [totpSecret, deluxeToken, security.hash(password)])
  })
})
