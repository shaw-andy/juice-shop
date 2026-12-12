/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { UserModel } from '../../models/user'
import { SecurityAnswerModel } from '../../models/securityAnswer'
import { SecurityQuestionModel } from '../../models/securityQuestion'
import * as security from '../../lib/insecurity'

const initialPassword = 'placeholder-password'
const updatedPassword = 'placeholder-new-password'
const totpSecret = 'placeholder-totp-secret'
const deluxeToken = 'placeholder-deluxe-token'
const securityAnswer = 'placeholder-security-answer'
const savedAddress = '203.0.113.10'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function collectKeys (value: unknown, keys: Set<string>) {
  if (Array.isArray(value)) {
    for (const item of value) collectKeys(item, keys)
    return
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value)) {
      keys.add(key)
      collectKeys(child, keys)
    }
  }
}

function assertResponseOmitsAccountSecrets (body: unknown, secretValues: string[]) {
  const keys = new Set<string>()
  collectKeys(body, keys)
  for (const key of ['password', 'totpSecret', 'deluxeToken']) {
    assert.equal(keys.has(key), false, `response includes ${key}`)
  }
  const text = JSON.stringify(body)
  for (const value of secretValues) {
    assert.equal(value.length > 0 && text.includes(value), false, 'response includes an account secret value')
  }
}

function tokenPayloadText (token: string) {
  const segment = token.split('.')[1]
  assert.equal(typeof segment, 'string')
  return Buffer.from(segment, 'base64url').toString('utf8')
}

async function openAccount (email: string) {
  const registered = await register(app, { email, password: initialPassword })
  const userId = registered.body.data.id as number
  const { token } = await login(app, { email, password: initialPassword })
  const user = await UserModel.findByPk(userId)
  assert.ok(user)
  await user.update({
    password: updatedPassword,
    totpSecret,
    deluxeToken
  })
  return { userId, token }
}

void describe('account row disclosure', () => {
  void it('GET /rest/saveLoginIp does not return the current password hash, authenticator secret, or deluxe token', async () => {
    const email = 'save-login-ip@example.test'
    const { userId, token } = await openAccount(email)
    const payload = tokenPayloadText(token)
    assert.equal(payload.includes(totpSecret), false, 'session token already contains the post-login authenticator secret')
    assert.equal(payload.includes(security.hash(updatedPassword)), false, 'session token already contains the post-login password hash')

    const res = await request(app)
      .get('/rest/saveLoginIp')
      .set({
        Authorization: 'Bearer ' + token,
        'true-client-ip': savedAddress
      })

    assert.equal(res.status, 200)
    assertResponseOmitsAccountSecrets(res.body, [
      initialPassword,
      updatedPassword,
      security.hash(initialPassword),
      security.hash(updatedPassword),
      totpSecret,
      deluxeToken
    ])

    const stored = await UserModel.findByPk(userId)
    assert.equal(stored?.lastLoginIp, savedAddress)
    assert.equal(stored?.totpSecret, totpSecret)
    assert.equal(stored?.password, security.hash(updatedPassword))
  })

  void it('GET /rest/saveLoginIp without a bearer token does not return an account row', async () => {
    const res = await request(app).get('/rest/saveLoginIp')

    assert.equal(res.status, 401)
    assertResponseOmitsAccountSecrets(res.body, [
      security.hash(initialPassword),
      security.hash(updatedPassword),
      totpSecret,
      deluxeToken
    ])
  })

  void it('GET /rest/user/change-password does not return the current password hash, authenticator secret, or deluxe token', async () => {
    const email = 'change-password-row@example.test'
    const { token } = await openAccount(email)
    const nextPassword = 'placeholder-changed-password'

    const res = await request(app)
      .get('/rest/user/change-password')
      .query({ current: initialPassword, new: nextPassword, repeat: nextPassword })
      .set({ Authorization: 'Bearer ' + token })

    assert.equal(res.status, 200)
    assertResponseOmitsAccountSecrets(res.body, [
      initialPassword,
      updatedPassword,
      nextPassword,
      security.hash(initialPassword),
      security.hash(updatedPassword),
      security.hash(nextPassword),
      totpSecret,
      deluxeToken
    ])
  })

  void it('POST /rest/user/reset-password does not return the current password hash, authenticator secret, or deluxe token', async () => {
    const email = 'reset-password-row@example.test'
    const { userId } = await openAccount(email)
    const question = await SecurityQuestionModel.findOne()
    assert.ok(question)
    await SecurityAnswerModel.create({
      UserId: userId,
      SecurityQuestionId: question.id,
      answer: securityAnswer
    })
    const nextPassword = 'placeholder-reset-password'

    const res = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({
        email,
        answer: securityAnswer,
        new: nextPassword,
        repeat: nextPassword
      })

    assert.equal(res.status, 200)
    assertResponseOmitsAccountSecrets(res.body, [
      initialPassword,
      updatedPassword,
      nextPassword,
      securityAnswer,
      security.hash(initialPassword),
      security.hash(updatedPassword),
      security.hash(nextPassword),
      totpSecret,
      deluxeToken
    ])
  })
})
