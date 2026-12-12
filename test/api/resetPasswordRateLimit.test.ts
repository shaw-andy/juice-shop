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
import { login } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }
const budget = 100

const placeholderEmail = 'reset-budget-probe@example.test'
const placeholderPassword = 'placeholder-password'
const placeholderAnswer = 'placeholder-answer'
const placeholderNewPassword = 'placeholder-new-password'

let app: Express

function forwardedFor (n: number): string {
  return `203.0.113.${(n % 250) + 1}`
}

async function postWithForwardedAddress (path: string, n: number, body: Record<string, unknown>) {
  return await request(app)
    .post(path)
    .set({
      ...jsonHeader,
      'X-Forwarded-For': forwardedFor(n)
    })
    .send(body)
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('client-chosen address must not mint a new rate-limit budget', { concurrency: 1 }, () => {
  void it('password reset stays inside one 100-guess budget and does not store a new password', async () => {
    const userRes = await request(app)
      .post('/api/Users')
      .set(jsonHeader)
      .send({
        email: placeholderEmail,
        password: placeholderPassword,
        passwordRepeat: placeholderPassword
      })
    assert.equal(userRes.status, 201)
    const userId = userRes.body.id ?? userRes.body.data?.id
    assert.equal(typeof userId, 'number')

    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + security.authorize() })
      .send({
        UserId: userId,
        SecurityQuestionId: 1,
        answer: placeholderAnswer
      })
    assert.equal(answerRes.status, 201)

    const wrongBody = {
      email: placeholderEmail,
      answer: 'placeholder-wrong-answer',
      new: placeholderNewPassword,
      repeat: placeholderNewPassword
    }
    for (let n = 0; n < budget; n++) {
      const res = await postWithForwardedAddress('/rest/user/reset-password', n, wrongBody)
      assert.notEqual(res.status, 429, `guess ${n + 1} was limited before the shared budget was spent`)
    }

    const resetRes = await postWithForwardedAddress('/rest/user/reset-password', budget, {
      email: placeholderEmail,
      answer: placeholderAnswer,
      new: placeholderNewPassword,
      repeat: placeholderNewPassword
    })
    assert.equal(resetRes.status, 429)

    const session = await login(app, { email: placeholderEmail, password: placeholderPassword })
    assert.equal(typeof session.token, 'string')
  }, { timeout: 120000 })

  void it('2fa verify stays inside one 100-request budget', async () => {
    await exhaustBudget('/rest/2fa/verify', { tmpToken: 'placeholder-token', totpToken: '000000' })
  }, { timeout: 120000 })

  void it('2fa setup stays inside one 100-request budget', async () => {
    await exhaustBudget('/rest/2fa/setup', {
      password: 'placeholder-wrong-password',
      setupToken: 'placeholder-token',
      initialToken: '000000'
    })
  }, { timeout: 120000 })

  void it('2fa disable stays inside one 100-request budget', async () => {
    await exhaustBudget('/rest/2fa/disable', { password: 'placeholder-wrong-password' })
  }, { timeout: 120000 })
})

async function exhaustBudget (path: string, body: Record<string, unknown>) {
  for (let n = 0; n < budget; n++) {
    const res = await postWithForwardedAddress(path, n, body)
    assert.notEqual(res.status, 429, `${path} request ${n + 1} was limited before the shared budget was spent`)
  }
  const blocked = await postWithForwardedAddress(path, budget, body)
  assert.equal(blocked.status, 429, `${path} accepted request ${budget + 1} from a new forwarding address`)
}
