/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomBytes } from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSync } from 'otplib'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function enrollTotp (label: string) {
  const email = `totp-replay-${label}-${randomBytes(8).toString('hex')}@example.test`
  await register(app, { email, password: placeholderPassword })
  const { token } = await login(app, { email, password: placeholderPassword })

  const statusRes = await request(app)
    .get('/rest/2fa/status')
    .set({ Authorization: 'Bearer ' + token, ...jsonHeader })
  assert.equal(statusRes.status, 200)
  assert.equal(statusRes.body.setup, false)

  const secret = statusRes.body.secret as string
  const setupRes = await request(app)
    .post('/rest/2fa/setup')
    .set({ Authorization: 'Bearer ' + token, ...jsonHeader })
    .send({
      password: placeholderPassword,
      setupToken: statusRes.body.setupToken,
      initialToken: generateSync({ secret })
    })
  assert.equal(setupRes.status, 200)

  return {
    email,
    currentCode: () => generateSync({ secret })
  }
}

async function interimToken (email: string) {
  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password: placeholderPassword })

  assert.equal(loginRes.status, 401)
  assert.equal(loginRes.body.status, 'totp_token_required')
  assert.equal(typeof loginRes.body.data.tmpToken, 'string')
  return loginRes.body.data.tmpToken as string
}

function postVerify (tmpToken: string, totpToken: string) {
  return request(app)
    .post('/rest/2fa/verify')
    .set(jsonHeader)
    .send({ tmpToken, totpToken })
}

function sessionToken (res: Response) {
  const token = res.body?.authentication?.token
  return typeof token === 'string' ? token : undefined
}

async function profileShowsAccount (token: string | undefined, email: string) {
  if (token == null || token === '') {
    return false
  }
  const res = await request(app)
    .get('/profile')
    .set('Cookie', `token=${token}`)
  return res.status === 200 && res.text.includes(`value="${email}"`)
}

void describe('POST /rest/2fa/verify authenticator replay', () => {
  void it('opens a customer session for one authenticator submission and not for a replay of that submission', async () => {
    const account = await enrollTotp('once')
    const tmpToken = await interimToken(account.email)
    const totpToken = account.currentCode()

    const first = await postVerify(tmpToken, totpToken)
    assert.equal(first.status, 200)
    assert.equal(await profileShowsAccount(sessionToken(first), account.email), true)

    // Still inside the verifier's acceptance window around the current time step.
    await new Promise((resolve) => setTimeout(resolve, 1200))
    const replay = await postVerify(tmpToken, totpToken)
    assert.equal(await profileShowsAccount(sessionToken(replay), account.email), false)
    assert.equal(await profileShowsAccount(sessionToken(first), account.email), true)
  })
})
