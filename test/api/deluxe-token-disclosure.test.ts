/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express, Request } from 'express'
import config from 'config'
import { generateSecret } from 'otplib'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function plaintextJwtPayload (token: string): unknown {
  const parts = token.split('.')
  assert.equal(parts.length, 3)
  const json = Buffer.from(parts[1], 'base64url').toString('utf8')
  return JSON.parse(json)
}

function payloadContains (node: unknown, secret: string): boolean {
  if (secret.length === 0) {
    return false
  }
  if (typeof node === 'string') {
    return node === secret
  }
  if (Array.isArray(node)) {
    return node.some((item) => payloadContains(item, secret))
  }
  if (node !== null && typeof node === 'object') {
    return Object.values(node).some((value) => payloadContains(value, secret))
  }
  return false
}

void describe('deluxe membership session token', () => {
  void it('does not put the password verifier or authenticator secret in the signed session token', async () => {
    const password = 'placeholder-password'
    const totpSecret = generateSecret()
    const email = `deluxe-token-${Date.now()}@${config.get<string>('application.domain')}`

    await register(app, { email, password, totpSecret })
    const { token: loginToken } = await login(app, { email, password, totpSecret })

    const upgrade = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + loginToken, 'content-type': 'application/json' })
      .send({ paymentMode: 'none' })

    assert.equal(upgrade.status, 200)
    assert.equal(upgrade.body.status, 'success')
    const deluxeToken: string = upgrade.body.data.token
    assert.equal(typeof deluxeToken, 'string')
    assert.notEqual(deluxeToken, loginToken)

    assert.equal(
      security.isDeluxe({ headers: { authorization: 'Bearer ' + deluxeToken } } as Request),
      true
    )

    const account = await UserModel.findOne({ where: { email } })
    assert.ok(account)
    assert.equal(account.password, security.hash(password))
    assert.equal(account.totpSecret, totpSecret)

    const again = await login(app, { email, password, totpSecret })
    assert.equal(typeof again.token, 'string')
    assert.ok(again.token.length > 0)

    const payload = plaintextJwtPayload(deluxeToken)
    assert.equal(payloadContains(payload, account.password), false)
    assert.equal(payloadContains(payload, account.totpSecret), false)
  })
})
