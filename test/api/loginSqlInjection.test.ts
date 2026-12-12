/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import { BasketModel } from '../../models/basket'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function loginWithCommentedPassword (localPart: string) {
  const domain = config.get<string>('application.domain')
  const tokensBefore = Object.keys(security.authenticatedUsers.tokenMap).length
  const basketsBefore = await BasketModel.count()
  const res = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({
      email: `${localPart}@${domain}'--`,
      password: 'placeholder-not-a-stored-secret'
    })

  const token = res.body?.authentication?.token
  const matchedAccount = typeof res.body?.authentication?.umail === 'string'
    ? res.body.authentication.umail
    : null
  let authorizedRouteStatus: number | null = null
  if (typeof token === 'string') {
    const authorized = await request(app)
      .get('/rest/user/authentication-details')
      .set({ Authorization: 'Bearer ' + token })
    authorizedRouteStatus = authorized.status
  }

  return {
    loginStatus: res.status,
    issuedToken: typeof token === 'string',
    matchedAccount,
    authorizedRouteStatus,
    storedSessions: Object.keys(security.authenticatedUsers.tokenMap).length - tokensBefore,
    basketsCreated: (await BasketModel.count()) - basketsBefore
  }
}

void describe('POST /rest/user/login SQL concatenation', () => {
  void it('does not authenticate the seeded administrator when the email closes the quote and comments out the password comparison', async () => {
    const outcome = await loginWithCommentedPassword('admin')
    assert.deepEqual(outcome, {
      loginStatus: 401,
      issuedToken: false,
      matchedAccount: null,
      authorizedRouteStatus: null,
      storedSessions: 0,
      basketsCreated: 0
    })
  })

  void it('does not authenticate a soft-deleted user when the email closes the quote and comments out the password and deletedAt checks', async () => {
    const outcome = await loginWithCommentedPassword('chris.pike')
    assert.deepEqual(outcome, {
      loginStatus: 401,
      issuedToken: false,
      matchedAccount: null,
      authorizedRouteStatus: null,
      storedSessions: 0,
      basketsCreated: 0
    })
  })
})
