/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { generateSecret, generateSync } from 'otplib'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import * as security from '../../lib/insecurity'

const CREDENTIAL_FIELDS = ['password', 'totpSecret', 'deluxeToken'] as const
const PLACEHOLDER_PASSWORD = 'placeholder-password'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

function credentialFieldsPresent (user: unknown): string[] {
  if (user == null || typeof user !== 'object') {
    return []
  }
  return CREDENTIAL_FIELDS.filter((key) => Object.prototype.hasOwnProperty.call(user, key))
}

void describe('GET /rest/memories account records', () => {
  void it('omits password, totpSecret, and deluxeToken for every posted account, including accounts created after startup', async () => {
    const email = `photowall-${Date.now()}@example.test`
    const totpSecret = generateSecret()
    const caption = `photowall-probe-${Date.now()}`

    await register(app, { email, password: PLACEHOLDER_PASSWORD, totpSecret })
    const authentication = await login(app, { email, password: PLACEHOLDER_PASSWORD, totpSecret })

    const upgrade = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' })
      .send({ paymentMode: 'none' })
    assert.equal(upgrade.status, 200)

    const uploadDir = path.resolve('frontend/dist/frontend/assets/public/images/uploads')
    fs.mkdirSync(uploadDir, { recursive: true })
    const image = path.resolve('test/files/validProfileImage.jpg')
    const created = await request(app)
      .post('/rest/memories')
      .set('Authorization', 'Bearer ' + authentication.token)
      .attach('image', image)
      .field('caption', caption)
    assert.equal(created.status, 200)

    const summaries = []
    for (const route of ['/rest/memories', '/rest/memories/']) {
      const res = await request(app).get(route)
      assert.equal(res.status, 200)
      const memories = Array.isArray(res.body?.data) ? res.body.data : []
      const posted = memories.find((memory: { caption?: string }) => memory.caption === caption)
      const user = posted?.User
      const present = credentialFieldsPresent(user)
      let authenticatorFromResponseAccepted = false
      if (user != null && typeof user.totpSecret === 'string' && user.totpSecret !== '') {
        const loginRes = await request(app)
          .post('/rest/user/login')
          .set({ 'content-type': 'application/json' })
          .send({ email, password: PLACEHOLDER_PASSWORD })
        if (loginRes.body?.status === 'totp_token_required') {
          const totpRes = await request(app)
            .post('/rest/2fa/verify')
            .set({ 'content-type': 'application/json' })
            .send({
              tmpToken: loginRes.body.data.tmpToken,
              totpToken: generateSync({ secret: user.totpSecret })
            })
          authenticatorFromResponseAccepted = totpRes.status === 200
        }
      }
      summaries.push({
        route,
        postedMemoryListed: posted != null,
        credentialFields: present,
        memoriesExposingCredentialFields: memories.filter((memory: { User?: unknown }) => credentialFieldsPresent(memory.User).length > 0).length,
        passwordFieldIsMd5LoginHash: user != null && typeof user.password === 'string' && user.password === security.hash(PLACEHOLDER_PASSWORD),
        authenticatorFromResponseAccepted,
        deluxeTokenFieldIsMembershipToken: user != null && typeof user.deluxeToken === 'string' && user.deluxeToken !== '' && user.deluxeToken === security.deluxeToken(email)
      })
    }

    assert.deepEqual(summaries, [
      {
        route: '/rest/memories',
        postedMemoryListed: true,
        credentialFields: [],
        memoriesExposingCredentialFields: 0,
        passwordFieldIsMd5LoginHash: false,
        authenticatorFromResponseAccepted: false,
        deluxeTokenFieldIsMembershipToken: false
      },
      {
        route: '/rest/memories/',
        postedMemoryListed: true,
        credentialFields: [],
        memoriesExposingCredentialFields: 0,
        passwordFieldIsMd5LoginHash: false,
        authenticatorFromResponseAccepted: false,
        deluxeTokenFieldIsMembershipToken: false
      }
    ])
  })
})
