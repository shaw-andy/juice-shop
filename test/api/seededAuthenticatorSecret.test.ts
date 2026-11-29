/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import { generateSync } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { loadStaticUserData, type StaticUser } from '../../data/staticData'
import { UserModel } from '../../models/user'
import { BasketModel } from '../../models/basket'
import * as security from '../../lib/insecurity'

const jsonHeader = { 'content-type': 'application/json' }

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function seededEmail (user: StaticUser) {
  const domain = config.get<string>('application.domain')
  return user.customDomain ? user.email : `${user.email}@${domain}`
}

function sessionRole (token: string) {
  const decoded = security.decode(token) as { data?: { role?: string, email?: string } } | null
  if (decoded == null || typeof decoded === 'string') {
    return { role: undefined, email: undefined }
  }
  return {
    role: decoded.data?.role,
    email: decoded.data?.email
  }
}

void describe('shipped authenticator secrets', () => {
  void it('does not complete two-factor login for a seeded administrator', async () => {
    const seededUsers = await loadStaticUserData()
    const rows = await UserModel.findAll()
    let secondFactorAccepted = false
    let administratorSessionIssued = false
    let sessionBoundToSeededUser = false
    let administrationRouteAccepted = false
    let accountingRouteAccepted = false
    let basketCreatedBeforeRefusal = false
    let storedSecretSkippedSecondFactor = false

    for (const seeded of seededUsers) {
      const email = seededEmail(seeded)
      const row = rows.find((candidate) => candidate.email === email)
      const shippedSecret = seeded.totpSecret ?? ''
      const storedSecret = row?.totpSecret ?? ''
      const secrets = [...new Set([shippedSecret, storedSecret].filter((secret) => secret !== ''))]
      if (secrets.length === 0 || row == null) {
        continue
      }

      const basketsBefore = await BasketModel.count({ where: { UserId: row.id } })
      const loginRes = await request(app)
        .post('/rest/user/login')
        .set(jsonHeader)
        .send({ email, password: seeded.password })

      if (loginRes.body?.status !== 'totp_token_required') {
        if (loginRes.body?.authentication?.token) {
          storedSecretSkippedSecondFactor = true
        }
        continue
      }

      for (const secret of secrets) {
        const verifyRes = await request(app)
          .post('/rest/2fa/verify')
          .set(jsonHeader)
          .send({
            tmpToken: loginRes.body.data.tmpToken,
            totpToken: generateSync({ secret })
          })

        const token = verifyRes.body?.authentication?.token
        if (typeof token !== 'string') {
          const basketsAfter = await BasketModel.count({ where: { UserId: row.id } })
          if (basketsAfter !== basketsBefore) {
            basketCreatedBeforeRefusal = true
          }
          continue
        }

        secondFactorAccepted = true
        const session = sessionRole(token)
        if (session.role === security.roles.admin || session.role === security.roles.accounting) {
          administratorSessionIssued = true
        }
        if (session.email === email && session.role === seeded.role) {
          sessionBoundToSeededUser = true
        }

        const whoamiRes = await request(app)
          .get('/rest/user/whoami')
          .set('Cookie', `token=${token}`)
        if (whoamiRes.body?.user?.email === email) {
          sessionBoundToSeededUser = true
        }

        const administrationRes = await request(app)
          .get('/rest/user/authentication-details')
          .set('Authorization', `Bearer ${token}`)
        if (administrationRes.status === 200) {
          administrationRouteAccepted = true
        }

        const accountingRes = await request(app)
          .get('/rest/order-history/orders')
          .set('Authorization', `Bearer ${token}`)
        if (accountingRes.status === 200) {
          accountingRouteAccepted = true
        }
      }
    }

    assert.equal(secondFactorAccepted, false, 'a code from a shipped authenticator secret must not complete two-factor login')
    assert.equal(administratorSessionIssued, false, 'that login must not issue an administrator or accounting session')
    assert.equal(sessionBoundToSeededUser, false, 'that session must not be bound to the seeded user')
    assert.equal(administrationRouteAccepted, false, 'that session must not be accepted by the administration user list')
    assert.equal(accountingRouteAccepted, false, 'that session must not be accepted by the accounting order list')
    assert.equal(basketCreatedBeforeRefusal, false, 'two-factor refusal must not create a basket first')
    assert.equal(storedSecretSkippedSecondFactor, false, 'a stored authenticator secret must not fall through to a password-only session')

    for (const seeded of seededUsers) {
      assert.ok((seeded.totpSecret ?? '') === '', `user seed record ${seeded.key} must not include an authenticator secret`)
    }
    for (const row of rows) {
      assert.ok((row.totpSecret ?? '') === '', 'startup must not store an authenticator secret on a user')
    }
  })
})
