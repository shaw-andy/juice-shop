/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import config from 'config'
import jwt from 'jsonwebtoken'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { UserModel } from '../../models/user'
import { AddressModel } from '../../models/address'
import { BasketModel } from '../../models/basket'
import { ordersCollection } from '../../data/mongodb'

const PUBLISHED_KEY_COMMIT = '1618a611b173b4bf114028e6e02549950606e29d'
const VICTIM_EMAIL = 'registered-victim@example.test'
const VICTIM_PASSWORD = 'placeholder-password'
const VICTIM_STREET = 'Victim Lane 42'

let app: Express
let victimId: number
let adminEmail: string
let adminOrderIds: string[]
let basketId: number

function signingKeyFromSource (source: string): string | undefined {
  const match = /const privateKey = '([^']*)'/.exec(source)
  if (!match) {
    return undefined
  }
  return match[1].replace(/\\r\\n/g, '\r\n').replace(/\\n/g, '\n').replace(/\\r/g, '\r')
}

function publishedSigningKeys (): string[] {
  const sources: string[] = []
  const helperPath = path.resolve('lib/insecurity.ts')
  if (fs.existsSync(helperPath)) {
    sources.push(fs.readFileSync(helperPath, 'utf8'))
  }
  try {
    sources.push(execFileSync('git', ['show', `${PUBLISHED_KEY_COMMIT}:lib/insecurity.ts`], { encoding: 'utf8' }))
  } catch {
    // The published helper is still required when the working tree no longer contains it.
  }
  const keys: string[] = []
  for (const source of sources) {
    const key = signingKeyFromSource(source)
    if (key && !keys.includes(key)) {
      keys.push(key)
    }
  }
  if (keys.length === 0) {
    throw new Error('Published session signing key could not be loaded from lib/insecurity.ts')
  }
  return keys
}

function forgedSession (user: { id: number, email: string, role: string }, signingKey: string): string {
  return jwt.sign({ data: { id: user.id, email: user.email, role: user.role } }, signingKey, { algorithm: 'RS256' })
}

before(async () => {
  const result = await createTestApp()
  app = result.app

  const registered = await request(app)
    .post('/api/Users')
    .set('content-type', 'application/json')
    .send({
      email: VICTIM_EMAIL,
      password: VICTIM_PASSWORD,
      passwordRepeat: VICTIM_PASSWORD
    })
  assert.equal(registered.status, 201)
  victimId = registered.body.data.id

  await AddressModel.create({
    UserId: victimId,
    fullName: 'Registered Victim',
    mobileNum: 5550100,
    zipCode: '12345',
    streetAddress: VICTIM_STREET,
    city: 'Testville',
    state: 'Test',
    country: 'Testland'
  })

  // Login is the production issuer of session tokens. The requests below never reuse it.
  await login(app, { email: VICTIM_EMAIL, password: VICTIM_PASSWORD })

  adminEmail = 'admin@' + config.get<string>('application.domain')
  const admin = await UserModel.findOne({ where: { email: adminEmail } })
  assert.ok(admin)
  const maskedAdminEmail = adminEmail.replace(/[aeiou]/gi, '*')
  const orders = await ordersCollection.find({})
  adminOrderIds = orders.filter((order: { email?: string, orderId?: string }) => order.email === maskedAdminEmail).map((order: { orderId: string }) => order.orderId)
  assert.ok(adminOrderIds.length > 0)

  const basket = await BasketModel.findOne({ where: { UserId: admin.id } })
  assert.ok(basket)
  basketId = basket.id
}, { timeout: 60000 })

void describe('session forged from the published signing key', () => {
  void it('does not adopt a published-key token as a registered account session', async () => {
    for (const signingKey of publishedSigningKeys()) {
      const token = forgedSession({ id: victimId, email: VICTIM_EMAIL, role: 'admin' }, signingKey)

      const profile = await request(app)
        .get('/profile')
        .set('Cookie', `token=${token}`)
        .set('Authorization', `Bearer ${token}`)
      assert.equal(profile.text.includes(VICTIM_EMAIL), false)

      const whoami = await request(app)
        .get('/rest/user/whoami')
        .query({ fields: 'id,email,role' })
        .set('Cookie', `token=${token}`)
        .set('Authorization', `Bearer ${token}`)
      const addresses = await request(app)
        .get('/api/Addresss')
        .set('Authorization', `Bearer ${token}`)
        .set('Cookie', `token=${token}`)
        .set('content-type', 'application/json')
      assert.notEqual(whoami.body?.user?.id, victimId)
      assert.notEqual(whoami.body?.user?.email, VICTIM_EMAIL)
      assert.notEqual(whoami.body?.user?.role, 'admin')
      assert.equal(JSON.stringify(addresses.body).includes(VICTIM_STREET), false)
    }
  })

  void it('does not return another account\'s stored orders for a published-key token', async () => {
    const admin = await UserModel.findOne({ where: { email: adminEmail } })
    assert.ok(admin)
    for (const signingKey of publishedSigningKeys()) {
      const token = forgedSession({ id: admin.id, email: admin.email, role: 'admin' }, signingKey)
      const orders = await request(app)
        .get('/rest/order-history')
        .set('Authorization', `Bearer ${token}`)
        .set('Cookie', `token=${token}`)
      const body = JSON.stringify(orders.body)
      const profile = await request(app)
        .get('/profile')
        .set('Cookie', `token=${token}`)
        .set('Authorization', `Bearer ${token}`)
      assert.equal(profile.text.includes(admin.email), false)
      assert.equal(profile.text.includes('value="admin"'), false)
      for (const orderId of adminOrderIds) {
        assert.equal(body.includes(orderId), false)
      }
    }
  })

  void it('does not authorize basket or user APIs with a published-key token', async () => {
    for (const signingKey of publishedSigningKeys()) {
      const token = forgedSession({ id: victimId, email: VICTIM_EMAIL, role: 'admin' }, signingKey)
      const basket = await request(app)
        .get(`/rest/basket/${basketId}`)
        .set('Authorization', `Bearer ${token}`)
        .set('Cookie', `token=${token}`)
        .set('content-type', 'application/json')
      const users = await request(app)
        .get('/api/Users')
        .set('Authorization', `Bearer ${token}`)
        .set('Cookie', `token=${token}`)
        .set('content-type', 'application/json')
      assert.ok(basket.status >= 400)
      assert.ok(users.status >= 400)
      assert.equal(JSON.stringify(users.body).includes(VICTIM_EMAIL), false)
    }
  })
})
