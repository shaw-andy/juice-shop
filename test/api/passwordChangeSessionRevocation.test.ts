/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomBytes } from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function phrase () {
  return randomBytes(18).toString('hex')
}

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token }
}

async function registerCustomer (email: string, password: string) {
  const res = await request(app)
    .post('/api/Users')
    .set({ 'content-type': 'application/json' })
    .send({ email, password, passwordRepeat: password })
  assert.equal(res.status, 201)
  return res.body.data.id as number
}

async function setSecurityAnswer (userId: number, answer: string) {
  const res = await request(app)
    .post('/api/SecurityAnswers')
    .set({ Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' })
    .send({ UserId: userId, SecurityQuestionId: 2, answer })
  assert.equal(res.status, 201)
}

async function openSession (email: string, password: string) {
  const authentication = await login(app, { email, password })
  return { token: authentication.token as string, bid: authentication.bid as number }
}

function evictSession (token: string) {
  const current = security.authenticatedUsers.get(token)
  delete security.authenticatedUsers.tokenMap[token]
  const userId = current?.data?.id
  if (userId != null && security.authenticatedUsers.idMap[userId] === token) {
    delete security.authenticatedUsers.idMap[userId]
  }
}

async function readBasket (token: string, bid: number) {
  return await request(app).get('/rest/basket/' + bid).set(bearer(token))
}

async function readOrders (token: string) {
  return await request(app).get('/rest/order-history').set(bearer(token))
}

async function readWhoami (token: string) {
  return await request(app).get('/rest/user/whoami').set('Cookie', 'token=' + token)
}

async function readProfile (token: string) {
  return await request(app).get('/profile').set('Cookie', 'token=' + token)
}

function basketAccepted (res: { status: number, body?: { data?: { id?: number } } }, bid: number) {
  return res.status === 200 && res.body?.data?.id === bid
}

function ordersAccepted (res: { status: number, body?: { status?: string } }) {
  return res.status === 200 && res.body?.status === 'success'
}

function whoamiAccepted (res: { body?: { user?: { email?: string } } }, email: string) {
  return res.body?.user?.email === email
}

function profileAccepted (res: { status: number, text?: string }, email: string) {
  return res.status === 200 && typeof res.text === 'string' && res.text.includes(email)
}

async function customerAccess (token: string, email: string, bid: number) {
  const [basketRes, orderRes, whoRes, profileRes] = await Promise.all([
    readBasket(token, bid),
    readOrders(token),
    readWhoami(token),
    readProfile(token)
  ])
  return {
    basket: basketAccepted(basketRes, bid),
    orders: ordersAccepted(orderRes),
    whoami: whoamiAccepted(whoRes, email),
    profile: profileAccepted(profileRes, email)
  }
}

const noCustomerAccess = { basket: false, orders: false, whoami: false, profile: false }

async function accessAfterSignatureRefill (token: string, email: string, bid: number) {
  evictSession(token)
  const signedOnly = await readBasket(token, bid)
  const refillDeadline = Date.now() + 500
  while (security.authenticatedUsers.get(token) == null && Date.now() < refillDeadline) {
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  const restored = await customerAccess(token, email, bid)
  return {
    basketFromSignature: basketAccepted(signedOnly, bid),
    basket: restored.basket,
    orders: restored.orders,
    whoami: restored.whoami,
    profile: restored.profile
  }
}

async function assertStillCustomer (token: string, email: string, bid: number) {
  assert.deepEqual(await customerAccess(token, email, bid), {
    basket: true,
    orders: true,
    whoami: true,
    profile: true
  })
}

async function assertPasswordRejected (email: string, password: string) {
  const res = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email, password })
  assert.notEqual(res.status, 200)
}

void describe('password updates revoke previously issued sessions', () => {
  void it('security-question reset ends sessions issued before the reset', async () => {
    const email = `reset-${phrase()}@example.test`
    const original = phrase()
    const replacement = phrase()
    const overwritten = phrase()
    const answer = phrase()
    const userId = await registerCustomer(email, original)
    await setSecurityAnswer(userId, answer)
    const stolen = await openSession(email, original)
    const otherDevice = await openSession(email, original)
    const bystanderEmail = `bystander-${phrase()}@example.test`
    const bystanderPassword = phrase()
    await registerCustomer(bystanderEmail, bystanderPassword)
    const bystander = await openSession(bystanderEmail, bystanderPassword)

    await assertStillCustomer(stolen.token, email, stolen.bid)
    await assertStillCustomer(otherDevice.token, email, otherDevice.bid)

    const reset = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({ email, answer, new: replacement, repeat: replacement })
    assert.equal(reset.status, 200)

    await assertPasswordRejected(email, original)
    const renewed = await openSession(email, replacement)
    await assertStillCustomer(renewed.token, email, renewed.bid)
    await assertStillCustomer(bystander.token, bystanderEmail, bystander.bid)

    assert.deepEqual(await customerAccess(stolen.token, email, stolen.bid), noCustomerAccess)
    assert.deepEqual(await customerAccess(otherDevice.token, email, otherDevice.bid), noCustomerAccess)

    const hijack = await request(app)
      .get('/rest/user/change-password')
      .query({ new: overwritten, repeat: overwritten })
      .set(bearer(stolen.token))
    assert.notEqual(hijack.status, 200)
    await assertPasswordRejected(email, overwritten)
    await assertStillCustomer(renewed.token, email, renewed.bid)
  })

  void it('security-question reset does not let a signature restore a missing session', async () => {
    const email = `reset-refill-${phrase()}@example.test`
    const original = phrase()
    const replacement = phrase()
    const answer = phrase()
    const userId = await registerCustomer(email, original)
    await setSecurityAnswer(userId, answer)
    const stolen = await openSession(email, original)

    const reset = await request(app)
      .post('/rest/user/reset-password')
      .set({ 'content-type': 'application/json' })
      .send({ email, answer, new: replacement, repeat: replacement })
    assert.equal(reset.status, 200)
    await assertPasswordRejected(email, original)

    const restored = await accessAfterSignatureRefill(stolen.token, email, stolen.bid)
    assert.deepEqual(restored, {
      basketFromSignature: false,
      basket: false,
      orders: false,
      whoami: false,
      profile: false
    })

    const renewed = await openSession(email, replacement)
    await assertStillCustomer(renewed.token, email, renewed.bid)
  })

  void it('signed-in password change ends sessions issued before the change', async () => {
    const email = `change-${phrase()}@example.test`
    const original = phrase()
    const replacement = phrase()
    const overwritten = phrase()
    await registerCustomer(email, original)
    const stolen = await openSession(email, original)
    const current = await openSession(email, original)
    const bystanderEmail = `bystander-change-${phrase()}@example.test`
    const bystanderPassword = phrase()
    await registerCustomer(bystanderEmail, bystanderPassword)
    const bystander = await openSession(bystanderEmail, bystanderPassword)

    await assertStillCustomer(stolen.token, email, stolen.bid)

    const change = await request(app)
      .get('/rest/user/change-password')
      .query({ current: original, new: replacement, repeat: replacement })
      .set(bearer(current.token))
    assert.equal(change.status, 200)

    await assertPasswordRejected(email, original)
    const renewed = await openSession(email, replacement)
    await assertStillCustomer(renewed.token, email, renewed.bid)
    await assertStillCustomer(bystander.token, bystanderEmail, bystander.bid)

    assert.deepEqual(await customerAccess(stolen.token, email, stolen.bid), noCustomerAccess)
    assert.deepEqual(await customerAccess(current.token, email, current.bid), noCustomerAccess)

    const hijack = await request(app)
      .get('/rest/user/change-password')
      .query({ current: original, new: overwritten, repeat: overwritten })
      .set(bearer(stolen.token))
    assert.notEqual(hijack.status, 200)
    await assertPasswordRejected(email, overwritten)
    await assertStillCustomer(renewed.token, email, renewed.bid)
  })

  void it('signed-in password change does not let a signature restore a missing session', async () => {
    const email = `change-refill-${phrase()}@example.test`
    const original = phrase()
    const replacement = phrase()
    await registerCustomer(email, original)
    const stolen = await openSession(email, original)
    const current = await openSession(email, original)

    const change = await request(app)
      .get('/rest/user/change-password')
      .query({ current: original, new: replacement, repeat: replacement })
      .set(bearer(current.token))
    assert.equal(change.status, 200)
    await assertPasswordRejected(email, original)

    const stolenRestored = await accessAfterSignatureRefill(stolen.token, email, stolen.bid)
    const currentRestored = await accessAfterSignatureRefill(current.token, email, current.bid)
    const rejected = {
      basketFromSignature: false,
      basket: false,
      orders: false,
      whoami: false,
      profile: false
    }
    assert.deepEqual(stolenRestored, rejected)
    assert.deepEqual(currentRestored, rejected)

    const renewed = await openSession(email, replacement)
    await assertStillCustomer(renewed.token, email, renewed.bid)
  })
})
