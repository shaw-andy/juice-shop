/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const victimPassword = 'victim-chosen-placeholder'
const attackerPassword = 'attacker-chosen-placeholder'
const attackerAnswer = 'attacker-chosen-answer-placeholder'
const replacementPassword = 'replacement-placeholder'
const ownerAnswer = 'owner-chosen-answer-placeholder'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

interface ListedUser {
  id: number
  email: string
}

async function registerAccount (email: string, password: string) {
  const res = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({ email, password, passwordRepeat: password })
  assert.equal(res.status, 201)
  assert.equal(typeof res.body.data.id, 'number')
  return res.body.data as ListedUser
}

async function bearer (email: string, password: string) {
  const { token } = await login(app, { email, password })
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function listedUsers (authHeader: Record<string, string>) {
  const res = await request(app).get('/api/Users').set(authHeader)
  assert.equal(res.status, 200)
  return res.body.data as ListedUser[]
}

async function securityQuestionFor (email: string) {
  const res = await request(app)
    .get('/rest/user/security-question')
    .query({ email })
  assert.equal(res.status, 200)
  return res.body
}

async function postSecurityAnswer (userId: number, answer: string, authHeader?: Record<string, string>) {
  const req = request(app)
    .post('/api/SecurityAnswers')
    .set(jsonHeader)
    .send({ UserId: userId, SecurityQuestionId: 1, answer })
  if (authHeader != null) {
    req.set(authHeader)
  }
  return await req
}

async function resetPassword (email: string, answer: string, nextPassword: string) {
  return await request(app)
    .post('/rest/user/reset-password')
    .set(jsonHeader)
    .send({ email, answer, new: nextPassword, repeat: nextPassword })
}

async function loginStatus (email: string, password: string) {
  const res = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })
  return res.status
}

void describe('security answer creation cannot take over another account', () => {
  void it('rejects an unauthenticated answer for an account that has none, and leaves its password, card, wallet, and orders in place', async () => {
    const email = 'oauth-style-customer@example.test'
    const victim = await registerAccount(email, victimPassword)
    const victimAuth = await bearer(email, victimPassword)

    const cardRes = await request(app).post('/api/Cards').set(victimAuth).send({
      fullName: 'OAuth Style Customer',
      cardNum: 1234567887654321,
      expMonth: 1,
      expYear: 2085
    })
    assert.equal(cardRes.status, 201)

    const walletBefore = await request(app).get('/rest/wallet/balance').set(victimAuth)
    assert.equal(walletBefore.status, 200)

    const { bid } = await login(app, { email, password: victimPassword })
    const itemRes = await request(app)
      .post('/api/BasketItems')
      .set(victimAuth)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(itemRes.status, 200)
    const checkoutRes = await request(app)
      .post('/rest/basket/' + bid + '/checkout')
      .set(victimAuth)
      .send({})
    assert.equal(checkoutRes.status, 200)
    const orderId = checkoutRes.body.orderConfirmation
    assert.equal(typeof orderId, 'string')

    const attacker = await registerAccount('ordinary-customer@example.test', attackerPassword)
    const attackerAuth = await bearer(attacker.email, attackerPassword)
    const users = await listedUsers(attackerAuth)
    const listedVictim = users.find((user) => user.email === email)
    assert.ok(listedVictim)
    assert.equal(listedVictim.id, victim.id)
    assert.deepEqual(await securityQuestionFor(email), {})

    const createRes = await postSecurityAnswer(listedVictim.id, attackerAnswer)
    assert.equal(createRes.status, 401)
    assert.deepEqual(await securityQuestionFor(email), {})

    const resetRes = await resetPassword(email, attackerAnswer, replacementPassword)
    assert.notEqual(resetRes.status, 200)
    assert.equal(await loginStatus(email, replacementPassword), 401)
    assert.equal(await loginStatus(email, victimPassword), 200)

    const stillOwner = await bearer(email, victimPassword)
    const cards = await request(app).get('/api/Cards').set(stillOwner)
    assert.equal(cards.status, 200)
    assert.ok(JSON.stringify(cards.body).includes('"cardNum":"************4321"'))
    const walletAfter = await request(app).get('/rest/wallet/balance').set(stillOwner)
    assert.equal(walletAfter.status, 200)
    assert.equal(walletAfter.body.data, walletBefore.body.data)
    const orders = await request(app).get('/rest/order-history').set(stillOwner)
    assert.equal(orders.status, 200)
    assert.ok(orders.body.data.some((order: { orderId: string }) => order.orderId === orderId))
  })

  void it('does not apply a signed-in user\'s security answer to a different account than the one authorized', async () => {
    const victimEmail = 'second-customer@example.test'
    const attackerEmail = 'second-attacker@example.test'
    const victim = await registerAccount(victimEmail, victimPassword)
    await bearer(victimEmail, victimPassword)
    const attacker = await registerAccount(attackerEmail, attackerPassword)
    const attackerAuth = await bearer(attacker.email, attackerPassword)

    const users = await listedUsers(attackerAuth)
    const listedVictim = users.find((user) => user.id === victim.id)
    assert.ok(listedVictim)
    assert.equal(listedVictim.email, victimEmail)
    assert.deepEqual(await securityQuestionFor(victimEmail), {})

    await postSecurityAnswer(victim.id, attackerAnswer, attackerAuth)

    assert.deepEqual(await securityQuestionFor(victimEmail), {})
    const resetRes = await resetPassword(victimEmail, attackerAnswer, replacementPassword)
    assert.notEqual(resetRes.status, 200)
    assert.equal(await loginStatus(victimEmail, replacementPassword), 401)
    assert.equal(await loginStatus(victimEmail, victimPassword), 200)
  })

  void it('does not let a caller replace an answer that the account owner already stored', async () => {
    const email = 'answered-customer@example.test'
    const owner = await registerAccount(email, victimPassword)
    const ownerAuth = await bearer(email, victimPassword)
    const created = await postSecurityAnswer(owner.id, ownerAnswer, ownerAuth)
    assert.equal(created.status, 201)
    assert.notDeepEqual(await securityQuestionFor(email), {})

    const replaced = await postSecurityAnswer(owner.id, attackerAnswer)
    assert.notEqual(replaced.status, 201)
    const resetRes = await resetPassword(email, attackerAnswer, replacementPassword)
    assert.notEqual(resetRes.status, 200)
    assert.equal(await loginStatus(email, replacementPassword), 401)
    assert.equal(await loginStatus(email, victimPassword), 200)
  })

  void it('does not let an unauthenticated caller attach an answer to the seeded Google sign-in account', async () => {
    const email = 'bjoern.kimminich@gmail.com'
    const attacker = await registerAccount('google-list-customer@example.test', attackerPassword)
    const attackerAuth = await bearer(attacker.email, attackerPassword)
    const users = await listedUsers(attackerAuth)
    const googleUser = users.find((user) => user.email === email)
    assert.ok(googleUser)
    assert.deepEqual(await securityQuestionFor(email), {})

    const createRes = await postSecurityAnswer(googleUser.id, attackerAnswer)
    assert.equal(createRes.status, 401)
    assert.deepEqual(await securityQuestionFor(email), {})

    const resetRes = await resetPassword(email, attackerAnswer, replacementPassword)
    assert.notEqual(resetRes.status, 200)
    assert.equal(await loginStatus(email, replacementPassword), 401)
  })
})
