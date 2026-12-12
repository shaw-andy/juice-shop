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

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

interface AuthHeader {
  Authorization: string
  'content-type': string
}

interface Shopper {
  userId: number
  auth: AuthHeader
  bid: number
  balance: number
}

async function shopper (): Promise<Shopper> {
  const email = `wallet-topup-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const password = 'password'
  const registered = await register(app, { email, password })
  const userId = Number(registered.body?.data?.id)
  assert.ok(Number.isInteger(userId))
  const authentication = await login(app, { email, password })
  const auth: AuthHeader = {
    Authorization: `Bearer ${authentication.token}`,
    'content-type': 'application/json'
  }
  const balance = await currentBalance(auth)
  return { userId, auth, bid: Number(authentication.bid), balance }
}

async function currentBalance (auth: AuthHeader): Promise<number> {
  for (let attempt = 0; attempt < 25; attempt++) {
    const res = await request(app).get('/rest/wallet/balance').set(auth)
    if (res.status === 200) {
      return Number(res.body.data)
    }
    await new Promise(resolve => { setTimeout(resolve, 40) })
  }
  throw new Error('Wallet was not created for the new user')
}

async function saveCard (auth: AuthHeader): Promise<number> {
  const res = await request(app).post('/api/Cards').set(auth).send({
    fullName: 'Shopper',
    cardNum: 1234567887654321,
    expMonth: 12,
    expYear: 2090
  })
  assert.equal(res.status, 201)
  const id = Number(res.body?.data?.id ?? res.body?.id)
  assert.ok(Number.isInteger(id))
  return id
}

function topUp (auth: AuthHeader, paymentId: number, balance: number | string, userId?: number) {
  return request(app)
    .put('/rest/wallet/balance')
    .set(auth)
    .send({ balance, paymentId, UserId: userId })
}

void describe('client-chosen wallet top-up', () => {
  void it('does not credit a numeric amount chosen by the customer', async () => {
    const buyer = await shopper()
    const cardId = await saveCard(buyer.auth)
    const chosen = 100000
    const res = await topUp(buyer.auth, cardId, chosen)
    const after = await currentBalance(buyer.auth)
    assert.notEqual(res.body?.data, chosen)
    assert.equal(after, buyer.balance)
  })

  void it('does not credit a numeric string amount chosen by the customer', async () => {
    const buyer = await shopper()
    const cardId = await saveCard(buyer.auth)
    const res = await topUp(buyer.auth, cardId, '750')
    const after = await currentBalance(buyer.auth)
    assert.notEqual(String(res.body?.data), '750')
    assert.equal(after, buyer.balance)
  })

  void it('does not record a wallet checkout as paid from a client-chosen top-up', async () => {
    const buyer = await shopper()
    const cardId = await saveCard(buyer.auth)
    await topUp(buyer.auth, cardId, 5000)
    const item = await request(app)
      .post('/api/BasketItems')
      .set(buyer.auth)
      .send({ BasketId: buyer.bid, ProductId: 1, quantity: 1 })
    assert.equal(item.status, 200)

    const checkout = await request(app)
      .post(`/rest/basket/${buyer.bid}/checkout`)
      .set(buyer.auth)
      .send({ orderDetails: { paymentId: 'wallet' } })
    assert.equal(checkout.body?.orderConfirmation, undefined)

    const history = await request(app).get('/rest/order-history').set(buyer.auth)
    assert.equal(history.status, 200)
    const paidWithWallet = (history.body.data ?? []).filter((order: { paymentId?: string }) => order.paymentId === 'wallet')
    assert.equal(paidWithWallet.length, 0)
    assert.equal(await currentBalance(buyer.auth), buyer.balance)
  })

  void it('does not spend a client-chosen top-up on deluxe membership', async () => {
    const buyer = await shopper()
    const cardId = await saveCard(buyer.auth)
    await topUp(buyer.auth, cardId, 49)
    const upgrade = await request(app)
      .post('/rest/deluxe-membership')
      .set(buyer.auth)
      .send({ paymentMode: 'wallet' })
    assert.notEqual(upgrade.body?.status, 'success')

    const status = await request(app).get('/rest/deluxe-membership').set(buyer.auth)
    assert.equal(status.status, 200)
    assert.equal(status.body.data.membershipCost, 49)
    assert.equal(await currentBalance(buyer.auth), buyer.balance)
  })

  void it('does not move credit onto a user id supplied in the top-up body', async () => {
    const buyer = await shopper()
    const other = await shopper()
    const cardId = await saveCard(buyer.auth)
    const res = await topUp(buyer.auth, cardId, 8000, other.userId)
    assert.notEqual(res.body?.data, 8000)
    assert.equal(await currentBalance(buyer.auth), buyer.balance)
    assert.equal(await currentBalance(other.auth), other.balance)
  })

  void it('does not credit either wallet when the saved card belongs to someone else', async () => {
    const owner = await shopper()
    const caller = await shopper()
    const cardId = await saveCard(owner.auth)
    const res = await topUp(caller.auth, cardId, 4000)
    assert.notEqual(res.status, 200)
    assert.equal(await currentBalance(caller.auth), caller.balance)
    assert.equal(await currentBalance(owner.auth), owner.balance)
  })
})
