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
import { BasketItemModel } from '../../models/basketitem'
import { QuantityModel } from '../../models/quantity'
import { WalletModel } from '../../models/wallet'

const placeholderPassword = 'placeholder'

let app: Express
let productId: number

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    const stocks = await QuantityModel.findAll()
    const chosen = stocks.find((row) => row.quantity >= 5 && (row.limitPerUser == null || row.limitPerUser >= 2))
    assert.ok(chosen, 'expected a product with enough stock to add one unit')
    productId = chosen.ProductId
  },
  { timeout: 60000 }
)

void describe('basket line ownership', { concurrency: false }, () => {
  void it('omitting the basket id on create cannot attach the line to another customer', async () => {
    await assertLineStaysOffVictimBasket({ quantity: 1 }, (victimBid) => ({ BasketId: victimBid }))
  })

  void it('a null basket id on create cannot attach the line to another customer', async () => {
    await assertLineStaysOffVictimBasket({ quantity: 1, BasketId: null }, (victimBid) => ({ BasketId: victimBid }))
  })

  void it('a basket id of the string undefined on create cannot attach the line to another customer', async () => {
    await assertLineStaysOffVictimBasket({ quantity: 1, BasketId: 'undefined' }, (victimBid) => ({ BasketId: victimBid }))
  })

  void it('an update that also sets quantity cannot attach an unbound line to another customer', async () => {
    await assertLineStaysOffVictimBasket({ quantity: 1 }, (victimBid) => ({ BasketId: victimBid, quantity: 1 }))
  })
})

async function assertLineStaysOffVictimBasket (
  createBody: Record<string, unknown>,
  updateBody: (victimBid: number) => Record<string, unknown>
) {
  const attacker = await openCustomer('attacker')
  const victim = await openCustomer('victim')
  assert.notEqual(attacker.bid, victim.bid)

  const fundedBalance = 100000
  await WalletModel.update({ balance: fundedBalance }, { where: { UserId: victim.userId } })
  const stockBefore = await stockOf(productId)

  const createRes = await request(app)
    .post('/api/BasketItems')
    .set(attacker.header)
    .send({ ProductId: productId, ...createBody })

  const lineId = createRes.body?.data?.id
  let updateStatus: number | undefined
  if (lineId != null) {
    const updateRes = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(attacker.header)
      .send(updateBody(victim.bid))
    updateStatus = updateRes.status
  }

  const stored = lineId != null ? await BasketItemModel.findByPk(lineId) : null
  const basketRes = await request(app)
    .get('/rest/basket/' + victim.bid)
    .set(victim.header)
  const products = basketRes.body?.data?.Products ?? []

  const checkoutRes = await request(app)
    .post('/rest/basket/' + victim.bid + '/checkout')
    .set(victim.header)
    .send({ UserId: victim.userId, orderDetails: { paymentId: 'wallet' } })

  const stockAfter = await stockOf(productId)
  const walletAfter = await WalletModel.findOne({ where: { UserId: victim.userId } })

  const outcome = JSON.stringify({
    createStatus: createRes.status,
    updateStatus,
    storedBasketId: stored?.BasketId ?? null,
    victimBid: victim.bid,
    basketStatus: basketRes.status,
    productCount: products.length,
    checkoutStatus: checkoutRes.status,
    stockBefore,
    stockAfter,
    walletAfter: walletAfter?.balance ?? null
  })

  assert.equal(basketRes.status, 200, outcome)
  assert.equal(products.length, 0, outcome)
  assert.equal(stockAfter, stockBefore, outcome)
  assert.equal(Number(walletAfter?.balance), fundedBalance, outcome)
  assert.notEqual(stored?.BasketId, victim.bid, outcome)
}

async function openCustomer (role: string) {
  const email = `${role}-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const registered = await register(app, { email, password: placeholderPassword })
  const userId = registered.body.data.id
  assert.equal(typeof userId, 'number')
  const authentication = await login(app, { email, password: placeholderPassword })
  return {
    userId,
    bid: authentication.bid as number,
    header: {
      Authorization: 'Bearer ' + authentication.token,
      'content-type': 'application/json'
    }
  }
}

async function stockOf (id: number) {
  const row = await QuantityModel.findOne({ where: { ProductId: id } })
  assert.ok(row)
  return row.quantity
}
