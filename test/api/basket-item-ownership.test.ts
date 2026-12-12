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
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'
import * as db from '../../data/mongodb'

let app: Express

const placeholderPassword = 'placeholder'

before(
  async () => {
    const result = await createTestApp()
    app = result.app
  },
  { timeout: 60000 }
)

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function customer (email: string) {
  await register(app, { email, password: placeholderPassword })
  const authentication = await login(app, { email, password: placeholderPassword })
  const user = await UserModel.findOne({ where: { email } })
  assert.ok(user)
  assert.equal(user.role, 'customer')
  return { token: authentication.token as string, bid: authentication.bid as number, user }
}

async function productWithRoomToIncrease () {
  const rows = await QuantityModel.findAll()
  const row = rows.find((entry) => entry.quantity >= 2 && (entry.limitPerUser == null || entry.limitPerUser >= 2))
  assert.ok(row, 'fixture needs a product whose stock and per-user limit allow raising a line from 1 to 2')
  const product = await ProductModel.findByPk(row.ProductId)
  assert.ok(product)
  return { productId: row.ProductId, price: Number(product.price) }
}

function assertRejected (status: number) {
  assert.ok(status === 401 || status === 403, `expected the other customer's line to be rejected, got ${status}`)
}

void describe('basket line ownership', { concurrency: 1 }, () => {
  void it('rejects a quantity change on another customer cart line', async () => {
    const owner = await customer('cart-owner-update@example.test')
    const other = await customer('cart-other-update@example.test')
    const { productId } = await productWithRoomToIncrease()
    const originalQuantity = 1
    const attackedQuantity = 2

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const listed = await request(app).get('/api/BasketItems').set(bearer(other.token))
    assert.equal(listed.status, 200)
    const lines = listed.body.data as Array<{ id: number }>
    assert.ok(Array.isArray(lines))
    assert.ok(lines.some((line) => line.id === lineId))

    const updated = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(bearer(other.token))
      .send({ quantity: attackedQuantity })

    const stored = await BasketItemModel.findByPk(lineId)
    assert.ok(stored)
    assert.equal(stored.quantity, originalQuantity)
    assert.equal(stored.BasketId, owner.bid)
    assertRejected(updated.status)
  })

  void it('rejects a quantity of zero on another customer cart line', async () => {
    const owner = await customer('cart-owner-zero@example.test')
    const other = await customer('cart-other-zero@example.test')
    const { productId } = await productWithRoomToIncrease()
    const originalQuantity = 1

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const updated = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(bearer(other.token))
      .send({ quantity: 0 })

    const stored = await BasketItemModel.findByPk(lineId)
    assert.ok(stored)
    assert.equal(stored.quantity, originalQuantity)
    assertRejected(updated.status)
  })

  void it('does not write a line that was not the line whose basket was authorized', async () => {
    const owner = await customer('cart-owner-mismatch@example.test')
    const other = await customer('cart-other-mismatch@example.test')
    const { productId } = await productWithRoomToIncrease()
    const originalQuantity = 1
    const attackedQuantity = 2

    const victimLine = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(victimLine.status, 200)
    const ownLine = await request(app)
      .post('/api/BasketItems')
      .set(bearer(other.token))
      .send({ BasketId: other.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(ownLine.status, 200)

    const victimLineId = victimLine.body.data.id as number
    const ownLineId = ownLine.body.data.id as number
    const updated = await request(app)
      .put('/api/BasketItems/' + victimLineId)
      .set(bearer(other.token))
      .send({ id: ownLineId, quantity: attackedQuantity })

    const storedVictim = await BasketItemModel.findByPk(victimLineId)
    const storedOwn = await BasketItemModel.findByPk(ownLineId)
    assert.ok(storedVictim)
    assert.ok(storedOwn)
    assert.equal(storedVictim.quantity, originalQuantity)
    assert.equal(storedVictim.BasketId, owner.bid)
    assert.equal(storedOwn.quantity, originalQuantity)
    assert.equal(storedOwn.BasketId, other.bid)
    assertRejected(updated.status)
  })

  void it('rejects the caller basket id on another customer cart line', async () => {
    const owner = await customer('cart-owner-basket@example.test')
    const other = await customer('cart-other-basket@example.test')
    const { productId } = await productWithRoomToIncrease()
    const originalQuantity = 1

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const updated = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(bearer(other.token))
      .send({ quantity: 2, BasketId: other.bid })

    const stored = await BasketItemModel.findByPk(lineId)
    assert.ok(stored)
    assert.equal(stored.quantity, originalQuantity)
    assert.equal(stored.BasketId, owner.bid)
    assertRejected(updated.status)
  })

  void it('rejects deletion of another customer cart line', async () => {
    const owner = await customer('cart-owner-delete@example.test')
    const other = await customer('cart-other-delete@example.test')
    const { productId } = await productWithRoomToIncrease()

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: 1 })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const removed = await request(app)
      .delete('/api/BasketItems/' + lineId)
      .set(bearer(other.token))

    const stored = await BasketItemModel.findByPk(lineId)
    assert.ok(stored)
    assert.equal(stored.quantity, 1)
    assert.equal(stored.BasketId, owner.bid)
    assertRejected(removed.status)
  })

  void it('charges and records the quantity the cart owner added', async () => {
    const owner = await customer('cart-owner-checkout@example.test')
    const other = await customer('cart-other-checkout@example.test')
    const { productId, price } = await productWithRoomToIncrease()
    const originalQuantity = 1
    const attackedQuantity = 2
    const startingBalance = 500

    const [wallet] = await WalletModel.findOrCreate({
      where: { UserId: owner.user.id },
      defaults: { UserId: owner.user.id, balance: startingBalance }
    })
    await wallet.update({ balance: startingBalance })

    const stockBefore = await QuantityModel.findOne({ where: { ProductId: productId } })
    assert.ok(stockBefore)

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: originalQuantity })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const updated = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(bearer(other.token))
      .send({ quantity: attackedQuantity })

    const checkout = await request(app)
      .post('/rest/basket/' + owner.bid + '/checkout')
      .set(bearer(owner.token))
      .send({ orderDetails: { paymentId: 'wallet' } })
    assert.equal(checkout.status, 200)
    const orderId = checkout.body.orderConfirmation as string

    const order = await db.ordersCollection.findOne({ orderId })
    assert.ok(order)
    assert.equal(order.products.length, 1)
    assert.equal(order.products[0].quantity, originalQuantity)
    const expectedTotal = price * originalQuantity
    assert.ok(Math.abs(Number(order.totalPrice) - expectedTotal) < 0.001)

    const stockAfter = await QuantityModel.findOne({ where: { ProductId: productId } })
    assert.ok(stockAfter)
    assert.equal(stockBefore.quantity - stockAfter.quantity, originalQuantity)

    const bonus = Math.round(price / 10) * originalQuantity
    const charged = await WalletModel.findOne({ where: { UserId: owner.user.id } })
    assert.ok(charged)
    assert.ok(Math.abs(Number(charged.balance) - (startingBalance - expectedTotal + bonus)) < 0.001)
    assertRejected(updated.status)
  })

  void it('still lets a customer update a line in their own cart', async () => {
    const owner = await customer('cart-owner-own@example.test')
    const { productId } = await productWithRoomToIncrease()

    const created = await request(app)
      .post('/api/BasketItems')
      .set(bearer(owner.token))
      .send({ BasketId: owner.bid, ProductId: productId, quantity: 1 })
    assert.equal(created.status, 200)
    const lineId = created.body.data.id as number

    const updated = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(bearer(owner.token))
      .send({ quantity: 2 })
    assert.equal(updated.status, 200)

    const stored = await BasketItemModel.findByPk(lineId)
    assert.ok(stored)
    assert.equal(stored.quantity, 2)
    assert.equal(stored.BasketId, owner.bid)
  })
})
