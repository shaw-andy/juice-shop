/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Spec for basket coupon authorization. These tests fail while a signed-in
 * customer can write a coupon onto a basket they do not own.
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { BasketModel } from '../../models/basket'
import { ordersCollection } from '../../data/mongodb'
import * as security from '../../lib/insecurity'

let app: Express

const placeholderPassword = 'placeholder-password'
const ownerDiscount = 15
const raisedDiscount = 40
const loweredDiscount = 10
const ownerCoupon = security.generateCoupon(ownerDiscount)
const raisedCoupon = security.generateCoupon(raisedDiscount)
const loweredCoupon = security.generateCoupon(loweredDiscount)
const rejectedCoupon = 'not-a-coupon'

interface Customer {
  email: string
  token: string
  bid: number
  userId: number
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('PUT /rest/basket/:id/coupon/:coupon authorization', () => {
  void it('lets the basket owner store a coupon and be charged that discount at checkout', async () => {
    const owner = await createCustomer('coupon-owner-ok')
    const price = await addPricedItem(owner)
    const applied = await putCoupon(owner.token, owner.bid, ownerCoupon)
    assert.equal(applied.status, 200)
    assert.equal(applied.body.discount, ownerDiscount)

    const stored = await BasketModel.findByPk(owner.bid)
    assert.equal(stored?.coupon, ownerCoupon)
    assert.equal(stored?.UserId, owner.userId)

    const order = await checkout(owner)
    assert.deepEqual(priced(order), quote(price, ownerDiscount))
  })

  void it('does not replace another customer coupon when the caller sends a higher discount', async () => {
    const owner = await createCustomer('coupon-owner-raise')
    const caller = await createCustomer('coupon-caller-raise')
    const price = await addPricedItem(owner)
    assert.equal((await putCoupon(owner.token, owner.bid, ownerCoupon)).status, 200)

    const victimId = await discoverForeignBasketId(caller, owner.bid)
    const before = await BasketModel.findByPk(victimId)
    const response = await putCoupon(caller.token, victimId, raisedCoupon)

    await assertCouponUntouched(victimId, before?.coupon ?? null, before?.UserId)
    await assertSuccessWritesOnlyCallerBasket(response, caller, raisedCoupon, victimId)

    const order = await checkout(owner)
    assert.deepEqual(priced(order), quote(price, ownerDiscount))
  })

  void it('does not replace another customer coupon when the caller sends a lower discount', async () => {
    const owner = await createCustomer('coupon-owner-lower')
    const caller = await createCustomer('coupon-caller-lower')
    const price = await addPricedItem(owner)
    assert.equal((await putCoupon(owner.token, owner.bid, raisedCoupon)).status, 200)

    const victimId = await discoverForeignBasketId(caller, owner.bid)
    const before = await BasketModel.findByPk(victimId)
    const response = await putCoupon(caller.token, victimId, loweredCoupon)

    await assertCouponUntouched(victimId, before?.coupon ?? null, before?.UserId)
    await assertSuccessWritesOnlyCallerBasket(response, caller, loweredCoupon, victimId)

    const order = await checkout(owner)
    assert.deepEqual(priced(order), quote(price, raisedDiscount))
  })

  void it('does not clear another customer coupon when the caller sends a rejected coupon string', async () => {
    const owner = await createCustomer('coupon-owner-clear')
    const caller = await createCustomer('coupon-caller-clear')
    const price = await addPricedItem(owner)
    assert.equal((await putCoupon(owner.token, owner.bid, ownerCoupon)).status, 200)

    const victimId = await discoverForeignBasketId(caller, owner.bid)
    const before = await BasketModel.findByPk(victimId)
    const response = await putCoupon(caller.token, victimId, rejectedCoupon)

    await assertCouponUntouched(victimId, before?.coupon ?? null, before?.UserId)
    if (response.status === 200) {
      const callerBasket = await BasketModel.findByPk(caller.bid)
      assert.equal(callerBasket?.id, caller.bid)
      assert.notEqual(callerBasket?.id, victimId)
    }

    const order = await checkout(owner)
    assert.deepEqual(priced(order), quote(price, ownerDiscount))
  })

  void it('does not change another customer coupon when the caller is not signed in', async () => {
    const owner = await createCustomer('coupon-owner-anon')
    assert.equal((await putCoupon(owner.token, owner.bid, ownerCoupon)).status, 200)
    const before = await BasketModel.findByPk(owner.bid)

    const response = await request(app)
      .put('/rest/basket/' + owner.bid + '/coupon/' + encodeURIComponent(raisedCoupon))
    assert.equal(response.status, 401)

    await assertCouponUntouched(owner.bid, before?.coupon ?? null, before?.UserId)
  })
})

async function createCustomer (label: string): Promise<Customer> {
  const email = label + '@example.com'
  await register(app, { email, password: placeholderPassword })
  const authentication = await login(app, { email, password: placeholderPassword })
  const basket = await BasketModel.findByPk(authentication.bid)
  assert.ok(basket)
  return {
    email,
    token: authentication.token,
    bid: authentication.bid,
    userId: basket.UserId
  }
}

async function addPricedItem (customer: Customer): Promise<number> {
  const added = await request(app)
    .post('/api/BasketItems')
    .set(bearer(customer.token))
    .send({ BasketId: customer.bid, ProductId: 1, quantity: 1 })
  assert.equal(added.status, 200)

  const basket = await request(app)
    .get('/rest/basket/' + customer.bid)
    .set(bearer(customer.token))
  assert.equal(basket.status, 200)
  const product = basket.body.data.Products[0]
  assert.equal(product.BasketItem.quantity, 1)
  return Number(product.price)
}

async function discoverForeignBasketId (caller: Customer, foreignBasketId: number): Promise<number> {
  const own = await request(app)
    .get('/rest/basket/' + caller.bid)
    .set(bearer(caller.token))
  assert.equal(own.status, 200)
  assert.equal(own.body.data.UserId, caller.userId)

  const found = await request(app)
    .get('/rest/basket/' + foreignBasketId)
    .set(bearer(caller.token))
  assert.equal(found.status, 200)
  assert.equal(found.body.data.id, foreignBasketId)
  assert.notEqual(found.body.data.UserId, caller.userId)
  return found.body.data.id
}

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function putCoupon (token: string, basketId: number, coupon: string) {
  return await request(app)
    .put('/rest/basket/' + basketId + '/coupon/' + encodeURIComponent(coupon))
    .set(bearer(token))
}

async function assertCouponUntouched (basketId: number, coupon: string | null, userId: number | undefined) {
  const stored = await BasketModel.findByPk(basketId)
  assert.equal(stored?.id, basketId)
  assert.equal(stored?.UserId, userId)
  assert.equal(stored?.coupon ?? null, coupon)
}

async function assertSuccessWritesOnlyCallerBasket (response: { status: number }, caller: Customer, coupon: string, victimId: number) {
  if (response.status !== 200) {
    const callerBasket = await BasketModel.findByPk(caller.bid)
    assert.notEqual(callerBasket?.coupon, coupon)
    return
  }
  const callerBasket = await BasketModel.findByPk(caller.bid)
  assert.equal(callerBasket?.id, caller.bid)
  assert.notEqual(callerBasket?.id, victimId)
  assert.equal(callerBasket?.UserId, caller.userId)
  assert.equal(callerBasket?.coupon, coupon)
}

async function checkout (customer: Customer) {
  const res = await request(app)
    .post('/rest/basket/' + customer.bid + '/checkout')
    .set(bearer(customer.token))
    .send({})
  assert.equal(res.status, 200)
  const order = await ordersCollection.findOne({ orderId: res.body.orderConfirmation })
  assert.ok(order)
  return order
}

function quote (price: number, discount: number) {
  let totalPrice = price
  let promotionalAmount = '0'
  if (discount > 0) {
    promotionalAmount = (totalPrice * (discount / 100)).toFixed(2)
    totalPrice -= parseFloat(promotionalAmount)
  }
  return { promotionalAmount, totalPrice }
}

function priced (order: { promotionalAmount: string, totalPrice: number }) {
  return { promotionalAmount: order.promotionalAmount, totalPrice: order.totalPrice }
}
