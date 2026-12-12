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
import { login } from './helpers/auth'
import { WalletModel } from '../../models/wallet'

// Campaign instants published on the payment page and accepted by checkout.
// Computed with the same calendar strings checkout uses, before any clock mock.
const campaigns = [
  { code: 'WMNSDY2019', event: 'Mar 08, 2019 00:00:00 GMT+0100', publishedValidOn: 1551999600000 },
  { code: 'WMNSDY2020', event: 'Mar 08, 2020 00:00:00 GMT+0100', publishedValidOn: 1583622000000 },
  { code: 'WMNSDY2021', event: 'Mar 08, 2021 00:00:00 GMT+0100', publishedValidOn: 1615158000000 },
  { code: 'WMNSDY2022', event: 'Mar 08, 2022 00:00:00 GMT+0100', publishedValidOn: 1646694000000 },
  { code: 'WMNSDY2023', event: 'Mar 08, 2023 00:00:00 GMT+0100', publishedValidOn: 1678230000000 },
  { code: 'ORANGE2020', event: 'May 04, 2020 00:00:00 GMT+0100', publishedValidOn: 1588546800000 },
  { code: 'ORANGE2021', event: 'May 04, 2021 00:00:00 GMT+0100', publishedValidOn: 1620082800000 },
  { code: 'ORANGE2022', event: 'May 04, 2022 00:00:00 GMT+0100', publishedValidOn: 1651618800000 },
  { code: 'ORANGE2023', event: 'May 04, 2023 00:00:00 GMT+0100', publishedValidOn: 1683154800000 }
].map((campaign) => {
  const validOn = new Date(campaign.event).getTime()
  assert.equal(validOn, campaign.publishedValidOn)
  return { code: campaign.code, validOn }
})

// A non-campaign day. Checkout must price the order from this clock, not from couponData.
const serverNow = Date.parse('2026-12-12T12:00:00.000Z')

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function couponDataFor (code: string, validOn: number) {
  return Buffer.from(`${code}-${validOn}`).toString('base64')
}

async function registerCustomer (label: string) {
  const email = `${label}@${config.get<string>('application.domain')}`
  const password = 'password'
  const userRes = await request(app)
    .post('/api/Users')
    .set('content-type', 'application/json')
    .send({
      email,
      password,
      passwordRepeat: password,
      securityQuestion: { id: 1 },
      securityAnswer: 'answer'
    })
  assert.equal(userRes.status, 201)
  const auth = await login(app, { email, password })
  return {
    token: auth.token as string,
    bid: auth.bid as number,
    userId: userRes.body.data.id as number
  }
}

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function addPricedItem (token: string, bid: number) {
  const itemRes = await request(app)
    .post('/api/BasketItems')
    .set(authHeader(token))
    .send({ BasketId: bid, ProductId: 1, quantity: 1 })
  assert.equal(itemRes.status, 200)

  const basketRes = await request(app)
    .get('/rest/basket/' + bid)
    .set(authHeader(token))
  assert.equal(basketRes.status, 200)
  assert.equal(basketRes.body.data.coupon, null)
  const products = basketRes.body.data.Products
  assert.equal(products.length, 1)

  let merchandiseTotal = 0
  let bonus = 0
  for (const product of products) {
    const itemPrice = Number(product.price)
    const quantity = product.BasketItem.quantity
    merchandiseTotal += itemPrice * quantity
    bonus += Math.round(itemPrice / 10) * quantity
  }
  return { merchandiseTotal, bonus }
}

async function recordedOrder (token: string, orderId: string) {
  const history = await request(app)
    .get('/rest/order-history')
    .set(authHeader(token))
  assert.equal(history.status, 200)
  const order = history.body.data.find((entry: { orderId: string }) => entry.orderId === orderId)
  assert.ok(order, 'checkout order was not recorded')
  return order
}

void describe('POST /rest/basket/:id/checkout campaign couponData', () => {
  for (const campaign of campaigns) {
    void it(`records the full merchandise total for a client-supplied ${campaign.code} timestamp when the server clock is not that campaign day`, async (t) => {
      t.mock.timers.enable({ apis: ['Date'], now: serverNow })
      const customer = await registerCustomer(`campaign-${campaign.code.toLowerCase()}`)
      const { merchandiseTotal } = await addPricedItem(customer.token, customer.bid)

      const checkout = await request(app)
        .post(`/rest/basket/${customer.bid}/checkout`)
        .set(authHeader(customer.token))
        .send({ couponData: couponDataFor(campaign.code, campaign.validOn) })

      assert.equal(checkout.status, 200)
      assert.equal(typeof checkout.body.orderConfirmation, 'string')

      const order = await recordedOrder(customer.token, checkout.body.orderConfirmation)
      assert.equal(order.totalPrice, merchandiseTotal)
      assert.equal(Number(order.promotionalAmount), 0)
    })
  }

  void it('debits the wallet by the full merchandise total when couponData repeats a past campaign timestamp', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: serverNow })
    const campaign = campaigns[0]
    const customer = await registerCustomer('campaign-wallet')
    await WalletModel.update({ balance: 100 }, { where: { UserId: customer.userId } })
    const funded = await request(app)
      .get('/rest/wallet/balance')
      .set(authHeader(customer.token))
    assert.equal(funded.status, 200)
    assert.equal(funded.body.data, 100)

    const { merchandiseTotal, bonus } = await addPricedItem(customer.token, customer.bid)
    const checkout = await request(app)
      .post(`/rest/basket/${customer.bid}/checkout`)
      .set(authHeader(customer.token))
      .send({
        couponData: couponDataFor(campaign.code, campaign.validOn),
        orderDetails: { paymentId: 'wallet' }
      })

    assert.equal(checkout.status, 200)
    const order = await recordedOrder(customer.token, checkout.body.orderConfirmation)
    assert.equal(order.totalPrice, merchandiseTotal)
    assert.equal(Number(order.promotionalAmount), 0)

    const balance = await request(app)
      .get('/rest/wallet/balance')
      .set(authHeader(customer.token))
    assert.equal(balance.status, 200)
    assert.equal(balance.body.data, 100 - merchandiseTotal + bonus)
  })
})
