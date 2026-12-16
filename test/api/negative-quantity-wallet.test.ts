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
import { QuantityModel } from '../../models/quantity'

let app: Express

const negativeQuantity = -10

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('negative basket quantities at checkout', () => {
  void it('updating a line below 1 does not credit the wallet, restock the product, or pay for a later order', async () => {
    await expectNegativeQuantityDoesNotMintCredit('put', 'Orange Juice (1000ml)')
  }, { timeout: 30000 })

  void it('adding a line below 1 does not credit the wallet, restock the product, or pay for a later order', async () => {
    await expectNegativeQuantityDoesNotMintCredit('post', 'Eggfruit Juice (500ml)')
  }, { timeout: 30000 })
})

async function expectNegativeQuantityDoesNotMintCredit (mode: 'put' | 'post', productName: string) {
  const email = `neg-qty-${mode}-${Date.now()}-${Math.floor(Math.random() * 1e6)}@example.test`
  const password = 'password1234'
  await register(app, { email, password })
  const { token, bid } = await login(app, { email, password })
  const auth = {
    Authorization: 'Bearer ' + token,
    'content-type': 'application/json'
  }

  const balanceBefore = await waitForWalletBalance(auth)
  const productId = await productIdByName(productName)
  const stockBefore = await stockOf(productId)

  if (mode === 'put') {
    const created = await request(app)
      .post('/api/BasketItems')
      .set(auth)
      .send({ BasketId: bid, ProductId: productId, quantity: 1 })
    assert.equal(created.status, 200)
    await request(app)
      .put('/api/BasketItems/' + created.body.data.id)
      .set(auth)
      .send({ quantity: negativeQuantity })
  } else {
    await request(app)
      .post('/api/BasketItems')
      .set(auth)
      .send({ BasketId: bid, ProductId: productId, quantity: negativeQuantity })
  }

  await request(app)
    .post('/rest/basket/' + bid + '/checkout')
    .set(auth)
    .send({ orderDetails: { paymentId: 'wallet' } })

  const balanceAfter = await waitForWalletBalance(auth)
  const stockAfter = await stockOf(productId)
  const failures: string[] = []
  if (balanceAfter > balanceBefore) {
    failures.push(`wallet balance changed from ${balanceBefore} to ${balanceAfter}`)
  }
  if (stockAfter > stockBefore) {
    failures.push(`stock changed from ${stockBefore} to ${stockAfter}`)
  }

  await clearBasket(auth, bid)
  const repurchase = await request(app)
    .post('/api/BasketItems')
    .set(auth)
    .send({ BasketId: bid, ProductId: productId, quantity: 1 })
  if (repurchase.status === 200) {
    const paid = await request(app)
      .post('/rest/basket/' + bid + '/checkout')
      .set(auth)
      .send({ orderDetails: { paymentId: 'wallet' } })
    if (paid.body?.orderConfirmation != null) {
      failures.push('a later wallet checkout was paid for with the resulting balance')
    }
    const balanceFinal = await waitForWalletBalance(auth)
    if (balanceFinal > balanceBefore) {
      failures.push(`wallet balance changed from ${balanceBefore} to ${balanceFinal}`)
    }
  }

  assert.deepEqual(failures, [])
}

async function waitForWalletBalance (auth: { Authorization: string, 'content-type': string }) {
  for (let attempt = 0; attempt < 25; attempt++) {
    const res = await request(app).get('/rest/wallet/balance').set(auth)
    if (res.status === 200 && typeof res.body.data === 'number') {
      return res.body.data
    }
    await new Promise((resolve) => { setTimeout(resolve, 40) })
  }
  const res = await request(app).get('/rest/wallet/balance').set(auth)
  assert.equal(res.status, 200)
  assert.equal(typeof res.body.data, 'number')
  return res.body.data as number
}

async function productIdByName (name: string) {
  const res = await request(app).get('/api/Products')
  assert.equal(res.status, 200)
  const products = res.body.data as Array<{ id: number, name: string }>
  const product = products.find((item) => item.name === name)
  assert.ok(product)
  return product.id
}

async function stockOf (productId: number) {
  const row = await QuantityModel.findOne({ where: { ProductId: productId } })
  assert.ok(row)
  return row.quantity
}

async function clearBasket (auth: { Authorization: string, 'content-type': string }, bid: number) {
  const res = await request(app).get('/rest/basket/' + bid).set(auth)
  const products = res.body?.data?.Products ?? []
  for (const product of products) {
    const lineId = product?.BasketItem?.id
    if (lineId != null) {
      await request(app).delete('/api/BasketItems/' + lineId).set(auth)
    }
  }
}
