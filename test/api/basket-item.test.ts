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
import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'

let app: Express
let authHeader: { Authorization: string, 'content-type': string }

async function loginAsNewUser (email: string) {
  await register(app, { email, password: 'ncc-1702' })
  const { token, bid } = await login(app, { email, password: 'ncc-1702' })
  return { bid, header: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' } }
}

async function basketItemsOfProduct (header: { Authorization: string }, bid: number, productId: number): Promise<Array<{ id: number, quantity: number }>> {
  const res = await request(app).get(`/rest/basket/${bid}`).set(header)
  assert.equal(res.status, 200)
  return res.body.data.Products.filter((product: { id: number }) => product.id === productId).map((product: { BasketItem: { id: number, quantity: number } }) => product.BasketItem)
}

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    const { token } = await login(app, {
      email: 'jim@juice-sh.op',
      password: 'ncc-1701'
    })
    authHeader = {
      Authorization: 'Bearer ' + token,
      'content-type': 'application/json'
    }
  },
  { timeout: 60000 }
)

void describe('/api/BasketItems', () => {
  void it('GET all basket items is forbidden via public API', async () => {
    const res = await request(app).get('/api/BasketItems')
    assert.equal(res.status, 401)
  })

  void it('POST new basket item is forbidden via public API', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .send({ BasketId: 2, ProductId: 1, quantity: 1 })
    assert.equal(res.status, 401)
  })

  void it('GET all basket items', async () => {
    const res = await request(app).get('/api/BasketItems').set(authHeader)
    assert.equal(res.status, 200)
  })

  void it('POST new basket item', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 2, quantity: 1 })
    assert.equal(res.status, 200)
  })

  void it('POST new basket item with more than available quantity is forbidden', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 2, quantity: 101 })
    assert.equal(res.status, 400)
  })

  void it('POST new basket item with more than allowed quantity is forbidden', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 1, quantity: 6 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You can order only up to 5 items of this product.')
  })

  void it('POST new basket item with invalid basket ID is forbidden', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 42, ProductId: 1, quantity: 1 })
    assert.equal(res.status, 401)
    assert.equal(res.text, "{'error' : 'Invalid BasketId'}")
  })

  void it('POST new basket item with non-existent product ID is forbidden', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 999, quantity: 1 })
    assert.equal(res.status, 500) // quantityCheck throws Error which is caught and passed to next(error)
  })
})

void describe('/api/BasketItems for a product already in the basket', () => {
  void it('POST same product again increments the quantity of the existing basket item', async () => {
    const { bid, header } = await loginAsNewUser('repeat-add@juice-sh.op')

    const firstRes = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 1, quantity: 2 })
    assert.equal(firstRes.status, 200)
    assert.equal(firstRes.body.data.quantity, 2)

    const secondRes = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(secondRes.status, 200)
    assert.equal(secondRes.body.data.id, firstRes.body.data.id)
    assert.equal(secondRes.body.data.quantity, 3)

    assert.deepEqual((await basketItemsOfProduct(header, bid, 1)).map(item => item.quantity), [3])
  })

  void it('POST same product concurrently adds up all quantities in one basket item', async () => {
    const { bid, header } = await loginAsNewUser('concurrent-add@juice-sh.op')

    const responses = await Promise.all([1, 2, 3].map(async () => await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })))
    responses.forEach(res => { assert.equal(res.status, 200) })

    assert.deepEqual((await basketItemsOfProduct(header, bid, 1)).map(item => item.quantity), [3])
  })

  void it('POST same product again exceeding the per-user limit in combination is forbidden', async () => {
    const { bid, header } = await loginAsNewUser('repeat-add-limit@juice-sh.op')

    const firstRes = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 1, quantity: 3 })
    assert.equal(firstRes.status, 200)

    const res = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 1, quantity: 3 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You can order only up to 5 items of this product.')

    assert.deepEqual((await basketItemsOfProduct(header, bid, 1)).map(item => item.quantity), [3])
  })

  void it('POST same product again exceeding the stock in combination is forbidden', async () => {
    const { bid, header } = await loginAsNewUser('repeat-add-stock@juice-sh.op')
    await QuantityModel.update({ quantity: 10, limitPerUser: null }, { where: { ProductId: 7 } })

    const firstRes = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 7, quantity: 6 })
    assert.equal(firstRes.status, 200)

    const res = await request(app)
      .post('/api/BasketItems')
      .set(header)
      .send({ BasketId: bid, ProductId: 7, quantity: 5 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'We are out of stock! Sorry for the inconvenience.')

    assert.deepEqual((await basketItemsOfProduct(header, bid, 7)).map(item => item.quantity), [6])
  })

  if (utils.isChallengeEnabled(challenges.basketManipulateChallenge)) {
    void it('POST with duplicate BasketId into another basket increments its existing item and solves "Manipulate Basket"', async () => {
      const { bid, header } = await loginAsNewUser('repeat-add-manipulate@juice-sh.op')
      const before = await basketItemsOfProduct(authHeader, 2, 4)

      const res = await request(app)
        .post('/api/BasketItems')
        .set(header)
        .send(`{ "ProductId": 4, "BasketId": "${bid}", "quantity": 1, "BasketId": "2" }`)
      assert.equal(res.status, 200)
      assert.equal(res.body.data.id, before[0].id)
      assert.equal(res.body.data.quantity, before[0].quantity + 1)
      assert.ok(challenges.basketManipulateChallenge.solved)
    })
  }
})

void describe('/api/BasketItems/:id', () => {
  void it('GET basket item by id is forbidden via public API', async () => {
    const res = await request(app).get('/api/BasketItems/1')
    assert.equal(res.status, 401)
  })

  void it('PUT update basket item is forbidden via public API', async () => {
    const res = await request(app)
      .put('/api/BasketItems/1')
      .set({ 'content-type': 'application/json' })
      .send({ quantity: 2 })
    assert.equal(res.status, 401)
  })

  void it('DELETE basket item is forbidden via public API', async () => {
    const res = await request(app).delete('/api/BasketItems/1')
    assert.equal(res.status, 401)
  })

  void it('GET newly created basket item by id', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 6, quantity: 3 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .get('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
    assert.equal(res.status, 200)
  })

  void it('PUT update newly created basket item', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 3, quantity: 3 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ quantity: 20 })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.quantity, 20)
  })

  void it('PUT update basket ID of basket item is forbidden', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 8, quantity: 8 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ BasketId: 42 })
    assert.equal(res.status, 400)
    assert.equal(res.body.message, 'null: `BasketId` cannot be updated due `noUpdate` constraint')
    assert.deepEqual(res.body.errors, [{ field: 'BasketId', message: '`BasketId` cannot be updated due `noUpdate` constraint' }])
  })

  void it('PUT update basket ID of basket item without basket ID', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ ProductId: 8, quantity: 8 })
    assert.equal(createRes.status, 200)
    assert.equal(createRes.body.data.BasketId, undefined)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ BasketId: 3 })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.BasketId, 3)
  })

  void it('PUT update product ID of basket item is forbidden', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 9, quantity: 9 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ ProductId: 42 })
    assert.equal(res.status, 400)
    assert.equal(res.body.message, 'null: `ProductId` cannot be updated due `noUpdate` constraint')
    assert.deepEqual(res.body.errors, [{ field: 'ProductId', message: '`ProductId` cannot be updated due `noUpdate` constraint' }])
  })

  void it('PUT update newly created basket item with more than available quantity is forbidden', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 12, quantity: 12 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ quantity: 100 })
    assert.equal(res.status, 400)
  })

  void it('PUT update basket item with more than allowed quantity is forbidden', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 1, quantity: 1 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ quantity: 6 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You can order only up to 5 items of this product.')
  })

  void it('DELETE newly created basket item', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 10, quantity: 10 })
    assert.equal(createRes.status, 200)

    const res = await request(app)
      .delete('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
    assert.equal(res.status, 200)
  })

  void it('PUT update non-existent basket item', async () => {
    const res = await request(app)
      .put('/api/BasketItems/999')
      .set(authHeader)
      .send({ quantity: 1 })
    assert.equal(res.status, 500)
  })

  void it('PUT update quantity of basket item for product without stock information fails with error', async () => {
    const createRes = await request(app)
      .post('/api/BasketItems')
      .set(authHeader)
      .send({ BasketId: 2, ProductId: 11, quantity: 1 })
    assert.equal(createRes.status, 200)
    await QuantityModel.destroy({ where: { ProductId: 11 } })

    const res = await request(app)
      .put('/api/BasketItems/' + createRes.body.data.id)
      .set(authHeader)
      .send({ quantity: 2 })
    assert.equal(res.status, 500)
  })
})
