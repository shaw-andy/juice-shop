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
import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'

let app: Express
let authHeader: { Authorization: string, 'content-type': string }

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

  void it('PUT update quantity of basket item for product without stock record fails gracefully', async () => {
    const product = await ProductModel.create({ name: 'Unstocked Juice', description: 'No stock record', price: 1, deluxePrice: 1, image: 'undefined.png' })
    const orphan = await BasketItemModel.create({ BasketId: 2, ProductId: product.id, quantity: 1 })

    const res = await request(app)
      .put('/api/BasketItems/' + orphan.id)
      .set(authHeader)
      .send({ quantity: 2 })
    assert.equal(res.status, 500)
  })
})

void describe('/api/BasketItems repeated addition of the same product', () => {
  let userHeader: { Authorization: string, 'content-type': string }
  let bid: number

  before(async () => {
    const email = 'repeat.add@juice-sh.op'
    const password = 'repeatAdd123'
    await register(app, { email, password })
    const authentication = await login(app, { email, password })
    bid = authentication.bid
    userHeader = {
      Authorization: 'Bearer ' + authentication.token,
      'content-type': 'application/json'
    }
  })

  void it('POST same product twice increments quantity of the existing basket item', async () => {
    const first = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(first.status, 200)

    const second = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 1, quantity: 1 })
    assert.equal(second.status, 200)
    assert.equal(second.body.data.id, first.body.data.id)
    assert.equal(second.body.data.quantity, 2)

    const basket = await request(app)
      .get('/rest/basket/' + bid)
      .set(userHeader)
    assert.equal(basket.status, 200)
    const appleJuiceLines = basket.body.data.Products.filter((product: { id: number }) => product.id === 1)
    assert.equal(appleJuiceLines.length, 1)
    assert.equal(appleJuiceLines[0].BasketItem.quantity, 2)
  })

  void it('POST same product beyond the per-user limit of the combined quantity is forbidden', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 1, quantity: 4 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You can order only up to 5 items of this product.')

    const item = await BasketItemModel.findOne({ where: { BasketId: bid, ProductId: 1 } })
    assert.equal(item?.quantity, 2)
  })

  void it('POST same product up to the per-user limit of the combined quantity is allowed', async () => {
    const res = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 1, quantity: 3 })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.quantity, 5)
  })

  void it('POST same product beyond available stock of the combined quantity is forbidden', async () => {
    const first = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 35, quantity: 5 })
    assert.equal(first.status, 200)

    const res = await request(app)
      .post('/api/BasketItems')
      .set(userHeader)
      .send({ BasketId: bid, ProductId: 35, quantity: 4 })
    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'We are out of stock! Sorry for the inconvenience.')

    const item = await BasketItemModel.findOne({ where: { BasketId: bid, ProductId: 35 } })
    assert.equal(item?.quantity, 5)
  })

  void it('POST same product concurrently results in a single basket item with the summed quantity', async () => {
    const responses = await Promise.all([1, 2, 3].map(async () =>
      await request(app)
        .post('/api/BasketItems')
        .set(userHeader)
        .send({ BasketId: bid, ProductId: 6, quantity: 1 })
    ))
    responses.forEach(res => { assert.equal(res.status, 200) })

    const items = await BasketItemModel.findAll({ where: { BasketId: bid, ProductId: 6 } })
    assert.equal(items.length, 1)
    assert.equal(items[0].quantity, 3)
  })

  if (utils.isChallengeEnabled(challenges.basketManipulateChallenge)) {
    void it('POST with duplicate BasketId still adds the product to the basket of another user', async () => {
      const res = await request(app)
        .post('/api/BasketItems')
        .set(userHeader)
        .send(`{ "ProductId": 14, "BasketId": "${bid}", "quantity": 1, "BasketId": "1" }`)
      assert.equal(res.status, 200)
      assert.equal(String(res.body.data.BasketId), '1')
      assert.equal(challenges.basketManipulateChallenge.solved, true)

      const item = await BasketItemModel.findOne({ where: { BasketId: 1, ProductId: 14 } })
      assert.equal(item?.quantity, 1)
    })
  }
})
