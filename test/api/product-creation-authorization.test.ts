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
import * as db from '../../data/mongodb'
import { UserModel } from '../../models/user'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function registerCustomer () {
  const email = `customer-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  const password = 'example-customer-password'
  await register(app, { email, password })
  const user = await UserModel.findOne({ where: { email } })
  assert.equal(user?.role, 'customer')
  const authentication = await login(app, { email, password })
  return {
    bid: authentication.bid as number,
    authHeader: { Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' }
  }
}

void describe('product catalog writes by an ordinary customer', () => {
  void it('does not publish a customer-created product to the public catalog or product search', async () => {
    const customer = await registerCustomer()
    const marker = `UnlistedJuice${Date.now()}`
    const description = `<iframe src="javascript:alert(\`${marker}\`)">`

    await request(app)
      .post('/api/Products')
      .set(customer.authHeader)
      .send({
        name: marker,
        description,
        price: -12.5,
        deluxePrice: -12.5,
        image: 'apple_juice.jpg'
      })

    const list = await request(app).get('/api/Products')
    assert.equal(list.status, 200)
    const listed = (list.body.data ?? []).filter((product: { name?: string, description?: string }) => {
      return String(product.name).includes(marker) || String(product.description).includes(marker)
    })

    const search = await request(app)
      .get('/rest/products/search')
      .query({ q: marker })
    assert.equal(search.status, 200)
    const hits = (search.body.data ?? []).filter((product: { name?: string, description?: string }) => {
      const name = String(product.name)
      const body = String(product.description)
      return name.includes(marker) || body.includes(marker) || body.includes('<iframe')
    })
    assert.deepEqual({ listed: listed.length, search: hits.length }, { listed: 0, search: 0 })
  })

  void it('does not let an anonymous or customer caller replace a catalog price that checkout charges', async () => {
    const before = await request(app).get('/api/Products/1')
    assert.equal(before.status, 200)
    const originalPrice = Number(before.body.data.price)
    const originalDescription = before.body.data.description
    const customer = await registerCustomer()

    await request(app)
      .put('/api/Products/1')
      .set(jsonHeader)
      .send({
        price: -40,
        description: '<iframe src="javascript:alert(`tamper`)">'
      })
    await request(app)
      .put('/api/Products/1')
      .set(customer.authHeader)
      .send({
        price: -40,
        description: '<iframe src="javascript:alert(`tamper`)">'
      })

    const added = await request(app)
      .post('/api/BasketItems')
      .set(customer.authHeader)
      .send({ ProductId: 1, BasketId: customer.bid, quantity: 1 })
    assert.equal(added.status, 200)

    const checkout = await request(app)
      .post('/rest/basket/' + customer.bid + '/checkout')
      .set(customer.authHeader)
      .send({})
    assert.equal(checkout.status, 200)

    const orders = await db.ordersCollection.find({ orderId: checkout.body.orderConfirmation })
    const line = (Array.isArray(orders) ? orders : []).flatMap((order: { products?: Array<{ id?: number, price?: number }> }) => order.products ?? []).find((product) => product.id === 1)
    assert.ok(line)
    assert.equal(Number(line.price) < 0, false)
    assert.equal(Number(line.price), originalPrice)

    const after = await request(app).get('/api/Products/1')
    assert.equal(Number(after.body.data.price), originalPrice)
    assert.equal(after.body.data.description, originalDescription)
  })
})
