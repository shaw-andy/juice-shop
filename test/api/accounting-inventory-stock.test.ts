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

function finiteQuantity (value: unknown): boolean {
  if (typeof value === 'number') {
    return Number.isFinite(value)
  }
  if (typeof value === 'string' && value.trim() !== '') {
    return Number.isFinite(Number(value))
  }
  return false
}

void describe('accounting inventory stock for customer-created products', () => {
  void it('gives every product returned by catalog search a finite stock quantity after a customer creates one', async () => {
    const email = `inventory-${Date.now()}@example.com`
    const password = 'placeholder-password'
    const name = `Inventory Gap ${Date.now()}`

    const registration = await register(app, { email, password })
    assert.equal(registration.body?.data?.role, 'customer')

    const { token } = await login(app, { email, password })
    const auth = { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }

    const created = await request(app)
      .post('/api/Products')
      .set(auth)
      .send({
        name,
        description: 'A normal catalog product.',
        price: 1.25
      })
    assert.equal(created.status, 201)
    const productId = created.body?.data?.id
    assert.equal(typeof productId, 'number')

    const search = await request(app)
      .get('/rest/products/search')
      .query({ q: '' })
    assert.equal(search.status, 200)
    const products = search.body?.data
    assert.ok(Array.isArray(products))
    const listed = products.find((product: { id: unknown }) => Number(product.id) === Number(productId))
    assert.ok(listed, 'product search used by the accounting page returns the new product')

    const stock = await request(app)
      .get('/api/Quantitys')
      .set(auth)
    assert.equal(stock.status, 200)
    const quantities = stock.body?.data
    assert.ok(Array.isArray(quantities))

    const row = quantities.find((item: { ProductId: unknown }) => Number(item.ProductId) === Number(productId))
    assert.ok(row, 'the new product has a stock row')
    assert.equal(finiteQuantity(row.quantity), true)

    const again = await request(app)
      .get('/rest/products/search')
      .query({ q: '' })
    const stillListed = again.body?.data?.find((product: { id: unknown }) => Number(product.id) === Number(productId))
    assert.ok(stillListed, 'the product is still in catalog search on a later read')
    const stockAgain = await request(app).get('/api/Quantitys').set(auth)
    const rowAgain = stockAgain.body?.data?.find((item: { ProductId: unknown }) => Number(item.ProductId) === Number(productId))
    assert.equal(finiteQuantity(rowAgain?.quantity), true)
  })
})
