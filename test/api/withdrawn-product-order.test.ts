/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { BasketItemModel } from '../../models/basketitem'
import * as db from '../../data/mongodb'
import type { Product as ProductConfig } from '../../lib/config.schema'

let app: Express

const customerPassword = 'placeholder-password'

interface CustomerSession {
  bid: number
  authHeader: { Authorization: string, 'content-type': string }
}

interface StoredOrder {
  products?: Array<{ id?: number | string }>
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('soft-deleted product checkout', { concurrency: false }, () => {
  void it('does not record an order or reduce stock when a customer adds a withdrawn product and checks out', async () => {
    const withdrawn = await loadWithdrawnProducts()
    const orderable = []
    for (const product of withdrawn) {
      await assertHiddenFromStorefront(product)
      if (await stockOf(product.id) >= 1) orderable.push(product)
    }
    assert.ok(orderable.some((product) => product.name === seasonalProductName()))
    assert.ok(orderable.some((product) => product.name === unsafeProductName()))

    const session = await openCustomerSession('withdrawn-add@example.test')
    const before = new Map<number, number>()
    const ordersBefore = new Map<number, number>()
    for (const product of orderable) {
      before.set(product.id, await stockOf(product.id))
      ordersBefore.set(product.id, await ordersSelling(product.id))
      await request(app)
        .post('/api/BasketItems')
        .set(session.authHeader)
        .send({ BasketId: session.bid, ProductId: product.id, quantity: 1 })
    }

    await request(app)
      .post('/rest/basket/' + session.bid + '/checkout')
      .set(session.authHeader)
      .send({})

    for (const product of orderable) {
      assert.equal(await stockOf(product.id), before.get(product.id), product.name + ' stock changed after add and checkout')
      assert.equal(await ordersSelling(product.id), ordersBefore.get(product.id), product.name + ' was recorded on an order after add and checkout')
    }
  }, { timeout: 120000 })

  void it('does not record an order or reduce stock when checkout reloads a withdrawn product already in the basket', async () => {
    const withdrawn = await loadWithdrawnProducts()
    const session = await openCustomerSession('withdrawn-seed@example.test')

    for (const product of withdrawn) {
      await BasketItemModel.create({
        ProductId: product.id,
        BasketId: session.bid,
        quantity: 1
      })
    }

    await request(app)
      .get('/rest/basket/' + session.bid)
      .set(session.authHeader)

    const before = new Map<number, number>()
    const ordersBefore = new Map<number, number>()
    for (const product of withdrawn) {
      before.set(product.id, await stockOf(product.id))
      ordersBefore.set(product.id, await ordersSelling(product.id))
    }

    await request(app)
      .post('/rest/basket/' + session.bid + '/checkout')
      .set(session.authHeader)
      .send({})

    for (const product of withdrawn) {
      assert.equal(await stockOf(product.id), before.get(product.id), product.name + ' stock changed when checkout reloaded the basket')
      assert.equal(await ordersSelling(product.id), ordersBefore.get(product.id), product.name + ' was recorded on an order when checkout reloaded the basket')
    }
  }, { timeout: 120000 })

  void it('does not reduce stock when a customer raises the quantity of a withdrawn basket line and checks out', async () => {
    const withdrawn = await loadWithdrawnProducts()
    const session = await openCustomerSession('withdrawn-update@example.test')

    for (const product of withdrawn) {
      const item = await BasketItemModel.create({
        ProductId: product.id,
        BasketId: session.bid,
        quantity: 1
      })
      const before = await stockOf(product.id)
      const ordersBefore = await ordersSelling(product.id)
      const requested = Math.min(before, 3)

      await request(app)
        .put('/api/BasketItems/' + item.id)
        .set(session.authHeader)
        .send({ quantity: requested })

      await request(app)
        .post('/rest/basket/' + session.bid + '/checkout')
        .set(session.authHeader)
        .send({})

      assert.equal(await stockOf(product.id), before, product.name + ' stock changed after a quantity update and checkout')
      assert.equal(await ordersSelling(product.id), ordersBefore, product.name + ' was recorded on an order after a quantity update and checkout')
    }
  }, { timeout: 120000 })
})

async function openCustomerSession (email: string): Promise<CustomerSession> {
  await register(app, { email, password: customerPassword })
  const authentication = await login(app, { email, password: customerPassword })
  return {
    bid: authentication.bid,
    authHeader: {
      Authorization: 'Bearer ' + authentication.token,
      'content-type': 'application/json'
    }
  }
}

async function loadWithdrawnProducts () {
  const configured = config.get<ProductConfig[]>('products')
  const seasonalName = configured.find((product) => product.useForChristmasSpecialChallenge)?.name
  const unsafeName = configured.find((product) => product.keywordsForPastebinDataLeakChallenge)?.name
  const configuredDeletedNames = configured.filter((product) => product.deletedDate).map((product) => product.name)
  assert.ok(seasonalName)
  assert.ok(unsafeName)
  assert.ok(configuredDeletedNames.length > 0)

  const products = await ProductModel.findAll({ paranoid: false })
  const withdrawn = products.filter((product) => product.get('deletedAt') != null)
  const names = new Set(withdrawn.map((product) => product.name))
  assert.ok(names.has(seasonalName), 'seasonal product is not soft-deleted')
  assert.ok(names.has(unsafeName), 'unsafe product is not soft-deleted')
  for (const name of configuredDeletedNames) {
    assert.ok(names.has(name), name + ' is not soft-deleted')
  }

  const targets = withdrawn.filter((product) => {
    return product.name === seasonalName || product.name === unsafeName || configuredDeletedNames.includes(product.name)
  })
  for (const product of targets) {
    const row = await QuantityModel.findOne({ where: { ProductId: product.id } })
    assert.ok(row, product.name + ' has no stock row')
  }
  return targets
}

function seasonalProductName () {
  const configured = config.get<ProductConfig[]>('products')
  const name = configured.find((product) => product.useForChristmasSpecialChallenge)?.name
  assert.ok(name)
  return name
}

function unsafeProductName () {
  const configured = config.get<ProductConfig[]>('products')
  const name = configured.find((product) => product.keywordsForPastebinDataLeakChallenge)?.name
  assert.ok(name)
  return name
}

async function assertHiddenFromStorefront (product: { id: number, name: string }) {
  const listed = await request(app).get('/api/Products')
  assert.equal(listed.status, 200)
  const listedIds = (listed.body.data as Array<{ id: number }>).map((row) => row.id)
  assert.equal(listedIds.includes(product.id), false, product.name + ' is still on the public product list')

  const search = await request(app).get('/rest/products/search').query({ q: product.name })
  assert.equal(search.status, 200)
  const found = (search.body.data as Array<{ id: number }>).some((row) => Number(row.id) === product.id)
  assert.equal(found, false, product.name + ' is still returned by product search')
}

async function stockOf (productId: number) {
  const row = await QuantityModel.findOne({ where: { ProductId: productId } })
  assert.ok(row)
  return row.quantity
}

async function ordersSelling (productId: number) {
  const orders = await db.ordersCollection.find({}) as StoredOrder[]
  const list = Array.isArray(orders) ? orders : []
  return list.filter((order) => {
    return (order.products ?? []).some((line) => Number(line.id) === productId)
  }).length
}
