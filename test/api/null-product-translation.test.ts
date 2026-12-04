/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { ProductModel } from '../../models/product'
import { UserModel } from '../../models/user'
import { BasketModel } from '../../models/basket'
import { BasketItemModel } from '../../models/basketitem'
import * as security from '../../lib/insecurity'

let app: Express
let productId: number
let originalName: string
let originalDescription: string

const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
  const product = await ProductModel.findOne({ order: [['id', 'ASC']] })
  if (product == null || typeof product.name !== 'string' || product.name.length === 0 || typeof product.description !== 'string') {
    throw new Error('expected a seeded product with a non-empty string name and a string description')
  }
  productId = product.id
  originalName = product.name
  originalDescription = product.description
}, { timeout: 60000 })

async function restoreProduct (): Promise<void> {
  await ProductModel.sequelize!.query(
    'UPDATE Products SET name = :name, description = :description WHERE id = :id',
    { replacements: { name: originalName, description: originalDescription, id: productId } }
  )
}

async function readProduct (): Promise<{ name: string | null, description: string | null }> {
  const product = await ProductModel.findByPk(productId)
  return {
    name: product?.name ?? null,
    description: product?.description ?? null
  }
}

async function tryStoreNull (column: 'name' | 'description'): Promise<boolean> {
  try {
    await ProductModel.sequelize!.query(
      `UPDATE Products SET ${column} = NULL WHERE id = :id`,
      { replacements: { id: productId } }
    )
  } catch {
    return false
  }
  const stored = await readProduct()
  return stored[column] === null
}

async function assertCatalogHealthy (): Promise<void> {
  const res = await request(app).get('/api/Products')
  assert.equal(res.status, 200)
  assert.ok(res.headers['content-type']?.includes('application/json'))
  assert.ok(Array.isArray(res.body.data))
  assert.ok(res.body.data.length > 1)
  const listed = res.body.data.find((product: { id: number }) => product.id === productId)
  assert.ok(listed)
  for (const product of res.body.data) {
    if (product.id === productId && (product.name == null || product.description == null)) {
      continue
    }
    assert.equal(typeof product.name, 'string')
    assert.ok(product.name.length > 0)
    assert.equal(typeof product.description, 'string')
  }
}

function orderPdfNames (): string[] {
  return fs.readdirSync('ftp').filter((name) => name.startsWith('order_') && name.endsWith('.pdf'))
}

function removeNewOrderPdfs (before: string[]): void {
  for (const name of orderPdfNames()) {
    if (!before.includes(name)) {
      fs.unlinkSync(path.join('ftp', name))
    }
  }
}

async function customerAuth (): Promise<{ Authorization: string, 'content-type': string }> {
  const user = await UserModel.findOne({
    where: { role: 'customer' },
    attributes: ['id', 'email', 'role']
  })
  if (user == null) {
    throw new Error('expected a seeded customer')
  }
  const basket = await BasketModel.create({ UserId: user.id })
  const identity = { id: user.id, email: user.email, role: user.role }
  const token = security.authorize({ data: identity, bid: basket.id })
  security.authenticatedUsers.put(token, { data: identity, bid: basket.id } as never)
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

void describe('null product translation denial of service', { concurrency: 1 }, () => {
  void it('still accepts a non-empty string product name without credentials', async () => {
    const renamed = originalName + ' renamed'
    try {
      const res = await request(app)
        .put('/api/Products/' + productId)
        .set(jsonHeader)
        .send({ name: renamed })
      assert.equal(res.status, 200)
      assert.equal((await readProduct()).name, renamed)
      await assertCatalogHealthy()
    } finally {
      await restoreProduct()
    }
  })

  void it('rejects an anonymous null product name before it is stored', async () => {
    try {
      const res = await request(app)
        .put('/api/Products/' + productId)
        .set(jsonHeader)
        .send({ name: null })
      assert.equal(res.status, 400)
      assert.equal((await readProduct()).name, originalName)
      await assertCatalogHealthy()
    } finally {
      await restoreProduct()
    }
  })

  void it('rejects an anonymous null product description before it is stored', async () => {
    try {
      const res = await request(app)
        .put('/api/Products/' + productId)
        .set(jsonHeader)
        .send({ description: null })
      assert.equal(res.status, 400)
      assert.equal((await readProduct()).description, originalDescription)
      await assertCatalogHealthy()
    } finally {
      await restoreProduct()
    }
  })

  void it('rejects a null product name from an ordinary customer before it is stored', async () => {
    const authHeader = await customerAuth()
    try {
      const renamed = originalName + ' customer'
      const allowed = await request(app)
        .put('/api/Products/' + productId)
        .set(authHeader)
        .send({ name: renamed })
      assert.equal(allowed.status, 200)
      assert.equal((await readProduct()).name, renamed)

      const res = await request(app)
        .put('/api/Products/' + productId)
        .set(authHeader)
        .send({ name: null })
      assert.equal(res.status, 400)
      assert.equal((await readProduct()).name, renamed)
      await assertCatalogHealthy()
    } finally {
      await restoreProduct()
    }
  })

  void it('lists the catalog when a product name is null', async () => {
    try {
      await tryStoreNull('name')
      await assertCatalogHealthy()
      const res = await request(app).get('/api/Products/' + productId)
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.equal(res.body.status, 'success')
      assert.equal(res.body.data.id, productId)
    } finally {
      await restoreProduct()
    }
  })

  void it('lists the catalog when a product description is null', async () => {
    try {
      await tryStoreNull('description')
      await assertCatalogHealthy()
      const res = await request(app).get('/api/Products/' + productId)
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.equal(res.body.data.id, productId)
    } finally {
      await restoreProduct()
    }
  })

  void it('searches products when a product name is null', async () => {
    const needle = (originalDescription.match(/[A-Za-z]{5,}/) ?? ['Juice'])[0]
    try {
      await tryStoreNull('name')
      const res = await request(app).get('/rest/products/search').query({ q: needle })
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.ok(Array.isArray(res.body.data))
      assert.ok(res.body.data.some((product: { id: number }) => product.id === productId))
    } finally {
      await restoreProduct()
    }
  })

  void it('searches products when a product description is null', async () => {
    const needle = (originalName.match(/[A-Za-z]{4,}/) ?? ['Apple'])[0]
    try {
      await tryStoreNull('description')
      const res = await request(app).get('/rest/products/search').query({ q: needle })
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.ok(Array.isArray(res.body.data))
      assert.ok(res.body.data.some((product: { id: number }) => product.id === productId))
    } finally {
      await restoreProduct()
    }
  })

  void it('returns a basket when a contained product name is null', async () => {
    const authHeader = await customerAuth()
    const basketId = security.authenticatedUsers.from({ headers: { authorization: authHeader.Authorization } } as never)?.bid
    assert.equal(typeof basketId, 'number')
    await BasketItemModel.create({ ProductId: productId, BasketId: basketId as number, quantity: 1 })
    try {
      await tryStoreNull('name')
      const res = await request(app).get('/rest/basket/' + String(basketId)).set(authHeader)
      assert.equal(res.status, 200)
      assert.ok(res.headers['content-type']?.includes('application/json'))
      assert.ok(Array.isArray(res.body.data.Products))
      assert.ok(res.body.data.Products.some((product: { id: number }) => product.id === productId))
    } finally {
      await restoreProduct()
    }
  })

  void it('checks out a basket when a contained product name is null', async () => {
    const authHeader = await customerAuth()
    const basketId = security.authenticatedUsers.from({ headers: { authorization: authHeader.Authorization } } as never)?.bid
    assert.equal(typeof basketId, 'number')
    await BasketItemModel.create({ ProductId: productId, BasketId: basketId as number, quantity: 1 })
    const pdfsBefore = orderPdfNames()
    try {
      await tryStoreNull('name')
      const res = await request(app).post('/rest/basket/' + String(basketId) + '/checkout').set(authHeader)
      assert.equal(res.status, 200)
      assert.equal(typeof res.body.orderConfirmation, 'string')
      assert.ok(res.body.orderConfirmation.length > 0)
    } finally {
      removeNewOrderPdfs(pdfsBefore)
      await restoreProduct()
    }
  })
})
