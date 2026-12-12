/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomUUID } from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { BasketItemModel } from '../../models/basketitem'

const PLACEHOLDER_PASSWORD = 'placeholder-password'

interface CartLine {
  ProductId: number
  BasketId: number
  quantity: number
}

interface CustomerSession {
  token: string
  bid: number
}

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

function authHeader (token: string) {
  return {
    Authorization: 'Bearer ' + token,
    'content-type': 'application/json'
  }
}

function sameLine (left: CartLine, right: CartLine) {
  return left.ProductId === right.ProductId &&
    left.BasketId === right.BasketId &&
    left.quantity === right.quantity
}

function cartLines (body: unknown): CartLine[] {
  const lines: CartLine[] = []
  const seen = new Set<unknown>()
  const visit = (node: unknown) => {
    if (node === null || typeof node !== 'object') return
    if (seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      node.forEach(visit)
      return
    }
    const record = node as Record<string, unknown>
    if ('ProductId' in record && 'BasketId' in record && 'quantity' in record) {
      const productId = Number(record.ProductId)
      const basketId = Number(record.BasketId)
      const quantity = Number(record.quantity)
      if (Number.isInteger(productId) && Number.isInteger(basketId) && Number.isInteger(quantity)) {
        lines.push({ ProductId: productId, BasketId: basketId, quantity })
      }
    }
    Object.values(record).forEach(visit)
  }
  visit(body)
  return lines
}

async function openCustomerSession (label: string): Promise<CustomerSession> {
  const email = `${label}-${randomUUID()}@example.test`
  await register(app, { email, password: PLACEHOLDER_PASSWORD })
  const authentication = await login(app, { email, password: PLACEHOLDER_PASSWORD })
  const bid = Number(authentication.bid)
  assert.ok(Number.isInteger(bid) && bid > 0)
  assert.equal(typeof authentication.token, 'string')
  assert.ok((authentication.token as string).length > 0)
  return { token: authentication.token as string, bid }
}

async function addOwnItem (session: CustomerSession, productId: number, quantity: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(authHeader(session.token))
    .send({ BasketId: session.bid, ProductId: productId, quantity })
  assert.equal(res.status, 200)
  const id = Number(res.body?.data?.id)
  assert.ok(Number.isInteger(id) && id > 0)
  const stored = await storedLine(id)
  assert.ok(stored)
  assert.deepEqual(
    { ProductId: stored.ProductId, BasketId: stored.BasketId, quantity: stored.quantity },
    { ProductId: productId, BasketId: session.bid, quantity }
  )
  return id
}

async function storedLine (id: number): Promise<(CartLine & { id: number }) | null> {
  const row = await BasketItemModel.findByPk(id)
  if (!row) return null
  await row.reload()
  return {
    id: row.id,
    ProductId: row.ProductId,
    BasketId: row.BasketId,
    quantity: row.quantity
  }
}

void describe('basket item authorization', () => {
  void it('lists only cart lines from the signed-in customer basket', async () => {
    const caller = await openCustomerSession('cart-caller')
    const other = await openCustomerSession('cart-other')
    const ownLine = { ProductId: 2, BasketId: caller.bid, quantity: 1 }
    const otherLine = { ProductId: 3, BasketId: other.bid, quantity: 1 }
    await addOwnItem(caller, ownLine.ProductId, ownLine.quantity)
    await addOwnItem(other, otherLine.ProductId, otherLine.quantity)

    const res = await request(app)
      .get('/api/BasketItems')
      .set(authHeader(caller.token))

    const lines = cartLines(res.body)
    assert.ok(lines.some(line => sameLine(line, ownLine)))
    assert.equal(lines.some(line => line.BasketId !== caller.bid), false)
    assert.equal(lines.some(line => sameLine(line, otherLine)), false)
  })

  void it('does not list another customer cart when the request names that basket', async () => {
    const caller = await openCustomerSession('cart-filter-caller')
    const other = await openCustomerSession('cart-filter-other')
    const otherLine = { ProductId: 6, BasketId: other.bid, quantity: 1 }
    await addOwnItem(caller, 8, 1)
    await addOwnItem(other, otherLine.ProductId, otherLine.quantity)

    const res = await request(app)
      .get('/api/BasketItems')
      .query({ BasketId: other.bid })
      .set(authHeader(caller.token))

    const lines = cartLines(res.body)
    assert.equal(lines.some(line => line.BasketId === other.bid), false)
    assert.equal(lines.some(line => sameLine(line, otherLine)), false)
  })

  void it('does not return another customer cart line by id', async () => {
    const caller = await openCustomerSession('cart-read-caller')
    const other = await openCustomerSession('cart-read-other')
    const ownLine = { ProductId: 9, BasketId: caller.bid, quantity: 1 }
    const otherLine = { ProductId: 10, BasketId: other.bid, quantity: 1 }
    const ownId = await addOwnItem(caller, ownLine.ProductId, ownLine.quantity)
    const otherId = await addOwnItem(other, otherLine.ProductId, otherLine.quantity)

    const ownRes = await request(app)
      .get('/api/BasketItems/' + ownId)
      .set(authHeader(caller.token))
    const otherRes = await request(app)
      .get('/api/BasketItems/' + otherId)
      .set(authHeader(caller.token))

    assert.ok(cartLines(ownRes.body).some(line => sameLine(line, ownLine)))
    assert.equal(cartLines(otherRes.body).some(line => sameLine(line, otherLine)), false)
    assert.equal(cartLines(otherRes.body).some(line => line.BasketId === other.bid), false)
    const stillThere = await storedLine(otherId)
    assert.ok(stillThere)
    assert.deepEqual(
      { ProductId: stillThere.ProductId, BasketId: stillThere.BasketId, quantity: stillThere.quantity },
      otherLine
    )
  })

  void it('does not update another customer cart line', async () => {
    const caller = await openCustomerSession('cart-update-caller')
    const other = await openCustomerSession('cart-update-other')
    const ownId = await addOwnItem(caller, 3, 1)
    const otherId = await addOwnItem(other, 12, 1)

    const ownUpdate = await request(app)
      .put('/api/BasketItems/' + ownId)
      .set(authHeader(caller.token))
      .send({ quantity: 2 })
    assert.equal(ownUpdate.status < 500, true)
    const ownAfterOwnUpdate = await storedLine(ownId)
    assert.ok(ownAfterOwnUpdate)
    assert.equal(ownAfterOwnUpdate.quantity, 2)
    assert.equal(ownAfterOwnUpdate.BasketId, caller.bid)
    assert.equal(ownAfterOwnUpdate.ProductId, 3)

    const foreignUpdate = await request(app)
      .put('/api/BasketItems/' + otherId)
      .set(authHeader(caller.token))
      .send({ quantity: 2 })

    const otherAfter = await storedLine(otherId)
    const ownAfter = await storedLine(ownId)
    assert.ok(otherAfter)
    assert.equal(otherAfter.quantity, 1)
    assert.equal(otherAfter.BasketId, other.bid)
    assert.equal(otherAfter.ProductId, 12)
    assert.ok(ownAfter)
    assert.equal(ownAfter.quantity, 2)
    assert.equal(ownAfter.BasketId, caller.bid)
    assert.equal(ownAfter.ProductId, 3)
    assert.equal(cartLines(foreignUpdate.body).some(line => line.BasketId === other.bid), false)
  })

  void it('does not delete another customer cart line', async () => {
    const caller = await openCustomerSession('cart-delete-caller')
    const other = await openCustomerSession('cart-delete-other')
    const ownId = await addOwnItem(caller, 24, 1)
    const otherId = await addOwnItem(other, 25, 1)

    const res = await request(app)
      .delete('/api/BasketItems/' + otherId)
      .set(authHeader(caller.token))

    const otherAfter = await storedLine(otherId)
    const ownAfter = await storedLine(ownId)
    assert.ok(otherAfter)
    assert.equal(otherAfter.quantity, 1)
    assert.equal(otherAfter.BasketId, other.bid)
    assert.equal(otherAfter.ProductId, 25)
    assert.ok(ownAfter)
    assert.equal(ownAfter.quantity, 1)
    assert.equal(ownAfter.BasketId, caller.bid)
    assert.equal(ownAfter.ProductId, 24)
    assert.equal(cartLines(res.body).some(line => line.BasketId === other.bid), false)
  })
})
