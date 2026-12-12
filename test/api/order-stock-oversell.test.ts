/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { describe, it, before } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { QuantityModel } from '../../models/quantity'
import { BasketItemModel } from '../../models/basketitem'
import { ordersCollection } from '../../data/mongodb'

const PRODUCT_ID = 1
const PLACEHOLDER_PASSWORD = 'placeholder-password'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('checkout stock', { concurrency: false }, () => {
  void it('refuses a basket whose quantity no longer fits after the add-to-basket stock check', async (t) => {
    const buyer = await customer('oversell-held@juice-sh.op')
    const later = await customer('oversell-later@juice-sh.op')
    await setStock(5)
    const added = await addItem(buyer, 5)
    assert.equal(added.status, 200, added.text)
    await setStock(1)

    const opened = trackOrderPdfs(t)
    try {
      const res = await checkout(buyer)
      const orders = await ordersFor(buyer.email)
      const stock = await stockOf()
      const sold = unitsOf(orders)
      assert.ok(res.status >= 400, `checkout of 5 against remaining stock 1 returned ${res.status} stock=${stock} sold=${sold} pdfs=${opened.length}: ${res.text}`)
      assert.equal(sold, 0)
      assert.equal(stock, 1)
      assert.equal(opened.length, 0)
      assert.equal(await linesIn(buyer.bid), 1)
      const laterAdd = await addItem(later, 1)
      assert.equal(laterAdd.status, 200, laterAdd.text)
    } finally {
      removeFiles(opened)
    }
  })

  void it('sells the last unit only once when two customers check out together', async (t) => {
    const first = await customer('oversell-race-a@juice-sh.op')
    const second = await customer('oversell-race-b@juice-sh.op')
    await setStock(1)
    assert.equal((await addItem(first, 1)).status, 200)
    assert.equal((await addItem(second, 1)).status, 200)

    const opened = trackOrderPdfs(t)
    const reads = overlapStockReads(t)
    try {
      const [left, right] = await Promise.all([checkout(first), checkout(second)])
      reads.stop()
      const sold = unitsOf(await ordersFor(first.email)) + unitsOf(await ordersFor(second.email))
      const stock = await stockOf()
      const accepted = [left, right].filter((res) => res.status === 200 && res.body?.orderConfirmation)
      assert.equal(sold, 1, `sold ${sold} from stock 1, stock now ${stock}, pdfs ${opened.length} (${left.status}/${right.status})`)
      assert.equal(stock, 0)
      assert.equal(accepted.length, 1)
      assert.equal(opened.length, 1, opened.join(','))
      const rejected = left.status === 200 && left.body?.orderConfirmation ? second : first
      assert.equal(await linesIn(rejected.bid), 1)
    } finally {
      reads.stop()
      removeFiles(opened)
    }
  })

  void it('sells one basket only once when two checkouts overlap before its lines are removed', async (t) => {
    const buyer = await customer('oversell-double@juice-sh.op')
    await setStock(2)
    assert.equal((await addItem(buyer, 2)).status, 200)

    const opened = trackOrderPdfs(t)
    const reads = overlapStockReads(t)
    try {
      const [left, right] = await Promise.all([checkout(buyer), checkout(buyer)])
      reads.stop()
      const orders = await ordersFor(buyer.email)
      const stock = await stockOf()
      const accepted = [left, right].filter((res) => res.status === 200 && res.body?.orderConfirmation)
      assert.equal(orders.length, 1, `stored ${orders.length} orders, stock now ${stock}, units ${unitsOf(orders)}, pdfs ${opened.length} (${left.status}/${right.status})`)
      assert.equal(unitsOf(orders), 2)
      assert.equal(stock, 0)
      assert.equal(accepted.length, 1)
      assert.equal(opened.length, 1, opened.join(','))
    } finally {
      reads.stop()
      removeFiles(opened)
    }
  })
})

interface Customer {
  email: string
  bid: number
  header: { Authorization: string, 'content-type': string }
}

async function customer (email: string): Promise<Customer> {
  await register(app, { email, password: PLACEHOLDER_PASSWORD })
  const auth = await login(app, { email, password: PLACEHOLDER_PASSWORD })
  return {
    email,
    bid: auth.bid,
    header: { Authorization: 'Bearer ' + auth.token, 'content-type': 'application/json' }
  }
}

function addItem (buyer: Customer, quantity: number) {
  return request(app)
    .post('/api/BasketItems')
    .set(buyer.header)
    .send({ BasketId: buyer.bid, ProductId: PRODUCT_ID, quantity })
}

function checkout (buyer: Customer) {
  return request(app)
    .post(`/rest/basket/${buyer.bid}/checkout`)
    .set(buyer.header)
    .send({})
}

async function setStock (quantity: number) {
  const [updated] = await QuantityModel.update({ quantity }, { where: { ProductId: PRODUCT_ID } })
  assert.equal(updated, 1)
}

async function stockOf () {
  const row = await QuantityModel.findOne({ where: { ProductId: PRODUCT_ID } })
  assert.ok(row)
  return row.quantity
}

async function linesIn (basketId: number) {
  return await BasketItemModel.count({ where: { BasketId: basketId, ProductId: PRODUCT_ID } })
}

interface StoredOrder {
  orderId?: string
  products?: Array<{ id?: number, quantity?: number }>
}

async function ordersFor (email: string): Promise<StoredOrder[]> {
  return await ordersCollection.find({ email: email.replace(/[aeiou]/gi, '*') })
}

function unitsOf (orders: StoredOrder[]) {
  let units = 0
  for (const order of orders) {
    for (const product of order.products ?? []) {
      if (Number(product.id) === PRODUCT_ID) units += Number(product.quantity)
    }
  }
  return units
}

// Keep every stock read at the quantity seen by the first checkout until both
// checkouts have loaded it. A later lookup that still stores `read - quantity`
// fails. A conditional update that does not trust the loaded value is not delayed.
function overlapStockReads (t: TestContext) {
  const original = QuantityModel.findOne.bind(QuantityModel)
  let reads = 0
  let hold = true
  let seen: number | undefined
  let release: () => void = () => {}
  const bothRead = new Promise<void>((resolve) => { release = resolve })
  t.mock.method(QuantityModel, 'findOne', async (options?: { where?: { ProductId?: number } }) => {
    const row = await original(options)
    if (!hold || options?.where?.ProductId !== PRODUCT_ID || row == null) return row
    if (seen === undefined) seen = row.quantity
    row.quantity = seen
    reads += 1
    if (reads >= 2) release()
    if (reads <= 2) {
      await Promise.race([
        bothRead,
        new Promise<void>((resolve) => setTimeout(resolve, 5000))
      ])
    }
    row.quantity = seen
    return row
  })
  return { stop () { hold = false } }
}

function trackOrderPdfs (t: TestContext) {
  const opened: string[] = []
  const original = fs.createWriteStream.bind(fs)
  t.mock.method(fs, 'createWriteStream', (filePath: fs.PathLike, options?: unknown) => {
    const name = String(filePath)
    if (name.includes('order_') && name.endsWith('.pdf')) opened.push(name)
    return original(filePath, options as fs.WriteStream)
  })
  return opened
}

function removeFiles (paths: string[]) {
  for (const filePath of paths) fs.rmSync(filePath, { force: true })
}
