/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import type { Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { WalletModel } from '../../models/wallet'
import { UserModel } from '../../models/user'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { BasketItemModel } from '../../models/basketitem'

// Same fee routes/deluxe.ts subtracts after its balance read.
const DELUXE_FEE = 49
const ITEM_PRICE = 30
const ITEM_QUANTITY = 1
const ITEM_BONUS = Math.round(ITEM_PRICE / 10) * ITEM_QUANTITY
const PLACEHOLDER_PASSWORD = 'placeholder-password'

let app: Express
let sequelize: Sequelize
let productId: number

const orderPdfDir = path.resolve('ftp')

function orderPdfNames (): string[] {
  return fs.readdirSync(orderPdfDir).filter((name) => name.startsWith('order_') && name.endsWith('.pdf'))
}

/**
 * WalletModel.decrement emits `balance = balance - amount` with no balance predicate
 * (sequelize 6.37.8 lib/dialects/abstract/query-generator.js arithmeticQuery).
 * Hold those statements until every overlapping charge has reached the write, so each
 * handler's earlier balance read still observes the pre-charge balance. A second read
 * placed after the check and before this write still sees that same balance.
 * The gate opens on its own if a charge never reaches the write, so a conditional
 * update that skips the subtract is not stuck here.
 */
function holdWalletCharges (until: number) {
  const walletSql: string[] = []
  let arrived = 0
  let opened = false
  let openGate: () => void = () => {}
  const gate = new Promise<void>((resolve) => {
    openGate = resolve
  })
  const release = () => {
    if (opened) return
    opened = true
    openGate()
  }
  const timer = setTimeout(release, 4000)
  const original = sequelize.query
  const charge = /UPDATE\s+`Wallets`\s+SET\s+`balance`=`balance`-\s/i
  sequelize.query = (async function (this: Sequelize, sql: unknown, options?: unknown) {
    const text = typeof sql === 'string' ? sql : ''
    if (/update/i.test(text) && /Wallets/i.test(text)) walletSql.push(text)
    if (charge.test(text)) {
      arrived += 1
      if (arrived >= until) release()
      await gate
    }
    return await original.call(this, sql as string, options as never)
  }) as typeof sequelize.query

  return {
    arrived: () => arrived,
    walletSql: () => walletSql.slice(),
    restore () {
      clearTimeout(timer)
      release()
      sequelize.query = original
    }
  }
}

async function waitForWallet (userId: number) {
  for (let attempt = 0; attempt < 50; attempt++) {
    const wallet = await WalletModel.findOne({ where: { UserId: userId } })
    if (wallet != null) return wallet
    await new Promise((resolve) => { setTimeout(resolve, 20) })
  }
  return await WalletModel.create({ UserId: userId, balance: 0 })
}

async function customerWithBalance (balance: number) {
  const email = `wallet-race-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  const registered = await register(app, { email, password: PLACEHOLDER_PASSWORD })
  const userId = registered.body.data.id as number
  const wallet = await waitForWallet(userId)
  await wallet.update({ balance })
  const authentication = await login(app, { email, password: PLACEHOLDER_PASSWORD })
  const authHeader = {
    Authorization: 'Bearer ' + authentication.token,
    'content-type': 'application/json'
  }
  return { email, userId, basketId: authentication.bid as number, authHeader }
}

async function addItem (authHeader: { Authorization: string, 'content-type': string }, basketId: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(authHeader)
    .send({ BasketId: basketId, ProductId: productId, quantity: ITEM_QUANTITY })
  assert.equal(res.status, 200, `adding the basket item failed: ${res.status} ${JSON.stringify(res.body)}`)
}

function postDeluxe (authHeader: { Authorization: string, 'content-type': string }) {
  return request(app)
    .post('/rest/deluxe-membership')
    .set(authHeader)
    .send({ paymentMode: 'wallet' })
}

function postCheckout (authHeader: { Authorization: string, 'content-type': string }, basketId: number) {
  return request(app)
    .post(`/rest/basket/${basketId}/checkout`)
    .set(authHeader)
    .send({ orderDetails: { paymentId: 'wallet' } })
}

async function walletBalance (userId: number) {
  const wallet = await WalletModel.findOne({ where: { UserId: userId } })
  assert.ok(wallet != null)
  return Number(wallet.balance)
}

async function orderCount (authHeader: { Authorization: string, 'content-type': string }) {
  const res = await request(app).get('/rest/order-history').set(authHeader)
  assert.equal(res.status, 200, `order history failed: ${res.status} ${res.text}`)
  const orders = res.body.data
  assert.ok(Array.isArray(orders))
  return orders.length as number
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
  const product = await ProductModel.create({
    name: 'Wallet race fixture',
    description: 'Priced so one wallet charge fits and two do not.',
    price: ITEM_PRICE,
    deluxePrice: ITEM_PRICE,
    image: 'apple_juice.jpg'
  })
  productId = product.id
  await QuantityModel.create({ ProductId: productId, quantity: 100 })
}, { timeout: 60000 })

void describe('wallet check-then-decrement', () => {
  void it('overlapping deluxe upgrade and checkout cannot both spend one balance', { timeout: 30000 }, async () => {
    const customer = await customerWithBalance(50)
    await addItem(customer.authHeader, customer.basketId)
    const quantityBefore = (await QuantityModel.findOne({ where: { ProductId: productId } }))!.quantity
    const pdfsBefore = new Set(orderPdfNames())
    const ordersBefore = await orderCount(customer.authHeader)
    const hold = holdWalletCharges(2)
    try {
      const [deluxeRes, orderRes] = await Promise.all([
        postDeluxe(customer.authHeader),
        postCheckout(customer.authHeader, customer.basketId)
      ])
      const role = (await UserModel.findByPk(customer.userId))!.role
      const balance = await walletBalance(customer.userId)
      const deluxe = deluxeRes.status === 200 && role === 'deluxe'
      const ordered = orderRes.status === 200
      const detail = `deluxe=${deluxeRes.status} role=${role} order=${orderRes.status} balance=${balance} charges=${hold.arrived()}`
      assert.ok(deluxe || ordered, `a balance that covers either charge must allow one of them (${detail})`)
      assert.ok(!(deluxe && ordered), `one balance must not pay for membership and the basket (${detail})`)
      const expected = 50 - (deluxe ? DELUXE_FEE : 0) - (ordered ? ITEM_PRICE : 0) + (ordered ? ITEM_BONUS : 0)
      assert.equal(balance, expected, detail)
      assert.ok(balance >= 0, detail)
      const newPdfs = orderPdfNames().filter((name) => !pdfsBefore.has(name))
      const quantityAfter = (await QuantityModel.findOne({ where: { ProductId: productId } }))!.quantity
      if (ordered) {
        assert.equal(newPdfs.length, 1, detail)
        assert.equal(quantityAfter, quantityBefore - ITEM_QUANTITY, detail)
        assert.equal(await orderCount(customer.authHeader), ordersBefore + 1, detail)
      } else {
        assert.equal(newPdfs.length, 0, `refused checkout must not leave an order file (${detail})`)
        assert.equal(quantityAfter, quantityBefore, `refused checkout must not change stock (${detail})`)
        assert.equal(await orderCount(customer.authHeader), ordersBefore, detail)
      }
    } finally {
      hold.restore()
    }
  })

  void it('overlapping wallet checkouts cannot both spend one balance', { timeout: 30000 }, async () => {
    const customer = await customerWithBalance(40)
    await addItem(customer.authHeader, customer.basketId)
    const pdfsBefore = new Set(orderPdfNames())
    const ordersBefore = await orderCount(customer.authHeader)
    const hold = holdWalletCharges(2)
    try {
      const [first, second] = await Promise.all([
        postCheckout(customer.authHeader, customer.basketId),
        postCheckout(customer.authHeader, customer.basketId)
      ])
      const successes = [first, second].filter((res) => res.status === 200).length
      const balance = await walletBalance(customer.userId)
      const detail = `statuses=${first.status},${second.status} balance=${balance} charges=${hold.arrived()}`
      assert.equal(successes, 1, `a balance that covers one basket must pay for one order and not both (${detail})`)
      assert.equal(balance, 40 - ITEM_PRICE + ITEM_BONUS, detail)
      assert.ok(balance >= 0, detail)
      const newPdfs = orderPdfNames().filter((name) => !pdfsBefore.has(name))
      assert.equal(newPdfs.length, 1, `a refused checkout must not leave an order file (${detail})`)
      assert.equal(await orderCount(customer.authHeader), ordersBefore + 1, detail)
    } finally {
      hold.restore()
    }
  })

  void it('overlapping deluxe upgrades charge the membership fee once', { timeout: 30000 }, async () => {
    const customer = await customerWithBalance(DELUXE_FEE)
    const hold = holdWalletCharges(2)
    try {
      const [first, second] = await Promise.all([
        postDeluxe(customer.authHeader),
        postDeluxe(customer.authHeader)
      ])
      const role = (await UserModel.findByPk(customer.userId))!.role
      const balance = await walletBalance(customer.userId)
      const detail = `statuses=${first.status},${second.status} role=${role} balance=${balance} charges=${hold.arrived()}`
      assert.equal(role, 'deluxe', detail)
      assert.equal(balance, 0, detail)
      assert.ok([first.status, second.status].includes(200), detail)
    } finally {
      hold.restore()
    }
  })

  void it('a refused wallet checkout does not create an order file or reduce stock', async () => {
    const customer = await customerWithBalance(10)
    await addItem(customer.authHeader, customer.basketId)
    const quantityBefore = (await QuantityModel.findOne({ where: { ProductId: productId } }))!.quantity
    const pdfsBefore = new Set(orderPdfNames())
    const ordersBefore = await orderCount(customer.authHeader)

    const res = await postCheckout(customer.authHeader, customer.basketId)

    const balance = await walletBalance(customer.userId)
    const newPdfs = orderPdfNames().filter((name) => !pdfsBefore.has(name))
    const quantityAfter = (await QuantityModel.findOne({ where: { ProductId: productId } }))!.quantity
    assert.notEqual(res.status, 200)
    assert.equal(balance, 10)
    assert.equal(newPdfs.length, 0)
    assert.equal(quantityAfter, quantityBefore)
    assert.equal(await orderCount(customer.authHeader), ordersBefore)
    const itemsLeft = await BasketItemModel.count({ where: { BasketId: customer.basketId } })
    assert.equal(itemsLeft, 1)
  })

  void it('a refused deluxe wallet upgrade leaves the balance and role unchanged', async () => {
    const customer = await customerWithBalance(10)
    const res = await postDeluxe(customer.authHeader)
    const role = (await UserModel.findByPk(customer.userId))!.role
    const balance = await walletBalance(customer.userId)
    assert.notEqual(res.status, 200)
    assert.equal(role, 'customer')
    assert.equal(balance, 10)
  })
})
