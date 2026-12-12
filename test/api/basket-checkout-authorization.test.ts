/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import path from 'node:path'
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { BasketItemModel } from '../../models/basketitem'
import { BasketModel } from '../../models/basket'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { WalletModel } from '../../models/wallet'
import * as db from '../../data/mongodb'
import * as security from '../../lib/insecurity'

const placeholderPassword = 'placeholder'

let app: Express
let victimProductId = 0
let callerProductId = 0
const pdfPrefixes: string[] = []

before(async () => {
  const result = await createTestApp()
  app = result.app
  const products = await ProductModel.findAll()
  const priced = []
  for (const product of products) {
    const price = Number(product.price)
    const stock = await QuantityModel.findOne({ where: { ProductId: product.id } })
    if (stock == null) {
      continue
    }
    const limit = stock.limitPerUser
    if (price >= 10 && stock.quantity >= 5 && (limit == null || limit >= 1)) {
      priced.push(product.id)
    }
  }
  assert.ok(priced.length >= 2, 'expected two in-stock products priced high enough to change a wallet')
  victimProductId = priced[0]
  callerProductId = priced[1]
}, { timeout: 120000 })

after(() => {
  if (!fs.existsSync('ftp')) {
    return
  }
  for (const name of fs.readdirSync('ftp')) {
    const matchesCaller = pdfPrefixes.some((prefix) => name.startsWith(`order_${prefix}-`) && name.endsWith('.pdf'))
    if (matchesCaller) {
      fs.unlinkSync(path.join('ftp', name))
    }
  }
})

void describe('basket ownership on checkout', { concurrency: false }, () => {
  void it('rejects checkout of another customer basket when payment is not a wallet', async () => {
    const { caller, victim } = await openTwoCustomers()
    await addOwnItem(victim, victimProductId)
    await addOwnItem(caller, callerProductId)
    const beforeEffects = await effects(caller, victim)

    const res = await request(app)
      .post(`/rest/basket/${victim.bid}/checkout`)
      .set(caller.header)
      .send({ UserId: victim.userId, orderDetails: { paymentId: 'card' } })

    assert.deepEqual(await effects(caller, victim), beforeEffects)
    assert.equal(res.status, 403)
    assert.equal(res.body.orderConfirmation, undefined)
  })

  void it('rejects checkout of another customer basket when payment is the caller wallet', async () => {
    const { caller, victim } = await openTwoCustomers()
    await addOwnItem(victim, victimProductId)
    await addOwnItem(caller, callerProductId)
    await WalletModel.update({ balance: 100000 }, { where: { UserId: caller.userId } })
    const beforeEffects = await effects(caller, victim)

    const res = await request(app)
      .post(`/rest/basket/${victim.bid}/checkout`)
      .set(caller.header)
      .send({ UserId: victim.userId, orderDetails: { paymentId: 'wallet' } })

    assert.deepEqual(await effects(caller, victim), beforeEffects)
    assert.equal(res.status, 403)
    assert.equal(res.body.orderConfirmation, undefined)
  })

  void it('rejects a coupon written onto another customer basket', async () => {
    const { caller, victim } = await openTwoCustomers()
    const original = security.generateCoupon(15)
    const replacement = security.generateCoupon(20)
    const applied = await request(app)
      .put(`/rest/basket/${victim.bid}/coupon/${encodeURIComponent(original)}`)
      .set(victim.header)
    assert.equal(applied.status, 200)
    const beforeEffects = await effects(caller, victim)

    const res = await request(app)
      .put(`/rest/basket/${victim.bid}/coupon/${encodeURIComponent(replacement)}`)
      .set(caller.header)
      .send({ UserId: victim.userId })

    assert.deepEqual(await effects(caller, victim), beforeEffects)
    assert.equal(res.status, 403)
    const basket = await BasketModel.findByPk(victim.bid)
    assert.equal(basket?.coupon, original)
  })

  void it('rejects reading another customer basket', async () => {
    const { caller, victim } = await openTwoCustomers()
    await addOwnItem(victim, victimProductId)
    const beforeEffects = await effects(caller, victim)

    const res = await request(app)
      .get(`/rest/basket/${victim.bid}`)
      .set(caller.header)

    assert.deepEqual(await effects(caller, victim), beforeEffects)
    assert.equal(res.status, 403)
    assert.notEqual(res.body?.data?.id, victim.bid)
  })

  void it('checks out only the basket stored for the authenticated customer', async () => {
    const { caller, victim } = await openTwoCustomers()
    await addOwnItem(victim, victimProductId)
    await addOwnItem(caller, callerProductId)
    const victimBefore = await lines(victim.bid)
    const victimStockBefore = await stock(victimProductId)

    const res = await request(app)
      .post(`/rest/basket/${caller.bid}/checkout`)
      .set(caller.header)
      .send({ UserId: victim.userId, orderDetails: { paymentId: 'card' } })

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.orderConfirmation, 'string')
    assert.deepEqual(await lines(victim.bid), victimBefore)
    assert.equal(await stock(victimProductId), victimStockBefore)
    assert.deepEqual(await lines(caller.bid), [])
    const orders = await ordersFor(caller.email)
    assert.equal(orders.length, 1)
    assert.equal(orders[0].products.some((product: { id: number }) => product.id === callerProductId), true)
    assert.equal(orders[0].products.some((product: { id: number }) => product.id === victimProductId), false)
  })

  void it('returns the caller basket and accepts a coupon on that same basket', async () => {
    const { caller, victim } = await openTwoCustomers()
    await addOwnItem(caller, callerProductId)
    await addOwnItem(victim, victimProductId)
    const coupon = security.generateCoupon(15)

    const read = await request(app)
      .get(`/rest/basket/${caller.bid}`)
      .set(caller.header)
    assert.equal(read.status, 200)
    assert.equal(read.body.data.id, caller.bid)
    assert.equal(read.body.data.Products.some((product: { id: number }) => product.id === callerProductId), true)
    assert.equal(read.body.data.Products.some((product: { id: number }) => product.id === victimProductId), false)

    const applied = await request(app)
      .put(`/rest/basket/${caller.bid}/coupon/${encodeURIComponent(coupon)}`)
      .set(caller.header)
      .send({ UserId: victim.userId })
    assert.equal(applied.status, 200)
    assert.equal(applied.body.discount, 15)
    const basket = await BasketModel.findByPk(caller.bid)
    assert.equal(basket?.coupon, coupon)
    const victimBasket = await BasketModel.findByPk(victim.bid)
    assert.equal(victimBasket?.coupon ?? null, null)
  })
})

interface Customer {
  email: string
  userId: number
  bid: number
  header: { Authorization: string, 'content-type': string }
}

async function openTwoCustomers () {
  const caller = await openCustomer('caller')
  const victim = await openCustomer('victim')
  assert.notEqual(caller.bid, victim.bid)
  assert.notEqual(caller.userId, victim.userId)
  const callerBasket = await BasketModel.findByPk(caller.bid)
  const victimBasket = await BasketModel.findByPk(victim.bid)
  assert.equal(callerBasket?.UserId, caller.userId)
  assert.equal(victimBasket?.UserId, victim.userId)
  return { caller, victim }
}

async function openCustomer (role: string): Promise<Customer> {
  const email = `basket-${role}-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const registered = await register(app, { email, password: placeholderPassword })
  const userId = registered.body.data.id
  const authentication = await login(app, { email, password: placeholderPassword })
  pdfPrefixes.push(security.hash(email).slice(0, 4))
  const existing = await WalletModel.findOne({ where: { UserId: userId } })
  if (existing == null) {
    await WalletModel.create({ UserId: userId, balance: 0 })
  }
  return {
    email,
    userId,
    bid: authentication.bid,
    header: { Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' }
  }
}

async function addOwnItem (customer: Customer, productId: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(customer.header)
    .send({ BasketId: customer.bid, ProductId: productId, quantity: 1 })
  assert.equal(res.status, 200)
}

async function lines (basketId: number) {
  const items = await BasketItemModel.findAll({ where: { BasketId: basketId }, order: [['ProductId', 'ASC']] })
  return items.map((item) => ({ ProductId: item.ProductId, quantity: item.quantity }))
}

async function stock (productId: number) {
  const row = await QuantityModel.findOne({ where: { ProductId: productId } })
  return row == null ? null : Number(row.quantity)
}

async function ordersFor (email: string) {
  const storedEmail = email.replace(/[aeiou]/gi, '*')
  const orders = await db.ordersCollection.find({ email: storedEmail })
  return Array.isArray(orders) ? orders : []
}

async function effects (caller: Customer, victim: Customer) {
  const callerWallet = await WalletModel.findOne({ where: { UserId: caller.userId } })
  const victimWallet = await WalletModel.findOne({ where: { UserId: victim.userId } })
  const callerBasket = await BasketModel.findByPk(caller.bid)
  const victimBasket = await BasketModel.findByPk(victim.bid)
  const callerOrders = await ordersFor(caller.email)
  const victimOrders = await ordersFor(victim.email)
  return {
    callerLines: await lines(caller.bid),
    victimLines: await lines(victim.bid),
    callerStock: await stock(callerProductId),
    victimStock: await stock(victimProductId),
    callerBalance: callerWallet == null ? null : Number(callerWallet.balance),
    victimBalance: victimWallet == null ? null : Number(victimWallet.balance),
    callerCoupon: callerBasket?.coupon ?? null,
    victimCoupon: victimBasket?.coupon ?? null,
    callerOrders: callerOrders.length,
    victimOrders: victimOrders.length,
    callerPdfs: pdfsFor(caller.email),
    victimPdfs: pdfsFor(victim.email)
  }
}

function pdfsFor (email: string) {
  const prefix = security.hash(email).slice(0, 4)
  if (!fs.existsSync('ftp')) {
    return []
  }
  return fs.readdirSync('ftp').filter((name) => name.startsWith(`order_${prefix}-`) && name.endsWith('.pdf')).sort()
}
