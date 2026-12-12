/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { BasketItemModel } from '../../models/basketitem'
import { CardModel } from '../../models/card'
import { DeliveryModel } from '../../models/delivery'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'
import * as db from '../../data/mongodb'

const placeholderPassword = 'placeholder-password'

let app: Express
let customerSeq = 0
let eggfruitId = 0
let hoodieId = 0
let fastDeliveryId = 0
let ftpAtStart = new Set<string>()

interface Session {
  email: string
  userId: number
  basketId: number
  header: { Authorization: string, 'content-type': string }
}

interface CheckoutEffects {
  stock: number
  balance: number
  orders: number
  files: Set<string>
  items: number
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  const eggfruit = await ProductModel.findOne({ where: { name: 'Eggfruit Juice (500ml)' } })
  const hoodie = await ProductModel.findOne({ where: { name: 'OWASP Juice Shop Hoodie' } })
  const delivery = await DeliveryModel.findOne({ where: { name: 'One Day Delivery' } })
  if (eggfruit == null || hoodie == null || delivery == null) {
    throw new Error('checkout payment fixtures were not seeded')
  }
  eggfruitId = eggfruit.id
  hoodieId = hoodie.id
  fastDeliveryId = delivery.id
  await QuantityModel.update({ quantity: 1000 }, { where: { ProductId: [eggfruitId, hoodieId] } })
  ftpAtStart = new Set(fs.readdirSync('ftp'))
}, { timeout: 60000 })

after(() => {
  for (const name of fs.readdirSync('ftp')) {
    if (!ftpAtStart.has(name) && name.startsWith('order_') && name.endsWith('.pdf')) {
      fs.unlinkSync(path.join('ftp', name))
    }
  }
})

async function openCustomer (): Promise<Session> {
  customerSeq += 1
  const email = `checkout-${customerSeq}@juice-sh.op`
  await register(app, { email, password: placeholderPassword })
  const authentication = await login(app, { email, password: placeholderPassword })
  const user = await UserModel.findOne({ where: { email } })
  if (user == null) {
    throw new Error(`missing user for ${email}`)
  }
  for (let attempt = 0; attempt < 50; attempt++) {
    const wallet = await WalletModel.findOne({ where: { UserId: user.id } })
    if (wallet != null) {
      return {
        email,
        userId: user.id,
        basketId: Number(authentication.bid),
        header: {
          Authorization: 'Bearer ' + authentication.token,
          'content-type': 'application/json'
        }
      }
    }
    await new Promise((resolve) => { setTimeout(resolve, 20) })
  }
  throw new Error(`wallet missing for user ${user.id}`)
}

async function addProduct (session: Session, productId: number, quantity: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(session.header)
    .send({ BasketId: session.basketId, ProductId: productId, quantity })
  assert.equal(res.status, 200, res.text)
}

async function orderCount (): Promise<number> {
  const orders: unknown = await db.ordersCollection.find({})
  if (!Array.isArray(orders)) {
    throw new Error('orders collection did not return a list')
  }
  return orders.length
}

async function effects (productId: number, session: Session): Promise<CheckoutEffects> {
  const quantityRow = await QuantityModel.findOne({ where: { ProductId: productId } })
  const wallet = await WalletModel.findOne({ where: { UserId: session.userId } })
  return {
    stock: Number(quantityRow?.quantity),
    balance: Number(wallet?.balance ?? NaN),
    orders: await orderCount(),
    files: new Set(fs.readdirSync('ftp')),
    items: await BasketItemModel.count({ where: { BasketId: session.basketId } })
  }
}

function newFiles (before: Set<string>): string[] {
  return fs.readdirSync('ftp').filter((name) => !before.has(name))
}

function assertRejected (res: Response, before: CheckoutEffects, after: CheckoutEffects) {
  assert.ok(res.status >= 400, `expected the checkout to be refused, got ${res.status}`)
  assert.equal(res.body?.orderConfirmation, undefined)
  assert.equal(after.stock, before.stock)
  assert.equal(after.balance, before.balance)
  assert.ok(after.balance >= 0)
  assert.equal(after.orders, before.orders)
  assert.deepEqual(newFiles(before.files), [])
  assert.equal(after.items, before.items)
  assert.ok(after.items >= 1)
}

async function place (session: Session, body: Record<string, unknown>) {
  return await request(app)
    .post('/rest/basket/' + session.basketId + '/checkout')
    .set(session.header)
    .send(body)
}

async function rejectUnpaid (body: Record<string, unknown>) {
  const session = await openCustomer()
  await addProduct(session, eggfruitId, 1)
  const before = await effects(eggfruitId, session)
  const res = await place(session, body)
  const afterEffects = await effects(eggfruitId, session)
  assertRejected(res, before, afterEffects)
}

const unpaidBodies: Array<[string, Record<string, unknown>]> = [
  ['order details are omitted', {}],
  ['payment id is an empty string', { orderDetails: { paymentId: '' } }],
  ['payment id is null', { orderDetails: { paymentId: null } }],
  ['payment id is not a saved card', { orderDetails: { paymentId: '0' } }],
  ['payment id is an unrecognized value', { orderDetails: { paymentId: 'card' } }]
]

void describe('POST /rest/basket/:id/checkout payment', () => {
  void it('refuses anonymous checkout', async () => {
    const res = await request(app).post('/rest/basket/1/checkout').send({ orderDetails: { paymentId: '' } })
    assert.equal(res.status, 401)
  })

  for (const [name, body] of unpaidBodies) {
    void it(`refuses checkout when ${name}`, async () => {
      await rejectUnpaid(body)
    })
  }

  void it('refuses checkout that quotes another customer card', async () => {
    const owner = await openCustomer()
    const cardRes = await request(app)
      .post('/api/Cards')
      .set(owner.header)
      .send({ fullName: 'Owner', cardNum: 4111111111111111, expMonth: 12, expYear: 2085 })
    assert.equal(cardRes.status, 201, cardRes.text)
    const cardId = cardRes.body.data.id as number
    const owned = await CardModel.findOne({ where: { id: cardId, UserId: owner.userId } })
    assert.ok(owned != null)

    const buyer = await openCustomer()
    await addProduct(buyer, eggfruitId, 1)
    const before = await effects(eggfruitId, buyer)
    const ownerBalance = Number((await WalletModel.findOne({ where: { UserId: owner.userId } }))?.balance)
    for (const paymentId of [cardId, String(cardId)]) {
      const res = await place(buyer, { orderDetails: { paymentId } })
      const afterEffects = await effects(eggfruitId, buyer)
      assertRejected(res, before, afterEffects)
      assert.equal(Number((await WalletModel.findOne({ where: { UserId: owner.userId } }))?.balance), ownerBalance)
    }
  })

  void it('refuses a wallet checkout that cannot cover the merchandise and delivery, before stock or files change', async () => {
    const session = await openCustomer()
    await WalletModel.update({ balance: 9 }, { where: { UserId: session.userId } })
    await addProduct(session, eggfruitId, 1)
    const before = await effects(eggfruitId, session)
    assert.equal(before.balance, 9)
    const res = await place(session, {
      orderDetails: { paymentId: 'wallet', deliveryMethodId: fastDeliveryId }
    })
    const afterEffects = await effects(eggfruitId, session)
    assertRejected(res, before, afterEffects)
  })

  void it('does not let a repeated unpaid checkout reduce stock or fund the wallet', async () => {
    const session = await openCustomer()
    await addProduct(session, eggfruitId, 1)
    const before = await effects(eggfruitId, session)
    const first = await place(session, { orderDetails: { paymentId: '' } })
    const second = await place(session, { orderDetails: { paymentId: '' } })
    const afterEffects = await effects(eggfruitId, session)
    assertRejected(first, before, afterEffects)
    assertRejected(second, before, afterEffects)
  })

  void it('does not credit bonus from an unpaid checkout that would pay for deluxe membership', async () => {
    const product = await ProductModel.findOne({ where: { id: hoodieId } })
    if (product == null) {
      throw new Error('missing hoodie')
    }
    const bonusEach = Math.round(Number(product.price) / 10)
    const quantity = Math.ceil(49 / bonusEach)
    const session = await openCustomer()
    await addProduct(session, hoodieId, quantity)
    const before = await effects(hoodieId, session)
    const res = await place(session, { orderDetails: { paymentId: '' } })
    const afterEffects = await effects(hoodieId, session)
    assertRejected(res, before, afterEffects)

    const deluxe = await request(app)
      .post('/rest/deluxe-membership')
      .set(session.header)
      .send({ paymentMode: 'wallet' })
    assert.ok(deluxe.status >= 400)
    assert.notEqual(deluxe.body.status, 'success')
    const user = await UserModel.findOne({ where: { id: session.userId } })
    assert.equal(user?.role, 'customer')
    assert.equal(Number((await WalletModel.findOne({ where: { UserId: session.userId } }))?.balance), before.balance)
  })

  void it('does not apply a client supplied user id to another customer wallet', async () => {
    const victim = await openCustomer()
    await WalletModel.update({ balance: 77 }, { where: { UserId: victim.userId } })
    const buyer = await openCustomer()
    await addProduct(buyer, eggfruitId, 1)
    const before = await effects(eggfruitId, buyer)
    const res = await place(buyer, { UserId: victim.userId, orderDetails: { paymentId: '' } })
    const afterEffects = await effects(eggfruitId, buyer)
    assertRejected(res, before, afterEffects)
    assert.equal(Number((await WalletModel.findOne({ where: { UserId: victim.userId } }))?.balance), 77)
  })

  void it('debits only the signed-in customer when wallet balance covers the order', async () => {
    const victim = await openCustomer()
    await WalletModel.update({ balance: 100 }, { where: { UserId: victim.userId } })
    const buyer = await openCustomer()
    await WalletModel.update({ balance: 100 }, { where: { UserId: buyer.userId } })
    await addProduct(buyer, eggfruitId, 1)
    const product = await ProductModel.findOne({ where: { id: eggfruitId } })
    if (product == null) {
      throw new Error('missing eggfruit')
    }
    const price = Number(product.price)
    const bonus = Math.round(price / 10)
    const before = await effects(eggfruitId, buyer)
    const res = await place(buyer, { UserId: victim.userId, orderDetails: { paymentId: 'wallet' } })
    assert.equal(res.status, 200)
    assert.equal(typeof res.body.orderConfirmation, 'string')
    const afterEffects = await effects(eggfruitId, buyer)
    assert.equal(afterEffects.stock, before.stock - 1)
    assert.equal(Math.round(afterEffects.balance * 100), Math.round((100 - price + bonus) * 100))
    assert.equal(afterEffects.orders, before.orders + 1)
    assert.equal(Number((await WalletModel.findOne({ where: { UserId: victim.userId } }))?.balance), 100)
    const orders: Array<{ paymentId?: unknown }> = await db.ordersCollection.find({ paymentId: 'wallet' })
    assert.ok(orders.some((order) => order.paymentId === 'wallet'))
  })

  void it('accepts checkout paid with a card saved by the signed-in customer', async () => {
    const buyer = await openCustomer()
    const cardRes = await request(app)
      .post('/api/Cards')
      .set(buyer.header)
      .send({ fullName: 'Buyer', cardNum: 4222222222222222, expMonth: 12, expYear: 2086 })
    assert.equal(cardRes.status, 201, cardRes.text)
    const cardId = cardRes.body.data.id as number
    await addProduct(buyer, eggfruitId, 1)
    const product = await ProductModel.findOne({ where: { id: eggfruitId } })
    if (product == null) {
      throw new Error('missing eggfruit')
    }
    const bonus = Math.round(Number(product.price) / 10)
    const before = await effects(eggfruitId, buyer)
    const res = await place(buyer, { orderDetails: { paymentId: String(cardId) } })
    assert.equal(res.status, 200)
    assert.equal(typeof res.body.orderConfirmation, 'string')
    const afterEffects = await effects(eggfruitId, buyer)
    assert.equal(afterEffects.stock, before.stock - 1)
    assert.equal(afterEffects.balance, before.balance + bonus)
    assert.equal(afterEffects.orders, before.orders + 1)
    const orders: Array<{ paymentId?: unknown }> = await db.ordersCollection.find({})
    assert.ok(orders.some((order) => String(order.paymentId) === String(cardId)))
  })

  void it('does not debit from a wallet balance that was only observed before the debit', async (t) => {
    const buyer = await openCustomer()
    await addProduct(buyer, eggfruitId, 1)
    const before = await effects(eggfruitId, buyer)
    assert.equal(before.balance, 0)
    const original = WalletModel.findOne.bind(WalletModel)
    t.mock.method(WalletModel, 'findOne', async (options?: object) => {
      const wallet = await original(options)
      if (wallet != null && wallet.UserId === buyer.userId) {
        wallet.setDataValue('balance', Number(wallet.getDataValue('balance')) + 100000)
        wallet.changed('balance', false)
      }
      return wallet
    })
    const res = await place(buyer, { orderDetails: { paymentId: 'wallet' } })
    t.mock.restoreAll()
    const stored = await WalletModel.findOne({ where: { UserId: buyer.userId } })
    const afterEffects = await effects(eggfruitId, buyer)
    assert.equal(Number(stored?.getDataValue('balance')), before.balance)
    assertRejected(res, before, afterEffects)
  })
})
