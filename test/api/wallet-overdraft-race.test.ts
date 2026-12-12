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
import { login } from './helpers/auth'
import { WalletModel } from '../../models/wallet'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { BasketItemModel } from '../../models/basketitem'

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'password'
const ftpDir = path.resolve('ftp')
const parallelRequests = 16

let app: Express
let unitPrice = 0
let productId = 0

before(async () => {
  const result = await createTestApp()
  app = result.app
  const product = await ProductModel.findOne({ where: { name: 'Melon Bike (Comeback-Product 2018 Edition)' } })
  assert.ok(product)
  unitPrice = Number(product.price)
  productId = product.id
  assert.ok(Number.isInteger(unitPrice) && unitPrice > 0)
}, { timeout: 120000 })

void describe('wallet checkout balance race', { concurrency: false }, () => {
  void it('an unaffordable wallet checkout leaves stock, files, orders, and balance untouched', async () => {
    const customer = await registerCustomer('unaffordable-wallet@example.test')
    const { basketId, authHeader } = await loginCustomer(customer.email)
    await WalletModel.update({ balance: 0 }, { where: { UserId: customer.userId } })
    await addOneItem(authHeader, basketId)
    const stockBefore = await stockOf(productId)
    const pdfsBefore = pdfNames()

    try {
      const res = await request(app)
        .post(`/rest/basket/${basketId}/checkout`)
        .set(authHeader)
        .send({ orderDetails: { paymentId: 'wallet' }, UserId: 1 })

      assert.ok(res.status >= 400)
      assert.equal(res.body?.orderConfirmation, undefined)
      assert.equal(await stockOf(productId), stockBefore)
      assert.deepEqual([...pdfNames()].filter((name) => !pdfsBefore.has(name)), [])
      const wallet = await WalletModel.findOne({ where: { UserId: customer.userId } })
      assert.equal(Number(wallet?.balance), 0)
      const orders = await walletOrders(authHeader)
      assert.equal(orders.length, 0)
      const items = await BasketItemModel.findAll({ where: { BasketId: basketId } })
      assert.equal(items.length, 1)
    } finally {
      removePdfs(pdfsBefore)
    }
  })

  void it('parallel wallet checkouts of one affordable basket debit that customer once and record one paid order', async () => {
    const customer = await registerCustomer('wallet-race@example.test')
    const victim = await registerCustomer('wallet-victim@example.test')
    const { basketId, authHeader } = await loginCustomer(customer.email)
    await WalletModel.update({ balance: unitPrice }, { where: { UserId: customer.userId } })
    await WalletModel.update({ balance: unitPrice }, { where: { UserId: victim.userId } })
    await addOneItem(authHeader, basketId)
    const pdfsBefore = pdfNames()
    const bonusPoints = Math.round(unitPrice / 10)

    try {
      const responses = await Promise.all(Array.from({ length: parallelRequests }, async () => {
        return await request(app)
          .post(`/rest/basket/${basketId}/checkout`)
          .set(authHeader)
          .send({ orderDetails: { paymentId: 'wallet' }, UserId: victim.userId })
      }))

      const paid = responses.filter((res) => res.status === 200 && res.body.orderConfirmation !== undefined)
      const orders = await walletOrders(authHeader)
      const wallet = await WalletModel.findOne({ where: { UserId: customer.userId } })
      const victimWallet = await WalletModel.findOne({ where: { UserId: victim.userId } })
      const newPdfs = [...pdfNames()].filter((name) => !pdfsBefore.has(name))
      const paidIds = new Set(paid.map((res) => String(res.body.orderConfirmation)))
      const paidOrder = orders[0]

      assert.equal(paid.length, 1, `paid=${paid.length} statuses=${responses.map((res) => res.status).join(',')} balance=${wallet?.balance} orders=${orders.length}`)
      assert.equal(orders.length, 1)
      assert.ok(paidOrder)
      assert.equal(Number(paidOrder.totalPrice), unitPrice)
      assert.equal(paidOrder.paymentId, 'wallet')
      assert.equal(Number(wallet?.balance), bonusPoints)
      assert.equal(Number(victimWallet?.balance), unitPrice)
      assert.deepEqual(newPdfs.map((name) => name.replace(/^order_/, '').replace(/\.pdf$/, '')).sort(), [...paidIds].sort())
    } finally {
      removePdfs(pdfsBefore)
    }
  })
})

void describe('deluxe wallet upgrade balance race', { concurrency: false }, () => {
  void it('parallel deluxe wallet upgrades charge the membership fee once', async () => {
    const customer = await registerCustomer('deluxe-race@example.test')
    const { authHeader } = await loginCustomer(customer.email)
    const membershipFee = 49
    await WalletModel.update({ balance: membershipFee }, { where: { UserId: customer.userId } })

    const responses = await Promise.all(Array.from({ length: parallelRequests }, async () => {
      return await request(app)
        .post('/rest/deluxe-membership')
        .set(authHeader)
        .send({ paymentMode: 'wallet', UserId: 1 })
    }))

    const upgraded = responses.filter((res) => res.status === 200)
    const wallet = await WalletModel.findOne({ where: { UserId: customer.userId } })
    assert.equal(upgraded.length, 1, `upgraded=${upgraded.length} statuses=${responses.map((res) => res.status).join(',')} balance=${wallet?.balance}`)
    assert.equal(Number(wallet?.balance), 0)
    assert.equal(upgraded[0].body.status, 'success')
  })
})

async function registerCustomer (email: string) {
  const res = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({ email, password: placeholderPassword, passwordRepeat: placeholderPassword })
  assert.equal(res.status, 201)
  const userId = res.body.data.id as number
  let wallet = null
  for (let attempt = 0; attempt < 50 && wallet === null; attempt++) {
    wallet = await WalletModel.findOne({ where: { UserId: userId } })
    if (wallet === null) {
      await new Promise((resolve) => { setTimeout(resolve, 20) })
    }
  }
  assert.ok(wallet)
  return { email, userId }
}

async function loginCustomer (email: string) {
  const authentication = await login(app, { email, password: placeholderPassword })
  const authHeader = { Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' }
  return { basketId: authentication.bid as number, authHeader }
}

async function addOneItem (authHeader: { Authorization: string, 'content-type': string }, basketId: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(authHeader)
    .send({ BasketId: basketId, ProductId: productId, quantity: 1 })
  assert.equal(res.status, 200)
}

async function stockOf (id: number) {
  const row = await QuantityModel.findOne({ where: { ProductId: id } })
  assert.ok(row)
  return row.quantity
}

async function walletOrders (authHeader: { Authorization: string, 'content-type': string }) {
  const res = await request(app)
    .get('/rest/order-history')
    .set(authHeader)
  assert.equal(res.status, 200)
  return (res.body.data as Array<{ paymentId: string, totalPrice: number }>).filter((order) => order.paymentId === 'wallet')
}

function pdfNames () {
  return new Set(fs.readdirSync(ftpDir).filter((name) => name.startsWith('order_') && name.endsWith('.pdf')))
}

function removePdfs (before: Set<string>) {
  for (const name of pdfNames()) {
    if (!before.has(name)) fs.unlinkSync(path.join(ftpDir, name))
  }
}
