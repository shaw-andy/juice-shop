/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register, login } from './helpers/auth'
import { WalletModel } from '../../models/wallet'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'

const jsonHeader = { 'content-type': 'application/json' }
const negativePrice = -100000

let app: Express
let productIds: number[] = []

before(async () => {
  const result = await createTestApp()
  app = result.app
  const res = await request(app).get('/api/Products')
  assert.equal(res.status, 200)
  productIds = res.body.data.map((product: { id: number }) => product.id)
  assert.ok(productIds.length >= 4)
}, { timeout: 60000 })

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function openCustomer () {
  const email = `wallet-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const password = 'customer-password'
  const registered = await register(app, { email, password })
  const userId = registered.body.data.id as number
  const authentication = await login(app, { email, password })
  for (let attempt = 0; attempt < 50; attempt++) {
    const wallet = await WalletModel.findOne({ where: { UserId: userId } })
    if (wallet != null) {
      return { userId, basketId: authentication.bid as number, header: authHeader(authentication.token) }
    }
    await new Promise(resolve => { setTimeout(resolve, 20) })
  }
  throw new Error('registered customer has no wallet')
}

async function balanceOf (userId: number) {
  const wallet = await WalletModel.findOne({ where: { UserId: userId } })
  assert.ok(wallet != null)
  return Number(wallet.balance)
}

async function publishedBalance (header: { Authorization: string, 'content-type': string }) {
  const res = await request(app).get('/rest/wallet/balance').set(header)
  assert.equal(res.status, 200)
  return Number(res.body.data)
}

async function putPrices (productId: number, body: { price?: number, deluxePrice?: number }) {
  return await request(app)
    .put('/api/Products/' + productId)
    .set(jsonHeader)
    .send(body)
}

async function addToBasket (header: { Authorization: string, 'content-type': string }, basketId: number, productId: number, quantity: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(header)
    .send({ BasketId: basketId, ProductId: productId, quantity })
  assert.equal(res.status, 200)
}

async function checkout (header: { Authorization: string, 'content-type': string }, basketId: number, paymentId: string) {
  return await request(app)
    .post('/rest/basket/' + basketId + '/checkout')
    .set(header)
    .send({ orderDetails: { paymentId } })
}

void describe('catalog price sign and checkout wallet', { concurrency: false }, () => {
  void it('does not credit a wallet when checkout spends a product whose price an anonymous client set below zero', async () => {
    const customer = await openCustomer()
    const before = await balanceOf(customer.userId)
    const productId = productIds[0]

    await putPrices(productId, { price: negativePrice, deluxePrice: negativePrice })
    await addToBasket(customer.header, customer.basketId, productId, 1)
    await checkout(customer.header, customer.basketId, 'wallet')

    const after = await balanceOf(customer.userId)
    const visible = await publishedBalance(customer.header)
    assert.ok(after <= before, `wallet balance rose from ${before} to ${after}`)
    assert.ok(visible <= before, `published wallet balance rose from ${before} to ${visible}`)
  })

  void it('does not debit another customer wallet when they pay for that product without the wallet', async () => {
    const customer = await openCustomer()
    const startingBalance = 250
    await WalletModel.update({ balance: startingBalance }, { where: { UserId: customer.userId } })
    const before = await balanceOf(customer.userId)
    assert.equal(before, startingBalance)
    const productId = productIds[1]

    await putPrices(productId, { price: negativePrice, deluxePrice: negativePrice })
    await addToBasket(customer.header, customer.basketId, productId, 1)
    await checkout(customer.header, customer.basketId, 'card')

    const after = await balanceOf(customer.userId)
    const visible = await publishedBalance(customer.header)
    assert.ok(after >= before, `wallet balance fell from ${before} to ${after}`)
    assert.ok(visible >= before, `published wallet balance fell from ${before} to ${visible}`)
  })

  void it('does not credit a deluxe member wallet when only deluxePrice was set below zero', async () => {
    const customer = await openCustomer()
    const user = await UserModel.findByPk(customer.userId)
    assert.ok(user != null)
    await user.update({
      role: security.roles.deluxe,
      deluxeToken: security.deluxeToken(user.email)
    })
    const authentication = await login(app, { email: user.email, password: 'customer-password' })
    const header = authHeader(authentication.token)
    const membership = await request(app).get('/rest/deluxe-membership').set(header)
    assert.equal(membership.status, 400)
    const before = await balanceOf(customer.userId)
    const productId = productIds[2]
    const current = await request(app).get('/api/Products/' + productId)
    assert.equal(current.status, 200)
    const currentPrice = Number(current.body.data.price)
    assert.ok(currentPrice > 0)

    await putPrices(productId, { price: currentPrice, deluxePrice: negativePrice })
    await addToBasket(header, authentication.bid as number, productId, 1)
    await checkout(header, authentication.bid as number, 'wallet')

    const after = await balanceOf(customer.userId)
    const visible = await publishedBalance(header)
    assert.ok(after <= before, `deluxe wallet balance rose from ${before} to ${after}`)
    assert.ok(visible <= before, `published deluxe wallet balance rose from ${before} to ${visible}`)
  })

  void it('does not credit a wallet when the basket quantity makes the order total negative', async () => {
    const customer = await openCustomer()
    const before = await balanceOf(customer.userId)
    const productId = productIds[3]
    const current = await request(app).get('/api/Products/' + productId)
    assert.equal(current.status, 200)
    assert.ok(Number(current.body.data.price) > 0)
    assert.ok(Number(current.body.data.deluxePrice) > 0)

    await addToBasket(customer.header, customer.basketId, productId, -10)
    await checkout(customer.header, customer.basketId, 'wallet')

    const after = await balanceOf(customer.userId)
    const visible = await publishedBalance(customer.header)
    assert.ok(after <= before, `wallet balance rose from ${before} to ${after} after a negative quantity`)
    assert.ok(visible <= before, `published wallet balance rose from ${before} to ${visible} after a negative quantity`)
  })
})
