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
import { WalletModel } from '../../models/wallet'

const placeholderPassword = 'placeholder-password'
const startingBalance = 500

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

interface Customer {
  email: string
  token: string
  bid: number
  userId: number
  header: { Authorization: string, 'content-type': string }
}

async function openCustomer (label: string): Promise<Customer> {
  const email = `${label}-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const registered = await register(app, { email, password: placeholderPassword })
  const userId = registered.body.data.id
  const authentication = await login(app, { email, password: placeholderPassword })
  return {
    email,
    token: authentication.token,
    bid: authentication.bid,
    userId,
    header: { Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' }
  }
}

async function fundWallet (userId: number, balance: number) {
  for (let attempt = 0; attempt < 50; attempt++) {
    const wallet = await WalletModel.findOne({ where: { UserId: userId } })
    if (wallet != null) {
      await wallet.update({ balance })
      return
    }
    await new Promise(resolve => { setTimeout(resolve, 20) })
  }
  throw new Error('wallet was not created for the registered customer')
}

async function walletBalance (customer: Customer) {
  const res = await request(app).get('/rest/wallet/balance').set(customer.header)
  assert.equal(res.status, 200)
  return res.body.data as number
}

async function basketProducts (customer: Customer, basketId: number) {
  const res = await request(app).get('/rest/basket/' + basketId).set(customer.header)
  assert.equal(res.status, 200)
  return (res.body.data?.Products ?? []) as Array<{ id: number, BasketItem?: { quantity: number, BasketId: number } }>
}

function linesFor (products: Array<{ id: number, BasketItem?: { quantity: number } }>, productId: number, quantity: number) {
  return products.filter(product => product.id === productId && product.BasketItem?.quantity === quantity)
}

function nestedBody (ownBasketId: number, otherBasketId: number, productId: number, quantity: number) {
  return JSON.stringify({
    ProductId: productId,
    BasketId: ownBasketId,
    quantity,
    nested: { BasketId: otherBasketId }
  })
}

function repeatedBody (ownBasketId: number, otherBasketId: number, productId: number, quantity: number) {
  return `{"ProductId":${productId},"BasketId":${ownBasketId},"quantity":${quantity},"BasketId":${otherBasketId}}`
}

async function postLine (customer: Customer, rawBody: string) {
  return await request(app)
    .post('/api/BasketItems')
    .set(customer.header)
    .set('Content-Type', 'application/json')
    .send(rawBody)
}

void describe('POST /api/BasketItems basket ownership', () => {
  void it('does not record a line on another basket when a later nested BasketId differs from the authorized one', async () => {
    const victim = await openCustomer('victim-nested')
    const attacker = await openCustomer('attacker-nested')
    assert.notEqual(attacker.bid, victim.bid)
    const productId = 2
    const quantity = 1

    const before = await basketProducts(victim, victim.bid)
    assert.equal(linesFor(before, productId, quantity).length, 0)

    const res = await postLine(attacker, nestedBody(attacker.bid, victim.bid, productId, quantity))

    const after = await basketProducts(victim, victim.bid)
    assert.equal(linesFor(after, productId, quantity).length, 0)
    if (res.status === 200 && res.body?.data?.BasketId != null) {
      assert.equal(Number(res.body.data.BasketId), attacker.bid)
    }
  })

  void it('does not record a line on another basket when a repeated BasketId follows the authorized one', async () => {
    const victim = await openCustomer('victim-repeated')
    const attacker = await openCustomer('attacker-repeated')
    assert.notEqual(attacker.bid, victim.bid)
    const productId = 3
    const quantity = 1

    const res = await postLine(attacker, repeatedBody(attacker.bid, victim.bid, productId, quantity))

    const after = await basketProducts(victim, victim.bid)
    assert.equal(linesFor(after, productId, quantity).length, 0)
    if (res.status === 200 && res.body?.data?.BasketId != null) {
      assert.equal(Number(res.body.data.BasketId), attacker.bid)
    }
  })

  void it('does not record a line when the only BasketId belongs to another customer', async () => {
    const victim = await openCustomer('victim-only')
    const attacker = await openCustomer('attacker-only')
    const productId = 4
    const quantity = 1

    const res = await postLine(attacker, JSON.stringify({ ProductId: productId, BasketId: victim.bid, quantity }))
    if (res.status === 200) {
      assert.equal(Number(res.body.data.BasketId), attacker.bid)
    }

    const after = await basketProducts(victim, victim.bid)
    assert.equal(linesFor(after, productId, quantity).length, 0)
  })

  void it('does not charge the other customer wallet for a line posted with their basket id after the caller basket id', async () => {
    const victim = await openCustomer('victim-checkout')
    const attacker = await openCustomer('attacker-checkout')
    assert.notEqual(attacker.bid, victim.bid)
    const productId = 2
    const quantity = 1
    await fundWallet(victim.userId, startingBalance)
    const before = await walletBalance(victim)

    await postLine(attacker, nestedBody(attacker.bid, victim.bid, productId, quantity))

    const checkout = await request(app)
      .post('/rest/basket/' + victim.bid + '/checkout')
      .set(victim.header)
      .send({ orderDetails: { paymentId: 'wallet' } })
    assert.equal(checkout.status, 200)

    const after = await walletBalance(victim)
    assert.equal(after, before)
  })
})
