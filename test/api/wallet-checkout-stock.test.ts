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
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { WalletModel } from '../../models/wallet'

let app: Express

const ftpDir = path.resolve('ftp')

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('wallet checkout stock', { concurrency: false }, () => {
  void it('does not take catalog stock, wallet funds, or publish a confirmation when a new account cannot pay', async () => {
    const customer = await registerCustomer()
    const orange = await productByName('Orange Juice (1000ml)')
    const eggfruit = await productByName('Eggfruit Juice (500ml)')
    await addToBasket(customer, orange.id, 2)
    await addToBasket(customer, eggfruit.id, 1)

    const stockBefore = {
      orange: await catalogQuantity(orange.id),
      eggfruit: await catalogQuantity(eggfruit.id)
    }
    const balanceBefore = await walletBalance(customer.authHeader)
    assert.equal(balanceBefore, 0)
    const confirmationsBefore = new Set(orderConfirmationNames())
    const ordersBefore = await orderCount(customer.authHeader)

    try {
      const first = await walletCheckout(customer)
      const second = await walletCheckout(customer)
      await settleWrites()

      assert.ok(first.status >= 400)
      assert.equal(first.body?.orderConfirmation, undefined)
      assert.ok(second.status >= 400)
      assert.equal(second.body?.orderConfirmation, undefined)
      assert.equal(await catalogQuantity(orange.id), stockBefore.orange)
      assert.equal(await catalogQuantity(eggfruit.id), stockBefore.eggfruit)
      assert.equal(await walletBalance(customer.authHeader), balanceBefore)
      assert.equal(await orderCount(customer.authHeader), ordersBefore)
      assert.deepEqual(orderConfirmationNames().filter((name) => !confirmationsBefore.has(name)), [])
      assert.deepEqual(openOrderConfirmationStreams(), [])
      const listing = await request(app).get('/ftp/')
      for (const name of orderConfirmationNames()) {
        if (!confirmationsBefore.has(name)) {
          assert.equal(listing.text.includes(name), false)
        }
      }
    } finally {
      removeNewConfirmations(confirmationsBefore)
    }
  })

  void it('does not take catalog stock when the wallet balance is positive but still below the basket total', async () => {
    const customer = await registerCustomer()
    const raspberry = await productByName('Raspberry Juice (1000ml)')
    await addToBasket(customer, raspberry.id, 1)
    await WalletModel.update({ balance: 1 }, { where: { UserId: customer.userId } })

    const stockBefore = await catalogQuantity(raspberry.id)
    const balanceBefore = await walletBalance(customer.authHeader)
    assert.ok(balanceBefore > 0)
    const confirmationsBefore = new Set(orderConfirmationNames())

    try {
      const res = await walletCheckout(customer)
      await settleWrites()

      assert.ok(res.status >= 400)
      assert.equal(res.body?.orderConfirmation, undefined)
      assert.equal(await catalogQuantity(raspberry.id), stockBefore)
      assert.equal(await walletBalance(customer.authHeader), balanceBefore)
      assert.deepEqual(orderConfirmationNames().filter((name) => !confirmationsBefore.has(name)), [])
      assert.deepEqual(openOrderConfirmationStreams(), [])
    } finally {
      removeNewConfirmations(confirmationsBefore)
    }
  })

  void it('reduces catalog stock and records the order when the wallet covers the basket', async () => {
    const customer = await registerCustomer()
    const lemon = await productByName('Lemon Juice (500ml)')
    const quantity = 1
    await addToBasket(customer, lemon.id, quantity)
    await WalletModel.update({ balance: 1000 }, { where: { UserId: customer.userId } })

    const stockBefore = await catalogQuantity(lemon.id)
    const balanceBefore = await walletBalance(customer.authHeader)
    assert.ok(balanceBefore >= 1000)
    const ordersBefore = await orderCount(customer.authHeader)
    const confirmationsBefore = new Set(orderConfirmationNames())

    try {
      const res = await walletCheckout(customer)

      assert.ok(res.status < 400)
      assert.ok(res.body?.orderConfirmation)
      assert.equal(await catalogQuantity(lemon.id), stockBefore - quantity)
      assert.ok(await walletBalance(customer.authHeader) < balanceBefore)
      assert.ok(await orderCount(customer.authHeader) > ordersBefore)
    } finally {
      removeNewConfirmations(confirmationsBefore)
    }
  })
})

interface Customer {
  userId: number
  bid: number
  authHeader: { Authorization: string, 'content-type': string }
}

async function registerCustomer (): Promise<Customer> {
  const email = `wallet-stock-${Date.now()}-${Math.random().toString(16).slice(2)}@juice-sh.op`
  const password = 'wallet-stock-pass'
  const registered = await register(app, { email, password })
  const userId = registered.body.data.id
  const authentication = await login(app, { email, password })
  const authHeader = { Authorization: 'Bearer ' + authentication.token, 'content-type': 'application/json' }
  await waitForWallet(authHeader)
  return { userId, bid: authentication.bid, authHeader }
}

async function waitForWallet (authHeader: Customer['authHeader']): Promise<void> {
  for (let attempt = 0; attempt < 50; attempt++) {
    const res = await request(app).get('/rest/wallet/balance').set(authHeader)
    if (res.status === 200) return
    await new Promise((resolve) => setTimeout(resolve, 20))
  }
  throw new Error('new account wallet was not created')
}

async function productByName (name: string): Promise<{ id: number }> {
  const res = await request(app).get('/api/Products')
  assert.equal(res.status, 200)
  const product = res.body.data.find((entry: { name: string, id: number }) => entry.name === name)
  assert.ok(product)
  return product
}

async function addToBasket (customer: Customer, productId: number, quantity: number): Promise<void> {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(customer.authHeader)
    .send({ BasketId: customer.bid, ProductId: productId, quantity })
  assert.equal(res.status, 200)
}

async function walletCheckout (customer: Customer) {
  return await request(app)
    .post(`/rest/basket/${customer.bid}/checkout`)
    .set(customer.authHeader)
    .send({
      UserId: customer.userId,
      couponData: Buffer.from('null').toString('base64'),
      orderDetails: {
        paymentId: 'wallet',
        addressId: '1',
        deliveryMethodId: '1'
      }
    })
}

async function catalogQuantity (productId: number): Promise<number> {
  const res = await request(app).get('/api/Quantitys')
  assert.equal(res.status, 200)
  const row = res.body.data.find((entry: { ProductId: number, quantity: number }) => entry.ProductId === productId)
  assert.ok(row)
  return row.quantity
}

async function walletBalance (authHeader: Customer['authHeader']): Promise<number> {
  const res = await request(app).get('/rest/wallet/balance').set(authHeader)
  assert.equal(res.status, 200)
  return res.body.data
}

async function orderCount (authHeader: Customer['authHeader']): Promise<number> {
  const res = await request(app).get('/rest/order-history').set(authHeader)
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  return res.body.data.length
}

function orderConfirmationNames (): string[] {
  return fs.readdirSync(ftpDir).filter((name) => name.startsWith('order_') && name.endsWith('.pdf'))
}

function openOrderConfirmationStreams (): string[] {
  const hits: string[] = []
  for (const fd of fs.readdirSync('/proc/self/fd')) {
    try {
      const target = fs.readlinkSync(path.join('/proc/self/fd', fd))
      if (target.includes(`${path.sep}ftp${path.sep}order_`) && target.includes('.pdf')) hits.push(target)
    } catch {
      // The descriptor can close between the directory read and the link read.
    }
  }
  return hits
}

function removeNewConfirmations (existing: Set<string>): void {
  for (const name of orderConfirmationNames()) {
    if (!existing.has(name)) {
      fs.unlinkSync(path.join(ftpDir, name))
    }
  }
}

async function settleWrites (): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 200))
}
