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
import { DeliveryModel } from '../../models/delivery'
import { ProductModel } from '../../models/product'
import { QuantityModel } from '../../models/quantity'
import { UserModel } from '../../models/user'
import { WalletModel } from '../../models/wallet'

const customerPassword = 'placeholder-password'

interface PricedRow {
  id: number
  price: number
  deluxePrice: number
}

let app: Express
let product: PricedRow
let delivery: PricedRow

const unpaidModes: Array<{ name: string, body: Record<string, unknown> }> = [
  { name: 'omitted payment mode', body: {} },
  { name: 'payment mode invoice', body: { paymentMode: 'invoice' } },
  { name: 'empty payment mode', body: { paymentMode: '' } },
  { name: 'null payment mode', body: { paymentMode: null } },
  { name: 'payment mode Wallet', body: { paymentMode: 'Wallet' } },
  { name: 'payment mode card with trailing space', body: { paymentMode: 'card ' } },
  { name: 'payment mode array', body: { paymentMode: ['wallet'] } }
]

before(async () => {
  const result = await createTestApp()
  app = result.app

  const products = await ProductModel.findAll()
  const quantities = await QuantityModel.findAll()
  const chosenProduct = products.find((candidate) => {
    const stock = quantities.find((row) => row.ProductId === candidate.id)
    return Number(candidate.price) !== Number(candidate.deluxePrice) && (stock?.quantity ?? 0) >= 1
  })
  if (chosenProduct == null) {
    throw new Error('No in-stock product with a distinct deluxe price')
  }
  product = {
    id: chosenProduct.id,
    price: Number(chosenProduct.price),
    deluxePrice: Number(chosenProduct.deluxePrice)
  }

  const methods = await DeliveryModel.findAll()
  const chosenDelivery = methods.find((candidate) => Number(candidate.price) !== Number(candidate.deluxePrice))
  if (chosenDelivery == null) {
    throw new Error('No delivery method with a distinct deluxe price')
  }
  delivery = {
    id: chosenDelivery.id,
    price: Number(chosenDelivery.price),
    deluxePrice: Number(chosenDelivery.deluxePrice)
  }
}, { timeout: 60000 })

async function registerCustomer (label: string) {
  const email = `${label}@example.test`
  const created = await register(app, { email, password: customerPassword })
  return { email, id: created.body.data.id as number }
}

async function walletBalance (userId: number) {
  const wallet = await WalletModel.findOne({ where: { UserId: userId } })
  return wallet == null ? null : wallet.balance
}

async function waitForWallet (userId: number) {
  for (let attempt = 0; attempt < 20; attempt++) {
    const balance = await walletBalance(userId)
    if (balance != null) {
      return balance
    }
    await new Promise((resolve) => { setTimeout(resolve, 50) })
  }
  return await walletBalance(userId)
}

void describe('POST /rest/deluxe-membership unpaid modes', () => {
  void it('rejects an anonymous deluxe upgrade', async () => {
    const customer = await registerCustomer(`anon-${Date.now()}`)

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set({ 'content-type': 'application/json' })
      .send({ paymentMode: 'invoice', UserId: customer.id })

    const stored = await UserModel.findByPk(customer.id)
    assert.equal(res.status, 401)
    assert.equal(stored?.role, 'customer')
    assert.equal((stored?.deluxeToken ?? '') === '', true)
  })

  for (const [index, mode] of unpaidModes.entries()) {
    void it(`rejects unpaid deluxe upgrade (${mode.name}) and keeps customer prices`, async () => {
      const victim = await registerCustomer(`victim-${index}-${Date.now()}`)
      const attackerAccount = await registerCustomer(`buyer-${index}-${Date.now()}`)
      const session = await login(app, { email: attackerAccount.email, password: customerPassword })
      const authHeader = { Authorization: 'Bearer ' + session.token, 'content-type': 'application/json' }
      const balanceBefore = await waitForWallet(attackerAccount.id)

      const added = await request(app)
        .post('/api/BasketItems')
        .set(authHeader)
        .send({ BasketId: session.bid, ProductId: product.id, quantity: 1 })

      const upgrade = await request(app)
        .post('/rest/deluxe-membership')
        .set(authHeader)
        .send({ ...mode.body, UserId: victim.id })

      const balanceAfter = await walletBalance(attackerAccount.id)
      const attacker = await UserModel.findByPk(attackerAccount.id)
      const storedVictim = await UserModel.findByPk(victim.id)
      const relogin = await login(app, { email: attackerAccount.email, password: customerPassword })
      const quoted = await request(app)
        .get('/api/Deliverys/' + delivery.id)
        .set({ Authorization: 'Bearer ' + relogin.token, 'content-type': 'application/json' })

      const issuedToken = upgrade.body?.data?.token
      const checkoutToken = typeof issuedToken === 'string' && issuedToken.length > 0 ? issuedToken : relogin.token
      const checkout = await request(app)
        .post('/rest/basket/' + session.bid + '/checkout')
        .set({ Authorization: 'Bearer ' + checkoutToken, 'content-type': 'application/json' })
        .send({ orderDetails: { deliveryMethodId: delivery.id } })

      let tracked: { products?: Array<{ price: number }>, deliveryPrice?: number } | undefined
      if (checkout.status === 200 && checkout.body.orderConfirmation) {
        const track = await request(app).get('/rest/track-order/' + checkout.body.orderConfirmation)
        tracked = track.body?.data?.[0]
      }

      const problems: string[] = []
      if (added.status !== 200) {
        problems.push(`basket item status ${added.status}`)
      }
      if (upgrade.status !== 400 || upgrade.body?.status !== 'error') {
        problems.push(`upgrade status ${upgrade.status} body status ${String(upgrade.body?.status)}`)
      }
      if (attacker?.role !== 'customer' || (attacker?.deluxeToken ?? '') !== '') {
        problems.push(`attacker role ${String(attacker?.role)}`)
      }
      if (storedVictim?.role !== 'customer' || (storedVictim?.deluxeToken ?? '') !== '') {
        problems.push(`victim role ${String(storedVictim?.role)}`)
      }
      if (balanceAfter !== balanceBefore) {
        problems.push(`wallet ${String(balanceBefore)} -> ${String(balanceAfter)}`)
      }
      if (Number(quoted.body?.data?.price) !== delivery.price) {
        problems.push(`relogin delivery quote ${String(quoted.body?.data?.price)} expected ${delivery.price}`)
      }
      if (checkout.status !== 200) {
        problems.push(`checkout status ${checkout.status}`)
      } else {
        const itemPrice = Number(tracked?.products?.[0]?.price)
        const deliveryPrice = Number(tracked?.deliveryPrice)
        if (itemPrice !== product.price) {
          problems.push(`item price ${itemPrice} expected ${product.price}`)
        }
        if (deliveryPrice !== delivery.price) {
          problems.push(`delivery price ${deliveryPrice} expected ${delivery.price}`)
        }
      }
      assert.deepEqual(problems, [])
    })
  }
})
