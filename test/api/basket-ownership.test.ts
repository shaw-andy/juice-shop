/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { BasketItemModel } from '../../models/basketitem'
import { BasketModel } from '../../models/basket'
import { QuantityModel } from '../../models/quantity'
import * as security from '../../lib/insecurity'

let app: Express

const placeholderPassword = 'placeholder-password'
const ownerEmail = 'basket-owner@example.test'
const otherEmail = 'basket-other@example.test'
const productId = 2
const ownerQuantity = 1
const otherQuantity = 2

interface SignedInCustomer {
  token: string
  bid: number
  header: { Authorization: string, 'content-type': string }
}

let owner: SignedInCustomer
let other: SignedInCustomer

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

function lineQuantities (body: unknown): number[] {
  const products = (body as { data?: { Products?: Array<{ BasketItem?: { quantity?: number } }> } })?.data?.Products
  if (!Array.isArray(products)) {
    return []
  }
  return products
    .map((product) => product?.BasketItem?.quantity)
    .filter((quantity): quantity is number => typeof quantity === 'number')
}

function responseShowsQuantity (body: unknown, quantity: number) {
  return lineQuantities(body).includes(quantity) || JSON.stringify(body).includes('"quantity":' + quantity)
}

async function addLine (customer: SignedInCustomer, quantity: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(customer.header)
    .send({ ProductId: productId, BasketId: customer.bid, quantity })
  assert.equal(res.status, 200)
}

before(async () => {
  const result = await createTestApp()
  app = result.app

  await register(app, { email: ownerEmail, password: placeholderPassword })
  await register(app, { email: otherEmail, password: placeholderPassword })

  const ownerLogin = await login(app, { email: ownerEmail, password: placeholderPassword })
  const otherLogin = await login(app, { email: otherEmail, password: placeholderPassword })
  owner = { token: ownerLogin.token, bid: ownerLogin.bid, header: authHeader(ownerLogin.token) }
  other = { token: otherLogin.token, bid: otherLogin.bid, header: authHeader(otherLogin.token) }

  assert.notEqual(owner.bid, other.bid)
  await addLine(owner, ownerQuantity)
  await addLine(other, otherQuantity)
}, { timeout: 60000 })

void describe('basket id must match the signed-in session', { concurrency: false }, () => {
  void it('GET /rest/basket/:id returns only the basket stored on the signed-in session', async () => {
    const res = await request(app)
      .get('/rest/basket/' + owner.bid)
      .set(owner.header)
      .send({ id: other.bid, BasketId: other.bid })
      .query({ id: other.bid })

    assert.equal(res.status, 200)
    assert.equal(res.body?.data?.id, owner.bid)
    assert.equal(responseShowsQuantity(res.body, ownerQuantity), true)
    assert.equal(responseShowsQuantity(res.body, otherQuantity), false)
  })

  void it('GET /rest/basket/:id refuses another customer basket id', async () => {
    const res = await request(app)
      .get('/rest/basket/' + other.bid)
      .set(owner.header)
      .send({ id: owner.bid, BasketId: owner.bid })
      .query({ id: owner.bid })

    const problems = []
    if (res.status !== 403) problems.push('status ' + res.status)
    if (res.body?.data?.id === other.bid) problems.push('response data.id is the other basket')
    if (responseShowsQuantity(res.body, otherQuantity)) problems.push('response included the other basket quantity')
    assert.deepEqual(problems, [])
  })

  void it('GET /rest/basket/:id refuses an id that only coerces to another basket', async () => {
    const res = await request(app)
      .get('/rest/basket/' + other.bid + 'abc')
      .set(owner.header)

    const problems = []
    if (res.status !== 403) problems.push('status ' + res.status)
    if (res.body?.data?.id === other.bid) problems.push('response data.id is the other basket')
    if (responseShowsQuantity(res.body, otherQuantity)) problems.push('response included the other basket quantity')
    assert.deepEqual(problems, [])
  })

  void it('PUT /rest/basket/:id/coupon/:coupon does not change another customer basket', async () => {
    const coupon = security.generateCoupon(15)
    const before = await BasketModel.findByPk(other.bid)
    const couponBefore = before?.coupon ?? null

    const res = await request(app)
      .put('/rest/basket/' + other.bid + '/coupon/' + encodeURIComponent(coupon))
      .set(owner.header)
      .send({ id: owner.bid, BasketId: owner.bid })

    const after = await BasketModel.findByPk(other.bid)
    const problems = []
    if (res.status !== 403) problems.push('status ' + res.status)
    if ((after?.coupon ?? null) !== couponBefore) problems.push('other basket coupon changed')
    if (res.body?.discount !== undefined) problems.push('response included a discount for the other basket')
    assert.deepEqual(problems, [])
  })

  void it('POST /rest/basket/:id/checkout does not read or modify another customer basket', async () => {
    const itemsBefore = await BasketItemModel.count({ where: { BasketId: other.bid } })
    const stockBefore = await QuantityModel.findOne({ where: { ProductId: productId } })
    const filesBefore = new Set(fs.readdirSync('ftp'))

    const res = await request(app)
      .post('/rest/basket/' + other.bid + '/checkout')
      .set(owner.header)
      .send({ id: owner.bid, BasketId: owner.bid, UserId: owner.bid })

    const itemsAfter = await BasketItemModel.count({ where: { BasketId: other.bid } })
    const stockAfter = await QuantityModel.findOne({ where: { ProductId: productId } })
    const createdFiles = fs.readdirSync('ftp').filter((name) => !filesBefore.has(name))
    const problems = []
    if (res.status !== 403) problems.push('status ' + res.status)
    if (res.body?.orderConfirmation !== undefined) problems.push('response included an order confirmation')
    if (itemsAfter !== itemsBefore) problems.push('basket items ' + itemsBefore + ' -> ' + itemsAfter)
    if (stockAfter?.quantity !== stockBefore?.quantity) problems.push('stock changed')
    if (createdFiles.length > 0) problems.push('created files ' + createdFiles.join(','))
    assert.deepEqual(problems, [])
  })
})
