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
import { login, register } from './helpers/auth'

const password = 'placeholder-password'
const victimEmail = 'basket-authz-victim@example.com'
const attackerEmail = 'basket-authz-attacker@example.com'

let app: Express
let victimAuth: { Authorization: string, 'content-type': string }
let attackerAuth: { Authorization: string, 'content-type': string }
let victimBid: number
let attackerBid: number

before(
  async () => {
    const result = await createTestApp()
    app = result.app

    await register(app, { email: victimEmail, password })
    await register(app, { email: attackerEmail, password })

    const victim = await login(app, { email: victimEmail, password })
    const attacker = await login(app, { email: attackerEmail, password })
    victimBid = victim.bid
    attackerBid = attacker.bid
    victimAuth = {
      Authorization: 'Bearer ' + victim.token,
      'content-type': 'application/json'
    }
    attackerAuth = {
      Authorization: 'Bearer ' + attacker.token,
      'content-type': 'application/json'
    }
    assert.notEqual(victimBid, attackerBid)

    const users = await request(app).get('/api/Users').set(victimAuth)
    assert.equal(users.status, 200)
    const victimUser = users.body.data.find((user: { email: string, role: string }) => user.email === victimEmail)
    const attackerUser = users.body.data.find((user: { email: string, role: string }) => user.email === attackerEmail)
    assert.equal(victimUser.role, 'customer')
    assert.equal(attackerUser.role, 'customer')
  },
  { timeout: 60000 }
)

async function addLine (auth: { Authorization: string, 'content-type': string }, basketId: number, productId: number, quantity: number) {
  const res = await request(app)
    .post('/api/BasketItems')
    .set(auth)
    .send({ BasketId: basketId, ProductId: productId, quantity })
  assert.equal(res.status, 200)
  assert.equal(res.body.data.BasketId, basketId)
  assert.equal(res.body.data.quantity, quantity)
  return res.body.data.id as number
}

async function readLine (auth: { Authorization: string, 'content-type': string }, id: number) {
  return await request(app).get('/api/BasketItems/' + id).set(auth)
}

function assertRefused (status: number) {
  assert.ok(status === 401 || status === 403, 'expected 401 or 403, got ' + status)
}

void describe('basket line authorization', () => {
  void it('the signed-in customer can delete a line in their own basket', async () => {
    const lineId = await addLine(victimAuth, victimBid, 1, 1)

    const res = await request(app)
      .delete('/api/BasketItems/' + lineId)
      .set(victimAuth)
    assert.equal(res.status, 200)

    const after = await readLine(victimAuth, lineId)
    assert.equal(after.status, 404)
  })

  void it('another customer cannot delete a line that belongs to a different basket', async () => {
    const victimLineId = await addLine(victimAuth, victimBid, 2, 1)
    const attackerLineId = await addLine(attackerAuth, attackerBid, 3, 1)

    const res = await request(app)
      .delete('/api/BasketItems/' + victimLineId)
      .set(attackerAuth)
    assertRefused(res.status)

    const victimLine = await readLine(victimAuth, victimLineId)
    assert.equal(victimLine.status, 200)
    assert.equal(victimLine.body.data.id, victimLineId)
    assert.equal(victimLine.body.data.BasketId, victimBid)
    assert.equal(victimLine.body.data.quantity, 1)

    const attackerLine = await readLine(attackerAuth, attackerLineId)
    assert.equal(attackerLine.status, 200)
    assert.equal(attackerLine.body.data.id, attackerLineId)
    assert.equal(attackerLine.body.data.BasketId, attackerBid)

    const victimBasket = await request(app)
      .get('/rest/basket/' + victimBid)
      .set(victimAuth)
    assert.equal(victimBasket.status, 200)
    const stillThere = (victimBasket.body.data.Products ?? []).some((product: { BasketItem?: { id: number } }) => product.BasketItem?.id === victimLineId)
    assert.equal(stillThere, true)
  })

  void it('the signed-in customer can change the quantity of a line in their own basket', async () => {
    const lineId = await addLine(victimAuth, victimBid, 6, 1)

    const res = await request(app)
      .put('/api/BasketItems/' + lineId)
      .set(victimAuth)
      .send({ quantity: 2 })
    assert.equal(res.status, 200)
    assert.equal(res.body.data.quantity, 2)
    assert.equal(res.body.data.BasketId, victimBid)
  })

  void it('another customer cannot change the quantity of a line in a different basket', async () => {
    const victimLineId = await addLine(victimAuth, victimBid, 7, 1)
    const attackerLineId = await addLine(attackerAuth, attackerBid, 8, 1)

    const res = await request(app)
      .put('/api/BasketItems/' + victimLineId)
      .set(attackerAuth)
      .send({ quantity: 2 })
    assertRefused(res.status)

    const victimLine = await readLine(victimAuth, victimLineId)
    assert.equal(victimLine.status, 200)
    assert.equal(victimLine.body.data.quantity, 1)
    assert.equal(victimLine.body.data.BasketId, victimBid)

    const attackerLine = await readLine(attackerAuth, attackerLineId)
    assert.equal(attackerLine.status, 200)
    assert.equal(attackerLine.body.data.quantity, 1)
    assert.equal(attackerLine.body.data.BasketId, attackerBid)
  })

  void it('another customer cannot check out a different basket and remove its lines', async () => {
    const victimLineId = await addLine(victimAuth, victimBid, 9, 1)
    const ftpDir = path.resolve('ftp')
    const before = new Set(fs.readdirSync(ftpDir).filter((name) => name.startsWith('order_')))

    const res = await request(app)
      .post('/rest/basket/' + victimBid + '/checkout')
      .set(attackerAuth)
      .send({})

    const created = fs.readdirSync(ftpDir).filter((name) => name.startsWith('order_') && !before.has(name))
    for (const name of created) {
      fs.unlinkSync(path.join(ftpDir, name))
    }

    assertRefused(res.status)
    assert.equal(created.length, 0)

    const victimLine = await readLine(victimAuth, victimLineId)
    assert.equal(victimLine.status, 200)
    assert.equal(victimLine.body.data.BasketId, victimBid)
    assert.equal(victimLine.body.data.quantity, 1)
  })
})
