/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const PLACEHOLDER_PASSWORD = 'placeholder-password'

let app: Express
let sequelize: Sequelize
let pairSeq = 0

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
}, { timeout: 60000 })

function maskEmail (email: string) {
  return email.replace(/[aeiou]/gi, '*')
}

function nextPair () {
  pairSeq += 1
  const victimEmail = `ada.${pairSeq}.orders@shop.test`
  const attackerEmail = `edu.${pairSeq}.orders@shop.test`
  assert.notEqual(victimEmail, attackerEmail)
  assert.equal(maskEmail(victimEmail), maskEmail(attackerEmail))
  return { victimEmail, attackerEmail }
}

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function openAccount (email: string) {
  await register(app, { email, password: PLACEHOLDER_PASSWORD })
  const authentication = await login(app, { email, password: PLACEHOLDER_PASSWORD })
  return { token: authentication.token as string, bid: authentication.bid as number }
}

async function placeOrder (token: string, bid: number) {
  const headers = bearer(token)
  const item = await request(app)
    .post('/api/BasketItems')
    .set(headers)
    .send({ BasketId: bid, ProductId: 1, quantity: 1 })
  assert.equal(item.status, 200, item.text)

  const checkout = await request(app)
    .post('/rest/basket/' + bid + '/checkout')
    .set(headers)
    .send({})
  assert.equal(checkout.status, 200, checkout.text)
  assert.equal(typeof checkout.body.orderConfirmation, 'string')
  return checkout.body.orderConfirmation as string
}

async function requestImageCaptcha (token: string) {
  const captcha = await request(app)
    .get('/rest/image-captcha')
    .set(bearer(token))
  assert.equal(captcha.status, 200, captcha.text)
  assert.equal(typeof captcha.body.answer, 'string')
  assert.notEqual(captcha.body.answer, '')
  return captcha.body.answer as string
}

function exportData (token: string, body: Record<string, unknown>) {
  return request(app)
    .post('/rest/user/data-export')
    .set(bearer(token))
    .send(body)
}

function assertExportRefused (res: request.Response, leakedOrderId?: string) {
  assert.equal(res.status, 401, res.text)
  const serialized = `${res.text}\n${JSON.stringify(res.body)}`
  assert.equal(serialized.includes('userData'), false)
  assert.equal(serialized.includes('Your data export will open'), false)
  if (leakedOrderId !== undefined) {
    assert.equal(serialized.includes(leakedOrderId), false)
  }
}

function orderIdsFromExport (res: request.Response) {
  assert.equal(res.status, 200, res.text)
  const parsed = JSON.parse(res.body.userData) as { email: string, orders: Array<{ orderId: string }> }
  return { email: parsed.email, orderIds: parsed.orders.map((order) => order.orderId) }
}

void describe('image captcha on data export', () => {
  void it('refuses export when the account never requested an image captcha', async () => {
    const { attackerEmail, victimEmail } = nextPair()
    const victim = await openAccount(victimEmail)
    const attacker = await openAccount(attackerEmail)
    const victimOrderId = await placeOrder(victim.token, victim.bid)

    const res = await exportData(attacker.token, { answer: '' })

    assertExportRefused(res, victimOrderId)
  })

  void it('refuses export when the submitted answer does not match the account captcha', async () => {
    const { attackerEmail } = nextPair()
    const attacker = await openAccount(attackerEmail)
    await requestImageCaptcha(attacker.token)

    const res = await exportData(attacker.token, { answer: 'wrong-answer' })

    assertExportRefused(res)
  })

  void it('refuses export when another account captcha answer is submitted', async () => {
    const { attackerEmail, victimEmail } = nextPair()
    const victim = await openAccount(victimEmail)
    const attacker = await openAccount(attackerEmail)
    const victimOrderId = await placeOrder(victim.token, victim.bid)
    const victimAnswer = await requestImageCaptcha(victim.token)

    const res = await exportData(attacker.token, { answer: victimAnswer })

    assertExportRefused(res, victimOrderId)
  })

  void it('refuses export when the matching image captcha is older than five minutes', async () => {
    const { attackerEmail } = nextPair()
    const attacker = await openAccount(attackerEmail)
    const answer = await requestImageCaptcha(attacker.token)
    const expiredAt = new Date(Date.now() - 300000 - 1000).toISOString()
    await sequelize.query('UPDATE ImageCaptchas SET createdAt = :expiredAt WHERE answer = :answer', {
      replacements: { expiredAt, answer }
    })
    const [stored] = await sequelize.query('SELECT createdAt FROM ImageCaptchas WHERE answer = :answer', {
      replacements: { answer }
    }) as [Array<{ createdAt: string }>, unknown]
    assert.equal(stored.length, 1)
    assert.equal(new Date(stored[0].createdAt).getTime() < Date.now() - 300000, true, stored[0].createdAt)

    const res = await exportData(attacker.token, { answer })

    assertExportRefused(res)
  })

  void it('accepts one matching image captcha and refuses the same answer afterwards', async () => {
    const { attackerEmail } = nextPair()
    const attacker = await openAccount(attackerEmail)
    const answer = await requestImageCaptcha(attacker.token)

    const first = await exportData(attacker.token, { answer })
    const second = await exportData(attacker.token, { answer })

    assert.equal(first.status, 200, first.text)
    assertExportRefused(second)
  })

  void it('allows only one of two concurrent exports that present the same image captcha answer', async () => {
    const { attackerEmail } = nextPair()
    const attacker = await openAccount(attackerEmail)
    const answer = await requestImageCaptcha(attacker.token)

    const [first, second] = await Promise.all([
      exportData(attacker.token, { answer }),
      exportData(attacker.token, { answer })
    ])
    const successes = [first, second].filter((res) => res.status === 200)
    const refusals = [first, second].filter((res) => res.status === 401)

    assert.equal(successes.length, 1)
    assert.equal(refusals.length, 1)
    for (const res of refusals) {
      assertExportRefused(res)
    }
  })

  void it('returns the account own order and not an order stored for a different address with the same masked email', async () => {
    const { attackerEmail, victimEmail } = nextPair()
    const victim = await openAccount(victimEmail)
    const attacker = await openAccount(attackerEmail)
    const victimOrderId = await placeOrder(victim.token, victim.bid)
    const attackerOrderId = await placeOrder(attacker.token, attacker.bid)

    const victimAnswer = await requestImageCaptcha(victim.token)
    const victimExport = await exportData(victim.token, { answer: victimAnswer })
    const victimData = orderIdsFromExport(victimExport)

    const attackerAnswer = await requestImageCaptcha(attacker.token)
    const attackerExport = await exportData(attacker.token, { answer: attackerAnswer })
    const attackerData = orderIdsFromExport(attackerExport)

    assert.equal(victimData.email, victimEmail)
    assert.equal(victimData.orderIds.includes(victimOrderId), true)
    assert.equal(victimData.orderIds.includes(attackerOrderId), false, victimData.orderIds.join(','))
    assert.equal(attackerData.email, attackerEmail)
    assert.equal(attackerData.orderIds.includes(attackerOrderId), true)
    assert.equal(attackerData.orderIds.includes(victimOrderId), false, attackerData.orderIds.join(','))
  })

  void it('order history returns the account own order and not an order stored for a different address with the same masked email', async () => {
    const { attackerEmail, victimEmail } = nextPair()
    const victim = await openAccount(victimEmail)
    const attacker = await openAccount(attackerEmail)
    const victimOrderId = await placeOrder(victim.token, victim.bid)
    const attackerOrderId = await placeOrder(attacker.token, attacker.bid)

    const victimHistory = await request(app)
      .get('/rest/order-history')
      .set(bearer(victim.token))
    const attackerHistory = await request(app)
      .get('/rest/order-history')
      .set(bearer(attacker.token))

    assert.equal(victimHistory.status, 200, victimHistory.text)
    assert.equal(attackerHistory.status, 200, attackerHistory.text)
    const victimIds = (victimHistory.body.data as Array<{ orderId: string }>).map((order) => order.orderId)
    const attackerIds = (attackerHistory.body.data as Array<{ orderId: string }>).map((order) => order.orderId)
    assert.equal(victimIds.includes(victimOrderId), true)
    assert.equal(victimIds.includes(attackerOrderId), false, victimIds.join(','))
    assert.equal(attackerIds.includes(attackerOrderId), true)
    assert.equal(attackerIds.includes(victimOrderId), false, attackerIds.join(','))
  })
})
