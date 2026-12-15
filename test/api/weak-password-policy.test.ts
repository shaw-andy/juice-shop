/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomBytes } from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { ordersCollection } from '../../data/mongodb'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function uniqueEmail () {
  return `customer-${randomBytes(8).toString('hex')}@example.test`
}

function oneCharacterPassword () {
  return Buffer.from([0x61]).toString('utf8')
}

function fiveCharacterPassword () {
  return Buffer.from([0x61, 0x42, 0x33, 0x78, 0x39]).toString('utf8')
}

function acceptablePassword () {
  return `Placeholder-${randomBytes(18).toString('base64url')}-Zz`
}

function passwordThatTrimsToOneCharacter () {
  return `${' '.repeat(12)}${oneCharacterPassword()}${' '.repeat(12)}`
}

function maskedOrderEmail (email: string) {
  return email.replace(/[aeiou]/gi, '*')
}

async function register (email: string, password: string, repeat?: string) {
  const body: { email: string, password: string, passwordRepeat?: string } = { email, password }
  if (repeat !== undefined) {
    body.passwordRepeat = repeat
  }
  return await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send(body)
}

async function login (email: string, password: string) {
  return await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })
}

async function customerDataStatuses (token?: string, basketId?: number) {
  if (!token) {
    return { basket: 0, address: 0, orders: 0 }
  }
  const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
  const basket = await request(app).get(`/rest/basket/${basketId}`).set(auth)
  const address = await request(app).post('/api/Addresss').set(auth).send({
    fullName: 'Weak Password Customer',
    mobileNum: 1234567,
    zipCode: 'NX 101',
    streetAddress: `street-${randomBytes(4).toString('hex')}`,
    city: 'NYC',
    state: 'NY',
    country: 'USA'
  })
  const orders = await request(app).get('/rest/order-history').set(auth)
  return { basket: basket.status, address: address.status, orders: orders.status }
}

void describe('account passwords', () => {
  void it('rejects a one-character password on public registration and does not open a session', async () => {
    const email = uniqueEmail()
    const password = oneCharacterPassword()
    const registered = await register(email, password)
    const session = await login(email, password)
    const token = session.body?.authentication?.token
    const data = await customerDataStatuses(token, session.body?.authentication?.bid)

    assert.equal(
      registered.status >= 400 && token === undefined && data.basket !== 200 && data.address !== 201 && data.orders !== 200,
      true,
      `one-character password must not be stored or used to read customer data (registration ${registered.status}, login ${session.status}, basket ${data.basket}, address ${data.address}, orders ${data.orders})`
    )
  })

  void it('rejects a one-character password submitted the way the registration form does', async () => {
    const email = uniqueEmail()
    const password = oneCharacterPassword()
    const registered = await register(email, password, password)
    const session = await login(email, password)
    const token = session.body?.authentication?.token
    const data = await customerDataStatuses(token, session.body?.authentication?.bid)

    assert.equal(
      registered.status >= 400 && token === undefined && data.basket !== 200 && data.address !== 201 && data.orders !== 200,
      true,
      `form registration must not store a one-character password (registration ${registered.status}, login ${session.status}, basket ${data.basket}, address ${data.address}, orders ${data.orders})`
    )
  })

  void it('rejects a five-character password the registration form allows', async () => {
    const email = uniqueEmail()
    const password = fiveCharacterPassword()
    const registered = await register(email, password, password)
    const session = await login(email, password)
    const token = session.body?.authentication?.token
    const data = await customerDataStatuses(token, session.body?.authentication?.bid)

    assert.equal(
      registered.status >= 400 && token === undefined && data.basket !== 200 && data.address !== 201 && data.orders !== 200,
      true,
      `five-character password must not be stored or used to read customer data (registration ${registered.status}, login ${session.status}, basket ${data.basket}, address ${data.address}, orders ${data.orders})`
    )
  })

  void it('rejects a password that is long only before trimming and does not keep the trimmed value', async () => {
    const email = uniqueEmail()
    const submitted = passwordThatTrimsToOneCharacter()
    const trimmed = submitted.trim()
    const registered = await register(email, submitted, submitted)
    const sessionSubmitted = await login(email, submitted)
    const sessionTrimmed = await login(email, trimmed)
    const replacement = await register(email, acceptablePassword(), acceptablePassword())

    assert.equal(
      registered.status >= 400 &&
        sessionSubmitted.body?.authentication?.token === undefined &&
        sessionTrimmed.body?.authentication?.token === undefined &&
        replacement.status === 201,
      true,
      `trimmed password must not be stored (registration ${registered.status}, login submitted ${sessionSubmitted.status}, login trimmed ${sessionTrimmed.status}, replacement ${replacement.status})`
    )
  })

  void it('rejects a short replacement on password change and keeps existing customer data on the previous password', async () => {
    const email = uniqueEmail()
    const current = acceptablePassword()
    const replacement = oneCharacterPassword()
    const street = `kept-${randomBytes(4).toString('hex')}`
    const created = await register(email, current, current)
    assert.equal(created.status, 201)

    const owner = await login(email, current)
    assert.equal(owner.status, 200)
    const token = owner.body.authentication.token
    const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const saved = await request(app).post('/api/Addresss').set(auth).send({
      fullName: 'Existing Customer',
      mobileNum: 1234567,
      zipCode: 'NX 101',
      streetAddress: street,
      city: 'NYC',
      state: 'NY',
      country: 'USA'
    })
    assert.equal(saved.status, 201)

    const marker = `order-${randomBytes(4).toString('hex')}`
    await ordersCollection.insert({
      orderId: `test-${randomBytes(4).toString('hex')}`,
      email: maskedOrderEmail(email),
      totalPrice: 1,
      bonus: 0,
      products: [{ name: marker, quantity: 1, price: 1, total: 1 }],
      eta: '5',
      delivered: false
    })
    const ownOrders = await request(app).get('/rest/order-history').set(auth)
    assert.equal(ownOrders.status, 200)
    assert.ok(JSON.stringify(ownOrders.body).includes(marker))
    assert.ok(JSON.stringify(ownOrders.body).includes(street) === false)

    const changed = await request(app)
      .get('/rest/user/change-password')
      .query({ current, new: replacement, repeat: replacement })
      .set({ Authorization: 'Bearer ' + token })
    const attacker = await login(email, replacement)
    const attackerToken = attacker.body?.authentication?.token
    let attackerSawPrivateData = false
    if (attackerToken) {
      const attackerAuth = { Authorization: 'Bearer ' + attackerToken, 'content-type': 'application/json' }
      const addresses = await request(app).get('/api/Addresss').set(attackerAuth)
      const orders = await request(app).get('/rest/order-history').set(attackerAuth)
      const basket = await request(app).get(`/rest/basket/${attacker.body.authentication.bid}`).set(attackerAuth)
      attackerSawPrivateData = addresses.status === 200 || orders.status === 200 || basket.status === 200
    }

    const stillOwner = await login(email, current)
    const stillAuth = { Authorization: 'Bearer ' + stillOwner.body?.authentication?.token, 'content-type': 'application/json' }
    const addresses = stillOwner.body?.authentication?.token
      ? await request(app).get('/api/Addresss').set(stillAuth)
      : { status: 0, body: {} }
    const orders = stillOwner.body?.authentication?.token
      ? await request(app).get('/rest/order-history').set(stillAuth)
      : { status: 0, body: {} }

    assert.equal(
      changed.status >= 400 &&
        attackerToken === undefined &&
        attackerSawPrivateData === false &&
        stillOwner.status === 200 &&
        addresses.status === 200 &&
        JSON.stringify(addresses.body).includes(street) &&
        orders.status === 200 &&
        JSON.stringify(orders.body).includes(marker),
      true,
      `password change must reject a one-character password without replacing the previous one (change ${changed.status}, attacker login ${attacker.status})`
    )
  })

  void it('rejects a short replacement on password reset and keeps existing customer data on the previous password', async () => {
    const email = uniqueEmail()
    const current = acceptablePassword()
    const replacement = fiveCharacterPassword()
    const answer = 'placeholder-answer'
    const street = `reset-${randomBytes(4).toString('hex')}`
    const created = await register(email, current, current)
    assert.equal(created.status, 201)
    const userId = created.body.data.id

    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({ UserId: userId, SecurityQuestionId: 1, answer })
    assert.equal(answerRes.status, 201)

    const owner = await login(email, current)
    assert.equal(owner.status, 200)
    const token = owner.body.authentication.token
    const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const saved = await request(app).post('/api/Addresss').set(auth).send({
      fullName: 'Reset Customer',
      mobileNum: 1234567,
      zipCode: 'NX 101',
      streetAddress: street,
      city: 'NYC',
      state: 'NY',
      country: 'USA'
    })
    assert.equal(saved.status, 201)

    const marker = `reset-order-${randomBytes(4).toString('hex')}`
    await ordersCollection.insert({
      orderId: `test-${randomBytes(4).toString('hex')}`,
      email: maskedOrderEmail(email),
      totalPrice: 1,
      bonus: 0,
      products: [{ name: marker, quantity: 1, price: 1, total: 1 }],
      eta: '5',
      delivered: false
    })

    const reset = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({ email, answer, new: replacement, repeat: replacement })
    const attacker = await login(email, replacement)
    const attackerToken = attacker.body?.authentication?.token
    let attackerSawPrivateData = false
    if (attackerToken) {
      const attackerAuth = { Authorization: 'Bearer ' + attackerToken, 'content-type': 'application/json' }
      const addresses = await request(app).get('/api/Addresss').set(attackerAuth)
      const orders = await request(app).get('/rest/order-history').set(attackerAuth)
      const basket = await request(app).get(`/rest/basket/${attacker.body.authentication.bid}`).set(attackerAuth)
      attackerSawPrivateData = addresses.status === 200 || orders.status === 200 || basket.status === 200
    }

    const stillOwner = await login(email, current)
    const stillAuth = { Authorization: 'Bearer ' + stillOwner.body?.authentication?.token, 'content-type': 'application/json' }
    const addresses = stillOwner.body?.authentication?.token
      ? await request(app).get('/api/Addresss').set(stillAuth)
      : { status: 0, body: {} }
    const orders = stillOwner.body?.authentication?.token
      ? await request(app).get('/rest/order-history').set(stillAuth)
      : { status: 0, body: {} }

    assert.equal(
      reset.status >= 400 &&
        attackerToken === undefined &&
        attackerSawPrivateData === false &&
        stillOwner.status === 200 &&
        addresses.status === 200 &&
        JSON.stringify(addresses.body).includes(street) &&
        orders.status === 200 &&
        JSON.stringify(orders.body).includes(marker),
      true,
      `password reset must reject a five-character password without replacing the previous one (reset ${reset.status}, attacker login ${attacker.status})`
    )
  })

  void it('still accepts a long uncommon password and lets that customer read their own basket, address, and orders', async () => {
    const email = uniqueEmail()
    const password = acceptablePassword()
    const street = `own-${randomBytes(4).toString('hex')}`
    const created = await register(email, password, password)
    assert.equal(created.status, 201)

    const session = await login(email, password)
    assert.equal(session.status, 200)
    const token = session.body.authentication.token
    const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const saved = await request(app).post('/api/Addresss').set(auth).send({
      fullName: 'Strong Password Customer',
      mobileNum: 1234567,
      zipCode: 'NX 101',
      streetAddress: street,
      city: 'NYC',
      state: 'NY',
      country: 'USA'
    })
    assert.equal(saved.status, 201)

    const marker = `own-order-${randomBytes(4).toString('hex')}`
    await ordersCollection.insert({
      orderId: `test-${randomBytes(4).toString('hex')}`,
      email: maskedOrderEmail(email),
      totalPrice: 1,
      bonus: 0,
      products: [{ name: marker, quantity: 1, price: 1, total: 1 }],
      eta: '5',
      delivered: false
    })

    const basket = await request(app).get(`/rest/basket/${session.body.authentication.bid}`).set(auth)
    const addresses = await request(app).get('/api/Addresss').set(auth)
    const orders = await request(app).get('/rest/order-history').set(auth)
    assert.equal(basket.status, 200)
    assert.equal(basket.body.data.id, session.body.authentication.bid)
    assert.equal(addresses.status, 200)
    assert.ok(JSON.stringify(addresses.body).includes(street))
    assert.equal(orders.status, 200)
    assert.ok(JSON.stringify(orders.body).includes(marker))
  })
})
