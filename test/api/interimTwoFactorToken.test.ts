/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSecret, generateSync } from 'otplib'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { ComplaintModel } from '../../models/complaint'
import { ProductModel } from '../../models/product'
import { RecycleModel } from '../../models/recycle'
import { PrivacyRequestModel } from '../../models/privacyRequests'
import { BasketItemModel } from '../../models/basketitem'
import { reviewsCollection } from '../../data/mongodb'

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'
const complaintMarker = 'placeholder-complaint-from-interim-token'
const productMarker = 'placeholder-product-from-interim-token'
const recycleQuantity = 424242

let app: Express
let sessionHeader: { Authorization: string, 'content-type': string }
let interimHeader: { Authorization: string, 'content-type': string }
let interimToken: string
let totpSecret: string
let userEmail: string
let userId: number
let userBasketId: number
let basketItemId: number
let basketItemQuantity: number
let deletableBasketItemId: number

function succeeded (status: number) {
  return status >= 200 && status < 300
}

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

before(async () => {
  const result = await createTestApp()
  app = result.app

  userEmail = `interim-token-${Date.now()}@example.test`
  await register(app, { email: userEmail, password: placeholderPassword })

  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email: userEmail, password: placeholderPassword })
  assert.equal(loginRes.status, 200)
  const sessionToken = loginRes.body.authentication.token
  userBasketId = loginRes.body.authentication.bid
  sessionHeader = bearer(sessionToken)

  const usersRes = await request(app).get('/api/Users').set(sessionHeader)
  assert.equal(usersRes.status, 200)
  const created = usersRes.body.data.find((user: { email: string }) => user.email === userEmail)
  assert.ok(created)
  userId = created.id

  const complaintRes = await request(app)
    .post('/api/Complaints')
    .set(sessionHeader)
    .send({ message: complaintMarker, UserId: userId })
  assert.equal(complaintRes.status, 201)

  const basketRes = await request(app)
    .post('/api/BasketItems')
    .set(sessionHeader)
    .send({ BasketId: userBasketId, ProductId: 1, quantity: 2 })
  assert.equal(basketRes.status, 200)
  basketItemId = basketRes.body.data.id
  basketItemQuantity = basketRes.body.data.quantity

  const secondBasketRes = await request(app)
    .post('/api/BasketItems')
    .set(sessionHeader)
    .send({ BasketId: userBasketId, ProductId: 6, quantity: 1 })
  assert.equal(secondBasketRes.status, 200)
  deletableBasketItemId = secondBasketRes.body.data.id

  totpSecret = generateSecret()
  const setupRes = await request(app)
    .post('/rest/2fa/setup')
    .set(sessionHeader)
    .send({
      password: placeholderPassword,
      setupToken: security.authorize({
        secret: totpSecret,
        type: 'totp_setup_secret'
      }),
      initialToken: generateSync({ secret: totpSecret })
    })
  assert.equal(setupRes.status, 200)

  const interimLogin = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email: userEmail, password: placeholderPassword })
  assert.equal(interimLogin.status, 401)
  assert.equal(interimLogin.body.status, 'totp_token_required')
  assert.equal(typeof interimLogin.body.data.tmpToken, 'string')
  interimToken = interimLogin.body.data.tmpToken
  interimHeader = bearer(interimToken)
}, { timeout: 60000 })

void describe('interim two-factor token', { concurrency: false }, () => {
  void it('still completes second-factor verification', async () => {
    const res = await request(app)
      .post('/rest/2fa/verify')
      .set(jsonHeader)
      .send({
        tmpToken: interimToken,
        totpToken: generateSync({ secret: totpSecret })
      })

    assert.equal(res.status, 200)
    assert.equal(typeof res.body.authentication?.token, 'string')
    assert.notEqual(res.body.authentication.token, interimToken)
  })

  void it('does not open the customer list', async () => {
    const res = await request(app).get('/api/Users').set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.equal(JSON.stringify(res.body).includes(userEmail), false)
  })

  void it('does not open one customer record', async () => {
    const res = await request(app).get('/api/Users/' + userId).set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.equal(JSON.stringify(res.body).includes(userEmail), false)
  })

  void it('does not open the authentication-details customer list', async () => {
    const res = await request(app).get('/rest/user/authentication-details').set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.equal(JSON.stringify(res.body).includes(userEmail), false)
  })

  void it('does not list complaint records', async () => {
    const res = await request(app).get('/api/Complaints').set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.equal(JSON.stringify(res.body).includes(complaintMarker), false)
  })

  void it('does not store a complaint submitted with the interim token', async () => {
    const submitted = 'placeholder-complaint-submitted-with-interim-token'
    const before = await ComplaintModel.count({ where: { message: submitted } })

    const res = await request(app)
      .post('/api/Complaints')
      .set(interimHeader)
      .send({ message: submitted, UserId: userId })

    const after = await ComplaintModel.count({ where: { message: submitted } })
    assert.equal(succeeded(res.status), false)
    assert.equal(after, before)
  })

  void it('does not list shopping-cart lines', async () => {
    const res = await request(app).get('/api/BasketItems').set(interimHeader)

    assert.equal(succeeded(res.status), false)
    const listed = Array.isArray(res.body?.data) ? res.body.data : []
    assert.equal(listed.some((item: { id: number }) => item.id === basketItemId), false)
  })

  void it('does not read one shopping-cart line', async () => {
    const res = await request(app).get('/api/BasketItems/' + basketItemId).set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.notEqual(res.body?.data?.id, basketItemId)
  })

  void it('does not add a shopping-cart line', async () => {
    const before = await BasketItemModel.count()

    const res = await request(app)
      .post('/api/BasketItems')
      .set(interimHeader)
      .send({ BasketId: 1, ProductId: 1, quantity: 1 })

    const after = await BasketItemModel.count()
    assert.equal(succeeded(res.status), false)
    assert.equal(after, before)
  })

  void it('does not delete a shopping-cart line', async () => {
    const res = await request(app).delete('/api/BasketItems/' + deletableBasketItemId).set(interimHeader)
    const stored = await BasketItemModel.findByPk(deletableBasketItemId)
    assert.equal(succeeded(res.status), false)
    assert.ok(stored)
  })

  void it('does not change a shopping-cart line', async () => {
    const res = await request(app)
      .put('/api/BasketItems/' + basketItemId)
      .set(interimHeader)
      .send({ quantity: basketItemQuantity + 5 })

    const stored = await BasketItemModel.findByPk(basketItemId)
    assert.equal(succeeded(res.status), false)
    assert.equal(stored?.quantity, basketItemQuantity)
  })

  void it('does not read a feedback record that requires a signed token', async () => {
    const allowed = await request(app).get('/api/Feedbacks/1').set(sessionHeader)
    assert.equal(allowed.status, 200)
    const comment = allowed.body.data.comment
    assert.equal(typeof comment, 'string')
    assert.ok(comment.length > 0)

    const res = await request(app).get('/api/Feedbacks/1').set(interimHeader)
    assert.equal(succeeded(res.status), false)
    assert.equal(JSON.stringify(res.body).includes(comment), false)
  })

  void it('does not store a product created with the interim token', async () => {
    const before = await ProductModel.count({ where: { name: productMarker } })

    const res = await request(app)
      .post('/api/Products')
      .set(interimHeader)
      .send({
        name: productMarker,
        description: 'placeholder',
        price: 1,
        image: 'placeholder.jpg'
      })

    const after = await ProductModel.count({ where: { name: productMarker } })
    assert.equal(succeeded(res.status), false)
    assert.equal(after, before)
  })

  void it('does not store a recycle request submitted with the interim token', async () => {
    const before = await RecycleModel.count({ where: { quantity: recycleQuantity } })

    const res = await request(app)
      .post('/api/Recycles')
      .set(interimHeader)
      .send({
        quantity: recycleQuantity,
        AddressId: 1,
        isPickup: true,
        date: '2017-05-31'
      })

    const after = await RecycleModel.count({ where: { quantity: recycleQuantity } })
    assert.equal(succeeded(res.status), false)
    assert.equal(after, before)
  })

  void it('does not store a privacy request submitted with the interim token', async () => {
    const before = await PrivacyRequestModel.count({ where: { UserId: userId, deletionRequested: true } })

    const res = await request(app)
      .post('/api/PrivacyRequests')
      .set(interimHeader)
      .send({ UserId: userId, deletionRequested: true })

    const after = await PrivacyRequestModel.count({ where: { UserId: userId, deletionRequested: true } })
    assert.equal(succeeded(res.status), false)
    assert.equal(after, before)
  })

  void it('does not place a wholesale order', async () => {
    const res = await request(app)
      .post('/b2b/v2/orders')
      .set(interimHeader)
      .send({ cid: 'placeholder-customer', orderLinesData: '1' })

    assert.equal(succeeded(res.status), false)
    assert.equal(res.body?.orderNo, undefined)
  })

  void it('does not change a product review', async () => {
    const existing = await reviewsCollection.findOne({})
    assert.ok(existing)
    const original = existing.message
    const marker = 'placeholder-changed-review'

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(interimHeader)
      .send({ id: existing._id, message: marker })

    const stored = await reviewsCollection.findOne({ _id: existing._id })
    assert.equal(stored.message, original)
    assert.equal(succeeded(res.status), false)
  })

  void it('does not act as a signed-in session on the second-factor status route', async () => {
    const res = await request(app).get('/rest/2fa/status').set(interimHeader)

    assert.equal(succeeded(res.status), false)
    assert.notEqual(res.body?.setup, true)
    assert.equal(res.body?.secret, undefined)
  })
})
