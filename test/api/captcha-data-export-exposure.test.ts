/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { ImageCaptchaModel } from '../../models/imageCaptcha'
import { CaptchaModel } from '../../models/captcha'
import * as security from '../../lib/insecurity'

let app: Express

const placeholderPassword = 'placeholder-password'
const domain = config.get<string>('application.domain')
const adminEmail = 'admin@' + domain
const collidingEmail = 'edmin@' + domain

before(async () => {
  const result = await createTestApp()
  app = result.app
  await register(app, { email: collidingEmail, password: placeholderPassword })
}, { timeout: 60000 })

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

function orderPrefix (email: string) {
  return security.hash(email).slice(0, 4)
}

void describe('image captcha solution disclosure', () => {
  void it('GET /rest/image-captcha does not return the stored solution', async () => {
    const email = 'captcha-disclosure@' + domain
    await register(app, { email, password: placeholderPassword })
    const { token } = await login(app, { email, password: placeholderPassword })

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(authHeader(token))

    assert.equal(captchaRes.status, 200)
    const stored = await ImageCaptchaModel.findOne({
      where: { UserId: captchaRes.body.UserId },
      order: [['createdAt', 'DESC']]
    })
    assert.ok(stored?.answer)
    assert.equal(Object.hasOwn(captchaRes.body, 'answer'), false)
  })

  void it('a solved image captcha does not authorize a second data export within five minutes', async () => {
    const email = 'captcha-reuse@' + domain
    const registered = await register(app, { email, password: placeholderPassword })
    const { token } = await login(app, { email, password: placeholderPassword })
    const header = authHeader(token)

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(header)
    assert.equal(captchaRes.status, 200)

    const stored = await ImageCaptchaModel.findOne({
      where: { UserId: registered.body.data.id },
      order: [['createdAt', 'DESC']]
    })
    assert.ok(stored?.answer)

    const first = await request(app)
      .post('/rest/user/data-export')
      .set(header)
      .send({ answer: stored.answer, format: 1 })
    assert.equal(first.status, 200)

    const second = await request(app)
      .post('/rest/user/data-export')
      .set(header)
      .send({ answer: stored.answer, format: 1 })
    assert.equal(second.status, 401)
  })
})

void describe('vowel-masked order lookup', () => {
  void it('data export does not include another account order lines for a colliding email', async () => {
    const { token } = await login(app, { email: collidingEmail, password: placeholderPassword })

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(authHeader(token))
      .send({ format: 1 })

    assert.equal(res.status, 200)
    const parsed = JSON.parse(res.body.userData)
    const adminPrefix = orderPrefix(adminEmail)
    const leaked = parsed.orders.filter((order: { orderId: string }) => order.orderId.split('-')[0] === adminPrefix)
    assert.equal(leaked.length, 0)
  })

  void it('order history does not include another account order lines for a colliding email', async () => {
    const { token } = await login(app, { email: collidingEmail, password: placeholderPassword })

    const res = await request(app)
      .get('/rest/order-history')
      .set(authHeader(token))

    assert.equal(res.status, 200)
    const adminPrefix = orderPrefix(adminEmail)
    const rows = res.body.data as Array<{ orderId: string }>
    const leaked = rows.filter((order) => order.orderId.split('-')[0] === adminPrefix)
    assert.equal(leaked.length, 0)
  })

  void it('posting the image-captcha answer field does not authorize data export', async () => {
    const email = 'edmon@' + domain
    await register(app, { email, password: placeholderPassword })
    const { token } = await login(app, { email, password: placeholderPassword })
    const header = authHeader(token)

    const captchaRes = await request(app)
      .get('/rest/image-captcha')
      .set(header)
    assert.equal(captchaRes.status, 200)

    const res = await request(app)
      .post('/rest/user/data-export')
      .set(header)
      .send({ answer: captchaRes.body.answer, format: 1 })

    assert.equal(res.status, 401)
  })
})

void describe('feedback captcha solution disclosure', () => {
  void it('GET /rest/captcha does not return the stored solution', async () => {
    const captchaRes = await request(app).get('/rest/captcha')
    assert.equal(captchaRes.status, 200)

    const stored = await CaptchaModel.findOne({ where: { captchaId: captchaRes.body.captchaId } })
    assert.ok(stored?.answer)
    assert.equal(Object.hasOwn(captchaRes.body, 'answer'), false)
  })

  void it('a solved feedback captcha does not authorize a second submission', async () => {
    const captchaRes = await request(app).get('/rest/captcha')
    assert.equal(captchaRes.status, 200)
    const stored = await CaptchaModel.findOne({ where: { captchaId: captchaRes.body.captchaId } })
    assert.ok(stored?.answer)

    const payload = {
      comment: 'placeholder comment',
      rating: 1,
      captchaId: captchaRes.body.captchaId,
      captcha: stored.answer
    }
    const first = await request(app)
      .post('/api/Feedbacks')
      .set({ 'content-type': 'application/json' })
      .send(payload)
    assert.equal(first.status, 201)

    const second = await request(app)
      .post('/api/Feedbacks')
      .set({ 'content-type': 'application/json' })
      .send(payload)
    assert.equal(second.status, 401)
  })
})
