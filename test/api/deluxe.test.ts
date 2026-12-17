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
import { login } from './helpers/auth'
import { WalletModel } from '../../models/wallet'
import { UserModel } from '../../models/user'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/deluxe-membership', () => {
  void it('GET deluxe membership status for customers', async () => {
    const { token } = await login(app, {
      email: 'bender@' + config.get<string>('application.domain'),
      password: 'OhG0dPlease1nsertLiquor!'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .get('/rest/deluxe-membership')
      .set(authHeader)

    assert.equal(res.status, 200)
    assert.equal(res.body.data.membershipCost, 49)
  })

  void it('GET deluxe membership status for deluxe members throws error', async () => {
    const { token } = await login(app, {
      email: 'ciso@' + config.get<string>('application.domain'),
      password: 'mDLx?94T~1CfVfZMzw@sJ9f?s3L6lbMqE70FfI8^54jbNikY5fymx7c!YbJb'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .get('/rest/deluxe-membership')
      .set(authHeader)

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You are already a deluxe member!')
  })

  void it('GET deluxe membership status for admin throws error', async () => {
    const { token } = await login(app, {
      email: 'admin@' + config.get<string>('application.domain'),
      password: 'admin123'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .get('/rest/deluxe-membership')
      .set(authHeader)

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You are not eligible for deluxe membership!')
  })

  void it('GET deluxe membership status for accountant throws error', async () => {
    const { token } = await login(app, {
      email: 'accountant@' + config.get<string>('application.domain'),
      password: 'i am an awesome accountant'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .get('/rest/deluxe-membership')
      .set(authHeader)

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'You are not eligible for deluxe membership!')
  })

  void it('POST upgrade deluxe membership status for customers with card payment', async () => {
    const { token } = await login(app, {
      email: `bender@${config.get<string>('application.domain')}`,
      password: 'OhG0dPlease1nsertLiquor!'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const cardsRes = await request(app)
      .get('/api/Cards')
      .set(authHeader)

    assert.equal(cardsRes.status, 200)

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'card',
        paymentId: cardsRes.body.data[0].id.toString()
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
  })

  void it('POST upgrade deluxe membership status for customers with wallet payment', async () => {
    const { token } = await login(app, {
      email: `mc.safesearch@${config.get<string>('application.domain')}`,
      password: 'Mr. N00dles'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'wallet'
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
  })

  void it('POST wallet upgrade does not grant deluxe when the customer has no wallet', async () => {
    const email = `nowallet${Date.now()}@${config.get<string>('application.domain')}`
    const password = 'password'
    const userRes = await request(app)
      .post('/api/Users')
      .send({ email, password, passwordRepeat: password })

    assert.equal(userRes.status, 201)
    const userId = userRes.body.data.id

    const { token } = await login(app, { email, password })
    await WalletModel.destroy({ where: { UserId: userId } })

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ paymentMode: 'wallet' })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Insuffienct funds in Wallet')
    const user = await UserModel.findByPk(userId)
    assert.equal(user?.role, 'customer')
  })

  void it('POST wallet upgrade charges a funded wallet', async () => {
    const email = `morty@${config.get<string>('application.domain')}`
    const { token } = await login(app, {
      email,
      password: 'focusOnScienceMorty!focusOnScience'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    const before = await request(app)
      .get('/rest/wallet/balance')
      .set(authHeader)
    assert.equal(before.status, 200)
    const balanceBefore = before.body.data

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({ paymentMode: 'wallet' })

    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    const after = await request(app)
      .get('/rest/wallet/balance')
      .set(authHeader)
    assert.equal(after.status, 200)
    assert.equal(after.body.data, balanceBefore - 49)
  })

  void it('POST upgrade deluxe membership fails for customers with insufficient wallet balance', async () => {
    const { token } = await login(app, {
      email: `amy@${config.get<string>('application.domain')}`,
      password: 'K1f.....................'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'wallet'
      })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Insuffienct funds in Wallet')
  })

  void it('POST deluxe membership status with wrong card id throws error', async () => {
    const { token } = await login(app, {
      email: `jim@${config.get<string>('application.domain')}`,
      password: 'ncc-1701'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'card',
        paymentId: 1337
      })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Invalid Card')
  })

  void it('POST deluxe membership status for deluxe members throws error', async () => {
    const { token } = await login(app, {
      email: 'ciso@' + config.get<string>('application.domain'),
      password: 'mDLx?94T~1CfVfZMzw@sJ9f?s3L6lbMqE70FfI8^54jbNikY5fymx7c!YbJb'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'wallet'
      })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Something went wrong. Please try again!')
  })

  void it('POST deluxe membership status for admin throws error', async () => {
    const { token } = await login(app, {
      email: 'admin@' + config.get<string>('application.domain'),
      password: 'admin123'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'wallet'
      })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Something went wrong. Please try again!')
  })

  void it('POST deluxe membership status for accountant throws error', async () => {
    const { token } = await login(app, {
      email: 'accountant@' + config.get<string>('application.domain'),
      password: 'i am an awesome accountant'
    })
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const res = await request(app)
      .post('/rest/deluxe-membership')
      .set(authHeader)
      .send({
        paymentMode: 'wallet'
      })

    assert.equal(res.status, 400)
    assert.equal(res.body.error, 'Something went wrong. Please try again!')
  })
})
