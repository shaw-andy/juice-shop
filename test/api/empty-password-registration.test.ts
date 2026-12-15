/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-not-a-secret'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

interface BlankLoginProbe {
  loginStatus: number
  hasSession: boolean
  basketStatus: number | undefined
  basketBelongsToRegisteredUser: boolean
  orderStatus: number | undefined
  addressStatus: number | undefined
  addressReadable: boolean
}

async function registerUser (email: string, password: string, passwordRepeat: string | undefined) {
  const payload: { email: string, password: string, passwordRepeat?: string } = { email, password }
  if (passwordRepeat !== undefined) {
    payload.passwordRepeat = passwordRepeat
  }
  return await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send(payload)
}

async function probeBlankLogin (email: string, registeredUserId: number | undefined, password: string | undefined): Promise<BlankLoginProbe> {
  const payload: { email: string, password?: string } = { email }
  if (password !== undefined) {
    payload.password = password
  }
  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send(payload)

  const token = loginRes.body?.authentication?.token
  const bid = loginRes.body?.authentication?.bid
  const hasSession = typeof token === 'string' && token.length > 0
  let basketStatus: number | undefined
  let basketBelongsToRegisteredUser = false
  let orderStatus: number | undefined
  let addressStatus: number | undefined
  let addressReadable = false

  if (hasSession) {
    const authHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
    if (bid !== undefined && bid !== null) {
      const basketRes = await request(app).get('/rest/basket/' + bid).set(authHeader)
      basketStatus = basketRes.status
      basketBelongsToRegisteredUser = basketRes.status === 200 &&
        registeredUserId !== undefined &&
        basketRes.body?.data?.UserId === registeredUserId
    }
    const orderRes = await request(app).get('/rest/order-history').set(authHeader)
    orderStatus = orderRes.status
    const addressRes = await request(app).get('/api/Addresss').set(authHeader)
    addressStatus = addressRes.status
    addressReadable = addressRes.status === 200 && Array.isArray(addressRes.body?.data)

    const created = await request(app)
      .post('/api/Addresss')
      .set(authHeader)
      .send({
        fullName: 'Registered Customer',
        mobileNum: '9800000000',
        zipCode: 'NX 101',
        streetAddress: '1 Training Lane',
        city: 'NYC',
        state: 'NY',
        country: 'USA'
      })
    if (created.status === 201) {
      const reread = await request(app).get('/api/Addresss').set(authHeader)
      addressStatus = reread.status
      addressReadable = reread.status === 200 &&
        Array.isArray(reread.body?.data) &&
        reread.body.data.some((address: { streetAddress?: string }) => address.streetAddress === '1 Training Lane')
    }
  }

  return { loginStatus: loginRes.status, hasSession, basketStatus, basketBelongsToRegisteredUser, orderStatus, addressStatus, addressReadable }
}

function assertNoBlankSession (registrationStatus: number, probe: BlankLoginProbe) {
  const opened = probe.loginStatus === 200 || probe.hasSession
  assert.equal(
    opened,
    false,
    `blank password must not open the registered customer's session (registration ${registrationStatus}, login ${probe.loginStatus}, basket ${probe.basketStatus} owned=${probe.basketBelongsToRegisteredUser}, orders ${probe.orderStatus}, addresses ${probe.addressStatus} readable=${probe.addressReadable})`
  )
}

void describe('whitespace password registration must not be an empty-password login', () => {
  const whitespacePasswords = [
    ' '.repeat(5),
    '\t'.repeat(5),
    '\n'.repeat(5),
    '\u00a0'.repeat(5),
    ' \t\n\u00a0 '
  ]

  for (const [index, whitespacePassword] of whitespacePasswords.entries()) {
    void it(`rejects blank login after registration password ${index} is only whitespace`, async () => {
      const email = `blank-reg-${index}@example.test`
      const registration = await registerUser(email, whitespacePassword, whitespacePassword)
      const registeredUserId = registration.body?.data?.id

      const emptyPassword = await probeBlankLogin(email, registeredUserId, '')
      assertNoBlankSession(registration.status, emptyPassword)

      const omittedPassword = await probeBlankLogin(email, registeredUserId, undefined)
      assertNoBlankSession(registration.status, omittedPassword)
    })
  }

  void it('rejects blank login when an empty password is submitted with a repeat field', async () => {
    const email = 'empty-with-repeat@example.test'
    let registrationStatus = 0
    let registeredUserId: number | undefined
    try {
      const registration = await registerUser(email, '', '')
      registrationStatus = registration.status
      registeredUserId = registration.body?.data?.id
    } catch {
      registrationStatus = 0
    }
    const probe = await probeBlankLogin(email, registeredUserId, '')
    assertNoBlankSession(registrationStatus, probe)
  })

  void it('rejects blank login for an account registered with a non-blank password', async () => {
    const email = 'normal-password@example.test'
    const registration = await registerUser(email, placeholderPassword, placeholderPassword)
    assert.equal(registration.status, 201)
    const probe = await probeBlankLogin(email, registration.body?.data?.id, '')
    assertNoBlankSession(registration.status, probe)

    const realLogin = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: placeholderPassword })
    assert.equal(realLogin.status, 200)
    assert.equal(typeof realLogin.body.authentication.token, 'string')
  })

  void it('rejects blank login after a password change to whitespace only', async () => {
    const email = 'change-whitespace@example.test'
    const registration = await registerUser(email, placeholderPassword, placeholderPassword)
    assert.equal(registration.status, 201)
    const loginRes = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email, password: placeholderPassword })
    assert.equal(loginRes.status, 200)
    const token = loginRes.body.authentication.token

    const whitespacePassword = ' '.repeat(5)
    const changeRes = await request(app)
      .get('/rest/user/change-password')
      .query({ current: placeholderPassword, new: whitespacePassword, repeat: whitespacePassword })
      .set({ Authorization: 'Bearer ' + token })
    assert.ok(changeRes.status === 200 || changeRes.status === 401)

    const probe = await probeBlankLogin(email, registration.body?.data?.id, '')
    assertNoBlankSession(registration.status, probe)
  })

  void it('rejects blank login after a password reset to whitespace only', async () => {
    const email = 'reset-whitespace@example.test'
    const registration = await registerUser(email, placeholderPassword, placeholderPassword)
    assert.equal(registration.status, 201)
    const userId = registration.body.data.id

    const questions = await request(app).get('/api/SecurityQuestions')
    assert.equal(questions.status, 200)
    const questionId = questions.body.data[0].id
    const answer = 'placeholder-answer'

    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({ UserId: userId, SecurityQuestionId: questionId, answer })
    assert.equal(answerRes.status, 201)

    const whitespacePassword = ' '.repeat(5)
    const resetRes = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email,
        answer,
        new: whitespacePassword,
        repeat: whitespacePassword
      })
    assert.ok(resetRes.status === 200 || resetRes.status === 401)

    const probe = await probeBlankLogin(email, userId, '')
    assertNoBlankSession(registration.status, probe)
  })
})
