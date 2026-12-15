/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { PrivacyRequestModel } from '../../models/privacyRequests'

const placeholderPassword = 'placeholder-password'
const placeholderAnswer = 'placeholder-answer'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('data erasure confirmation', { concurrency: 1 }, () => {
  void it('queues deletion only for the signed-in account when email and security answer match', async () => {
    const account = await registerCustomer('erasure-match@example.test')
    const other = await registerCustomer('erasure-match-other@example.test')

    const res = await postErasure(account.token, {
      email: account.email,
      securityAnswer: placeholderAnswer,
      UserId: other.userId
    })

    assert.equal(res.status < 500, true)
    assert.equal(await queuedCount(account.userId), 1)
    assert.equal(await queuedCount(other.userId), 0)
  })

  void it('does not queue deletion when the security answer is wrong', async () => {
    const account = await registerCustomer('erasure-wrong-answer@example.test')
    const other = await registerCustomer('erasure-wrong-answer-other@example.test')
    const created = watchDeletionCreates()

    const res = await postErasure(account.token, {
      email: account.email,
      securityAnswer: 'placeholder-wrong-answer',
      UserId: other.userId
    })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(account.userId), 0)
    assert.equal(await queuedCount(other.userId), 0)
    assert.equal(tokenCookieCleared(res), false)
    assert.equal(await sessionStillMapsTo(account.token, account.userId), true)
  })

  void it('does not queue deletion when the security answer is empty or omitted', async () => {
    const emptyAnswer = await registerCustomer('erasure-empty-answer@example.test')
    const omittedAnswer = await registerCustomer('erasure-omitted-answer@example.test')
    const created = watchDeletionCreates()

    const emptyRes = await postErasure(emptyAnswer.token, {
      email: emptyAnswer.email,
      securityAnswer: ''
    })
    const omittedRes = await postErasure(omittedAnswer.token, {
      email: omittedAnswer.email
    })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(emptyAnswer.userId), 0)
    assert.equal(await queuedCount(omittedAnswer.userId), 0)
    assert.equal(tokenCookieCleared(emptyRes), false)
    assert.equal(tokenCookieCleared(omittedRes), false)
    assert.equal(await sessionStillMapsTo(emptyAnswer.token, emptyAnswer.userId), true)
    assert.equal(await sessionStillMapsTo(omittedAnswer.token, omittedAnswer.userId), true)
  })

  void it('does not queue deletion when the posted email is a different account', async () => {
    const account = await registerCustomer('erasure-email-mismatch@example.test')
    const other = await registerCustomer('erasure-email-mismatch-other@example.test')
    const created = watchDeletionCreates()

    const res = await postErasure(account.token, {
      email: other.email,
      securityAnswer: placeholderAnswer,
      UserId: other.userId
    })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(account.userId), 0)
    assert.equal(await queuedCount(other.userId), 0)
    assert.equal(tokenCookieCleared(res), false)
    assert.equal(await sessionStillMapsTo(account.token, account.userId), true)
  })

  void it('does not queue deletion for an account that has no security answer', async () => {
    const account = await registerCustomer('erasure-no-answer@example.test', { withAnswer: false })
    const created = watchDeletionCreates()

    const res = await postErasure(account.token, {
      email: account.email,
      securityAnswer: placeholderAnswer
    })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(account.userId), 0)
    assert.equal(tokenCookieCleared(res), false)
  })

  void it('does not queue deletion when the same fields are posted as JSON', async () => {
    const account = await registerCustomer('erasure-json@example.test')
    const created = watchDeletionCreates()

    const res = await request(app)
      .post('/dataerasure/')
      .set({ Cookie: 'token=' + account.token, 'content-type': 'application/json' })
      .send({
        email: account.email,
        securityAnswer: 'placeholder-wrong-answer'
      })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(account.userId), 0)
    assert.equal(tokenCookieCleared(res), false)
  })

  void it('does not queue deletion without a session cookie', async () => {
    const account = await registerCustomer('erasure-anonymous@example.test')
    const created = watchDeletionCreates()

    const res = await postErasure(undefined, {
      email: account.email,
      securityAnswer: placeholderAnswer,
      UserId: account.userId
    })

    created.stop()
    assert.equal(created.userIds.length, 0)
    assert.equal(await queuedCount(account.userId), 0)
    assert.equal(res.status >= 400, true)
  })
})

async function registerCustomer (email: string, options: { withAnswer?: boolean } = {}) {
  const userRes = await request(app)
    .post('/api/Users/')
    .set({ 'content-type': 'application/json' })
    .send({
      email,
      password: placeholderPassword,
      passwordRepeat: placeholderPassword
    })
  assert.equal(userRes.status, 201)
  const userId = userRes.body.data.id as number
  assert.equal(typeof userId, 'number')

  if (options.withAnswer !== false) {
    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set({ Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' })
      .send({
        UserId: userId,
        SecurityQuestionId: 1,
        answer: placeholderAnswer
      })
    assert.equal(answerRes.status, 201)
  }

  const authentication = await login(app, { email, password: placeholderPassword })
  return { userId, email, token: authentication.token as string }
}

function postErasure (token: string | undefined, fields: Record<string, unknown>) {
  const req = request(app).post('/dataerasure/').type('form')
  if (token !== undefined) {
    req.set({ Cookie: 'token=' + token })
  }
  return req.send(fields)
}

function watchDeletionCreates () {
  const userIds: number[] = []
  PrivacyRequestModel.addHook('afterCreate', 'erasure-deletion-watch', (instance: PrivacyRequestModel) => {
    if (instance.deletionRequested) {
      userIds.push(instance.UserId)
    }
  })
  return {
    userIds,
    stop () {
      PrivacyRequestModel.removeHook('afterCreate', 'erasure-deletion-watch')
    }
  }
}

async function queuedCount (userId: number) {
  return await PrivacyRequestModel.count({ where: { UserId: userId, deletionRequested: true } })
}

function tokenCookieCleared (res: Response) {
  const header = res.headers['set-cookie']
  const cookies = Array.isArray(header) ? header : header ? [header] : []
  return cookies.some((cookie) => {
    const pair = cookie.split(';')[0]
    const separator = pair.indexOf('=')
    if (separator === -1) {
      return false
    }
    return pair.slice(0, separator).trim() === 'token' && pair.slice(separator + 1).trim() === ''
  })
}

async function sessionStillMapsTo (token: string, userId: number) {
  const res = await request(app)
    .get('/dataerasure/')
    .set({ Cookie: 'token=' + token })
  return res.status === 200 && security.authenticatedUsers.get(token)?.data?.id === userId
}
