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
import * as security from '../../lib/insecurity'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function solvedCaptcha () {
  const captchaRes = await request(app).get('/rest/captcha')
  assert.equal(captchaRes.status, 200)
  assert.equal(typeof captchaRes.body.captchaId, 'number')
  assert.equal(typeof captchaRes.body.answer, 'string')
  return {
    captchaId: captchaRes.body.captchaId,
    captcha: captchaRes.body.answer
  }
}

async function registerUser (email: string) {
  const res = await register(app, { email, password: placeholderPassword })
  assert.equal(typeof res.body.data.id, 'number')
  return res.body.data.id as number
}

async function sessionUserId (email: string) {
  const { token } = await login(app, { email, password: placeholderPassword })
  const sessionUser = security.authenticatedUsers.get(token)
  assert.equal(typeof sessionUser?.data?.id, 'number')
  return { token, userId: sessionUser.data.id as number }
}

async function listedFeedback (comment: string) {
  const listed = await request(app).get('/api/Feedbacks/')
  assert.equal(listed.status, 200)
  const rows = listed.body.data as Array<{ comment: string, UserId: number | null }>
  const matches = rows.filter((row) => row.comment === comment)
  assert.equal(matches.length, 1)
  return matches[0]
}

void describe('feedback author is taken from the session', () => {
  void it('anonymous create ignores a client-supplied user id', async () => {
    const victimId = await registerUser('feedback-victim-anonymous@example.com')
    const comment = 'anonymous forged author ' + victimId
    const captcha = await solvedCaptcha()

    const created = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment,
        rating: 1,
        UserId: victimId,
        ...captcha
      })

    assert.equal(created.status, 201)
    const listed = await listedFeedback(comment)
    assert.deepEqual(
      { created: created.body.data.UserId, listed: listed.UserId },
      { created: null, listed: null }
    )
  })

  void it('anonymous create ignores a client-supplied user id sent as a string', async () => {
    const victimId = await registerUser('feedback-victim-string@example.com')
    const comment = 'anonymous string author ' + victimId
    const captcha = await solvedCaptcha()

    const created = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment,
        rating: 1,
        UserId: String(victimId),
        ...captcha
      })

    assert.equal(created.status, 201)
    const listed = await listedFeedback(comment)
    assert.deepEqual(
      { created: created.body.data.UserId, listed: listed.UserId },
      { created: null, listed: null }
    )
  })

  void it('signed-in create stores the session user id when the body names another account', async () => {
    const victimId = await registerUser('feedback-victim-session@example.com')
    await registerUser('feedback-author-session@example.com')
    const author = await sessionUserId('feedback-author-session@example.com')
    const comment = 'session forged author ' + victimId + ' ' + author.userId
    const captcha = await solvedCaptcha()

    const created = await request(app)
      .post('/api/Feedbacks')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + author.token })
      .send({
        comment,
        rating: 2,
        UserId: victimId,
        ...captcha
      })

    assert.equal(created.status, 201)
    assert.notEqual(author.userId, victimId)
    const listed = await listedFeedback(comment)
    assert.deepEqual(
      { created: created.body.data.UserId, listed: listed.UserId },
      { created: author.userId, listed: author.userId }
    )
  })

  void it('signed-in create stores the session user id when the body omits the user id', async () => {
    await registerUser('feedback-author-omitted@example.com')
    const author = await sessionUserId('feedback-author-omitted@example.com')
    const comment = 'session omitted author ' + author.userId
    const captcha = await solvedCaptcha()

    const created = await request(app)
      .post('/api/Feedbacks')
      .set({ ...jsonHeader, Authorization: 'Bearer ' + author.token })
      .send({
        comment,
        rating: 3,
        ...captcha
      })

    assert.equal(created.status, 201)
    const listed = await listedFeedback(comment)
    assert.deepEqual(
      { created: created.body.data.UserId, listed: listed.UserId },
      { created: author.userId, listed: author.userId }
    )
  })

  void it('wrong captcha answer does not store a client-supplied user id', async () => {
    const victimId = await registerUser('feedback-victim-captcha@example.com')
    const comment = 'captcha rejected author ' + victimId
    const captcha = await solvedCaptcha()

    const created = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment,
        rating: 1,
        UserId: victimId,
        captchaId: captcha.captchaId,
        captcha: captcha.captcha + '0'
      })

    assert.equal(created.status, 401)
    const listed = await request(app).get('/api/Feedbacks/')
    assert.equal(listed.status, 200)
    const rows = listed.body.data as Array<{ comment: string }>
    assert.equal(rows.some((row) => row.comment === comment), false)
  })
})
