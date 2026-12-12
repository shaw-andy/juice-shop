/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'

let app: Express
const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }
const jsonHeader = { 'content-type': 'application/json' }
const password = 'placeholder-password'

async function registerAndLogin (email: string, registration: Record<string, unknown> = {}) {
  const userRes = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({ email, password, passwordRepeat: password, ...registration })
  assert.equal(userRes.status, 201)
  const { token } = await login(app, { email, password })
  return { userId: userRes.body.data.id as number, authHeader: { Authorization: `Bearer ${token}`, 'content-type': 'application/json' } }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/api/SecurityAnswers', () => {
  void it('GET all security answers is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .get('/api/SecurityAnswers')
      .set(authHeader)

    assert.equal(res.status, 401)
  })

  void it('POST new security answer for user who already has one fails from unique constraint', async () => {
    const { authHeader } = await registerAndLogin('answered.user@te.st', { securityQuestion: { id: 1 }, securityAnswer: 'Horst' })
    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(authHeader)
      .send({
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

    assert.equal(res.status, 400)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.message, 'Validation error')
  })

  void it('POST new security answer without being logged in is forbidden', async () => {
    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({
        UserId: 1,
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

    assert.equal(res.status, 401)
  })

  void it('POST new security answer is stored for the logged-in user instead of the UserId in the request', async () => {
    const victim = await registerAndLogin('answer.victim@te.st')
    const { userId, authHeader } = await registerAndLogin('answer.caller@te.st')
    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(authHeader)
      .send({
        UserId: victim.userId,
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

    assert.equal(res.status, 201)
    assert.equal(res.body.data.UserId, userId)
    const victimQuestion = await request(app).get('/rest/user/security-question').query({ email: 'answer.victim@te.st' })
    assert.deepEqual(victimQuestion.body, {})
  })
})

void describe('/api/SecurityAnswers/:id', () => {
  void it('GET existing security answer by id is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .get('/api/SecurityAnswers/1')
      .set(authHeader)

    assert.equal(res.status, 401)
  })

  void it('POST security answer for a newly registered user', async () => {
    const { authHeader } = await registerAndLogin('new.user@te.st')

    const res = await request(app)
      .post('/api/SecurityAnswers')
      .set(authHeader)
      .send({
        SecurityQuestionId: 1,
        answer: 'Horst'
      })

    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.id, 'number')
    assert.equal(typeof res.body.data.createdAt, 'string')
    assert.equal(typeof res.body.data.updatedAt, 'string')
  })

  void it('security answer given during registration is stored for the new user', async () => {
    await registerAndLogin('registered.with.answer@te.st', { securityQuestion: { id: 2 }, securityAnswer: 'Horst' })
    const res = await request(app).get('/rest/user/security-question').query({ email: 'registered.with.answer@te.st' })

    assert.equal(res.status, 200)
    assert.equal(res.body.question.id, 2)
  })

  void it('PUT update existing security answer is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .put('/api/SecurityAnswers/1')
      .set(authHeader)
      .send({
        answer: 'Blurp'
      })

    assert.equal(res.status, 401)
  })

  void it('DELETE existing security answer is forbidden via public API even when authenticated', async () => {
    const res = await request(app)
      .delete('/api/SecurityAnswers/1')
      .set(authHeader)

    assert.equal(res.status, 401)
  })
})
