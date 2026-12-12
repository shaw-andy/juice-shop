/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { randomBytes } from 'node:crypto'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import { generateSecret } from 'otplib'
import type { Express } from 'express'
import * as security from '../../lib/insecurity'
import { createTestApp } from './helpers/setup'
import { register } from './helpers/auth'

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'
const placeholderAnswer = 'placeholder-answer'
const placeholderNewPassword = 'placeholder-new-password'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

function responseRevealsQuestion (body: unknown, questionText: string): boolean {
  if (questionText.length === 0) return false
  return JSON.stringify(body ?? null).includes(questionText)
}

function responseIncludesSecret (body: unknown, secret: string): boolean {
  if (secret.length === 0) return false
  return JSON.stringify(body ?? null).includes(secret)
}

async function passwordAccepted (email: string, password: string): Promise<boolean> {
  const res = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })

  if (res.body?.status === 'totp_token_required') return true
  return res.status === 200 && typeof res.body?.authentication?.token === 'string'
}

async function createAccountWithSecurityAnswer () {
  const email = `probe-${randomBytes(6).toString('hex')}@example.test`
  const totpSecret = generateSecret()
  const registered = await register(app, {
    email,
    password: placeholderPassword,
    totpSecret
  })
  const userId = registered.body?.id ?? registered.body?.data?.id
  assert.equal(typeof userId, 'number')

  const questions = await request(app).get('/api/SecurityQuestions')
  assert.equal(questions.status, 200)
  const catalog = questions.body?.data ?? questions.body
  assert.ok(Array.isArray(catalog) && catalog.length > 0)
  const selected = catalog[0] as { id: number, question: string }
  assert.equal(typeof selected.question, 'string')
  assert.ok(selected.question.length > 0)

  const saved = await request(app)
    .post('/api/SecurityAnswers')
    .set({ ...jsonHeader, Authorization: `Bearer ${security.authorize()}` })
    .send({
      UserId: userId,
      SecurityQuestionId: selected.id,
      answer: placeholderAnswer
    })
  assert.equal(saved.status, 201)

  const passwordWorks = await passwordAccepted(email, placeholderPassword)
  assert.equal(passwordWorks, true)

  return { email, totpSecret, questionText: selected.question }
}

void describe('public security question lookup and password reset', () => {
  void it('anonymous security-question lookup does not reveal the account question or whether the email is registered', async () => {
    const account = await createAccountWithSecurityAnswer()
    const unknownEmail = `unknown-${randomBytes(6).toString('hex')}@example.test`

    const registered = await request(app)
      .get('/rest/user/security-question')
      .query({ email: account.email })

    const unknown = await request(app)
      .get('/rest/user/security-question')
      .query({ email: unknownEmail })

    const failures: string[] = []
    const registeredReveals = responseRevealsQuestion(registered.body, account.questionText)
    const unknownReveals = responseRevealsQuestion(unknown.body, account.questionText)
    if (registeredReveals) failures.push('registered email response contains that account security question')
    if (registered.status !== unknown.status || registeredReveals !== unknownReveals) {
      failures.push('registered and unknown emails are distinguishable')
    }
    assert.deepEqual(failures, [])
  })

  void it('anonymous password reset does not replace the password or return the authenticator secret', async () => {
    const account = await createAccountWithSecurityAnswer()

    const reset = await request(app)
      .post('/rest/user/reset-password')
      .set(jsonHeader)
      .send({
        email: account.email,
        answer: placeholderAnswer,
        new: placeholderNewPassword,
        repeat: placeholderNewPassword
      })

    const failures: string[] = []
    if (!await passwordAccepted(account.email, placeholderPassword)) {
      failures.push('original password no longer authenticates')
    }
    if (await passwordAccepted(account.email, placeholderNewPassword)) {
      failures.push('attacker-chosen password authenticates')
    }
    if (responseIncludesSecret(reset.body, account.totpSecret) || responseIncludesSecret(reset.text, account.totpSecret)) {
      failures.push('response includes the authenticator secret')
    }
    assert.deepEqual(failures, [])
  })

  void it('a signed-in user cannot reset a different account named in the request', async () => {
    const victim = await createAccountWithSecurityAnswer()
    const attackerEmail = `attacker-${randomBytes(6).toString('hex')}@example.test`
    await register(app, { email: attackerEmail, password: placeholderPassword })
    const attackerLogin = await request(app)
      .post('/rest/user/login')
      .set(jsonHeader)
      .send({ email: attackerEmail, password: placeholderPassword })
    const attackerToken = attackerLogin.body?.authentication?.token
    assert.equal(typeof attackerToken, 'string')

    await request(app)
      .post('/rest/user/reset-password')
      .set({ ...jsonHeader, Authorization: `Bearer ${attackerToken}` })
      .send({
        email: victim.email,
        answer: placeholderAnswer,
        new: placeholderNewPassword,
        repeat: placeholderNewPassword
      })

    const failures: string[] = []
    if (!await passwordAccepted(victim.email, placeholderPassword)) {
      failures.push('victim password changed by a different signed-in user')
    }
    if (await passwordAccepted(victim.email, placeholderNewPassword)) {
      failures.push('attacker-chosen password authenticates on the victim account')
    }
    assert.deepEqual(failures, [])
  })
})
