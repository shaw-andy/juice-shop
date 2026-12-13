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

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'

interface FeedbackRow {
  id: number
  comment: string
  rating: number
  UserId: number | null
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function listFeedback (): Promise<FeedbackRow[]> {
  const res = await request(app).get('/api/Feedbacks')
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  return res.body.data.map((row: FeedbackRow) => ({
    id: row.id,
    comment: row.comment,
    rating: row.rating,
    UserId: row.UserId
  }))
}

function sorted (rows: FeedbackRow[]): FeedbackRow[] {
  return [...rows].sort((a, b) => a.id - b.id)
}

function roleFromLoginToken (token: string): string | undefined {
  const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))
  return payload?.data?.role
}

async function registerCustomer (email: string): Promise<{ id: number, token: string }> {
  const registered = await register(app, { email, password: placeholderPassword })
  assert.equal(registered.body?.data?.role, 'customer')
  assert.equal(typeof registered.body.data.id, 'number')

  const authentication = await login(app, { email, password: placeholderPassword })
  assert.equal(typeof authentication.token, 'string')
  assert.equal(roleFromLoginToken(authentication.token), 'customer')

  return { id: registered.body.data.id, token: authentication.token }
}

async function postFeedback (comment: string, userId?: number): Promise<FeedbackRow> {
  const captchaRes = await request(app).get('/rest/captcha')
  assert.equal(captchaRes.status, 200)

  const payload: { comment: string, rating: number, captchaId: number, captcha: string, UserId?: number } = {
    comment,
    rating: 1,
    captchaId: captchaRes.body.captchaId,
    captcha: captchaRes.body.answer
  }
  if (userId !== undefined) {
    payload.UserId = userId
  }

  const res = await request(app)
    .post('/api/Feedbacks')
    .set(jsonHeader)
    .send(payload)
  assert.equal(res.status, 201)
  assert.equal(typeof res.body.data.id, 'number')
  assert.equal(res.body.data.comment, comment)
  if (userId !== undefined) {
    assert.equal(res.body.data.UserId, userId)
  }
  return {
    id: res.body.data.id,
    comment: res.body.data.comment,
    rating: res.body.data.rating,
    UserId: res.body.data.UserId
  }
}

async function deleteFeedback (id: number, token: string | undefined, bodyId: number): Promise<void> {
  const req = request(app)
    .delete('/api/Feedbacks/' + id)
    .set(jsonHeader)
    .send({ id: bodyId })
  if (token !== undefined) {
    req.set('Authorization', 'Bearer ' + token)
  }
  await req
}

void describe('feedback deletion authorization', { concurrency: 1 }, () => {
  void it('a customer session cannot remove reviews from the public feedback list', async () => {
    const before = await listFeedback()
    assert.ok(before.length > 0)
    assert.ok(before.some((row) => row.UserId !== null))

    const customer = await registerCustomer('feedback-delete-customer@example.com')
    const ownedBySomeoneElse = before.filter((row) => row.UserId !== customer.id)
    assert.ok(ownedBySomeoneElse.length > 0)

    await request(app)
      .delete('/api/Feedbacks')
      .set({ Authorization: 'Bearer ' + customer.token, ...jsonHeader })

    for (const row of ownedBySomeoneElse) {
      const otherId = ownedBySomeoneElse.find((candidate) => candidate.id !== row.id)?.id ?? row.id
      await deleteFeedback(row.id, customer.token, otherId)
    }

    const after = await listFeedback()
    assert.deepEqual(sorted(after.filter((row) => before.some((original) => original.id === row.id))), sorted(before))
  })

  void it('deleting another customer review does not remove that review or a different authorized row', async () => {
    const attacker = await registerCustomer('feedback-delete-attacker@example.com')
    const victim = await registerCustomer('feedback-delete-victim@example.com')
    const attackerFeedback = await postFeedback('attacker review stays', attacker.id)
    const victimFeedback = await postFeedback('victim review stays', victim.id)

    const before = await listFeedback()
    assert.ok(before.some((row) => row.id === attackerFeedback.id))
    assert.ok(before.some((row) => row.id === victimFeedback.id))

    await deleteFeedback(victimFeedback.id, attacker.token, attackerFeedback.id)

    const afterTargetingVictim = await listFeedback()
    assert.deepEqual(sorted(afterTargetingVictim), sorted(before))

    await deleteFeedback(attackerFeedback.id, attacker.token, victimFeedback.id)

    const afterTargetingOwnUrl = await listFeedback()
    const victimStillThere = afterTargetingOwnUrl.find((row) => row.id === victimFeedback.id)
    assert.ok(victimStillThere)
    assert.equal(victimStillThere.comment, victimFeedback.comment)
    assert.equal(victimStillThere.UserId, victim.id)
  })

  void it('an anonymous delete does not remove a public review', async () => {
    const first = await postFeedback('anonymous review one')
    const second = await postFeedback('anonymous review two')
    const before = await listFeedback()
    assert.ok(before.some((row) => row.id === first.id && row.comment === first.comment))
    assert.ok(before.some((row) => row.id === second.id && row.comment === second.comment))

    await deleteFeedback(first.id, undefined, second.id)

    const after = await listFeedback()
    assert.deepEqual(sorted(after), sorted(before))
  })
})
