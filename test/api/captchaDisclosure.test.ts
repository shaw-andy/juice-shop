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
import { CaptchaModel } from '../../models/captcha'
import { FeedbackModel } from '../../models/feedback'
import { ImageCaptchaModel } from '../../models/imageCaptcha'
import { UserModel } from '../../models/user'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function primitiveValues (value: unknown, path: string, out: Array<{ path: string, value: string }>) {
  if (value === null || value === undefined) {
    return
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    out.push({ path, value: String(value) })
    return
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      primitiveValues(item, `${path}[${index}]`, out)
    })
    return
  }
  if (typeof value === 'object') {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      primitiveValues(child, path.length > 0 ? `${path}.${key}` : key, out)
    }
  }
}

async function issuedCaptcha () {
  const captchaRes = await request(app).get('/rest/captcha')
  assert.equal(captchaRes.status, 200)
  assert.equal(captchaRes.body?.captchaId !== undefined, true)
  const stored = await CaptchaModel.findOne({ where: { captchaId: captchaRes.body.captchaId } })
  assert.ok(stored)
  assert.equal(typeof stored.answer, 'string')
  assert.equal(stored.answer.length > 0, true)
  const values: Array<{ path: string, value: string }> = []
  primitiveValues(captchaRes.body, '', values)
  return { body: captchaRes.body, stored, values }
}

void describe('GET /rest/captcha', () => {
  void it('does not return the stored solution to an anonymous client', async () => {
    const { stored, values } = await issuedCaptcha()
    const disclosed = values.filter((entry) => entry.path !== 'captchaId' && entry.value === stored.answer)
    assert.deepEqual(disclosed.map((entry) => entry.path), [])
  })
})

void describe('POST /api/Feedbacks captcha', () => {
  void it('rejects every value from the captcha response and stores no public feedback', async () => {
    const user = await UserModel.findOne({ order: [['id', 'ASC']] })
    assert.ok(user)

    for (let attempt = 0; attempt < 2; attempt++) {
      const marker = `captcha-response-value-${attempt}-${Date.now()}`
      const { body, values } = await issuedCaptcha()
      const candidates = values.filter((entry) => entry.path !== 'captchaId')
      assert.equal(candidates.length > 0, true)

      for (const candidate of candidates) {
        const res = await request(app)
          .post('/api/Feedbacks')
          .set(jsonHeader)
          .send({
            comment: marker,
            rating: 1,
            UserId: user.id,
            captchaId: body.captchaId,
            captcha: candidate.value
          })
        if (res.status === 201) {
          assert.fail(`captcha response field ${candidate.path} was accepted and stored feedback for UserId ${String(res.body?.data?.UserId)}`)
        }
      }

      assert.equal(await FeedbackModel.count({ where: { comment: marker } }), 0)
      const listed = await request(app).get('/api/Feedbacks')
      assert.equal(listed.status, 200)
      assert.equal(JSON.stringify(listed.body).includes(marker), false)
    }
  })

  void it('accepts the stored solution once and then refuses that captcha without another feedback row', async () => {
    const marker = `captcha-single-use-${Date.now()}`
    const { body, stored } = await issuedCaptcha()
    const payload = {
      comment: marker,
      rating: 1,
      captchaId: body.captchaId,
      captcha: stored.answer
    }

    const first = await request(app).post('/api/Feedbacks').set(jsonHeader).send(payload)
    assert.equal(first.status, 201)
    assert.equal(await FeedbackModel.count({ where: { comment: marker } }), 1)

    const second = await request(app).post('/api/Feedbacks').set(jsonHeader).send(payload)
    assert.equal(second.status, 401)
    assert.equal(await FeedbackModel.count({ where: { comment: marker } }), 1)

    const listed = await request(app).get('/api/Feedbacks')
    assert.equal(listed.status, 200)
    const occurrences = JSON.stringify(listed.body).split(marker).length - 1
    assert.equal(occurrences, 1)
  })

  void it('burns the captcha on a wrong answer so the stored solution cannot be used afterwards', async () => {
    const marker = `captcha-burned-${Date.now()}`
    const { body, stored } = await issuedCaptcha()

    const wrong = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment: marker,
        rating: 1,
        captchaId: body.captchaId,
        captcha: `${stored.answer}9`
      })
    assert.equal(wrong.status, 401)
    assert.equal(await FeedbackModel.count({ where: { comment: marker } }), 0)

    const later = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment: marker,
        rating: 1,
        captchaId: body.captchaId,
        captcha: stored.answer
      })
    assert.equal(later.status, 401)
    assert.equal(await FeedbackModel.count({ where: { comment: marker } }), 0)
    const listed = await request(app).get('/api/Feedbacks')
    assert.equal(JSON.stringify(listed.body).includes(marker), false)
  })

  void it('allows only one of two overlapping submissions of the same captcha solution', async () => {
    const markerA = `captcha-race-a-${Date.now()}`
    const markerB = `captcha-race-b-${Date.now()}`
    const { body, stored } = await issuedCaptcha()

    const [first, second] = await Promise.all([
      request(app).post('/api/Feedbacks').set(jsonHeader).send({
        comment: markerA,
        rating: 1,
        captchaId: body.captchaId,
        captcha: stored.answer
      }),
      request(app).post('/api/Feedbacks').set(jsonHeader).send({
        comment: markerB,
        rating: 1,
        captchaId: body.captchaId,
        captcha: stored.answer
      })
    ])

    const created = [first, second].filter((res) => res.status === 201)
    assert.equal(created.length, 1)
    assert.equal(await FeedbackModel.count({ where: { comment: [markerA, markerB] } }), 1)
  })
})

void describe('GET /rest/image-captcha', () => {
  void it('does not return the stored solution and that solution cannot be replayed from the response', async () => {
    const email = `captcha-disclosure-${Date.now()}@juice-sh.op`
    const password = 'placeholder-not-a-secret'
    await register(app, { email, password })
    const { token } = await login(app, { email, password })
    const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    const captchaRes = await request(app).get('/rest/image-captcha').set(auth)
    assert.equal(captchaRes.status, 200)

    const user = await UserModel.findOne({ where: { email } })
    assert.ok(user)
    const stored = await ImageCaptchaModel.findOne({
      where: { UserId: user.id },
      order: [['createdAt', 'DESC']]
    })
    assert.ok(stored)
    assert.equal(typeof stored.answer, 'string')
    assert.equal(stored.answer.length > 0, true)

    const values: Array<{ path: string, value: string }> = []
    primitiveValues(captchaRes.body, '', values)
    const disclosed = values.filter((entry) => entry.value === stored.answer)
    assert.deepEqual(disclosed.map((entry) => entry.path), [])

    const candidates = values.filter((entry) => entry.path !== 'image')
    for (const candidate of candidates) {
      const res = await request(app)
        .post('/rest/user/data-export')
        .set(auth)
        .send({ answer: candidate.value, format: 'raw' })
      if (res.status === 200) {
        assert.fail(`image captcha response field ${candidate.path} unlocked data export`)
      }
      assert.equal(res.body?.userData, undefined)
    }
  })
})
