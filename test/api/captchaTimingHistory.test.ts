/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { challenges } from '../../data/datacache'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const clockStart = 1_700_000_000_000
// Ten submissions are the challenge window. A twenty-second window or a ring of
// the last ten times both stay within this size. The list must not keep every
// older submission.
const maxRetainedTimestamps = 10
const slowGapMs = 3000
const fastGapMs = 2000
const submissionCount = 15

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

beforeEach(() => {
  app.locals.captchaReqId = 1
  app.locals.captchaBypassReqTimes = []
  assert.ok(challenges.captchaBypassChallenge)
  challenges.captchaBypassChallenge.solved = false
})

function retainedTimestamps (): number[] {
  const times = app.locals.captchaBypassReqTimes
  assert.ok(Array.isArray(times))
  const retained: number[] = []
  for (let i = 0; i < times.length; i++) {
    const stamp = times[i]
    if (stamp !== undefined) {
      assert.equal(typeof stamp, 'number')
      retained.push(stamp)
    }
  }
  return retained
}

async function fetchCaptcha () {
  const captchaRes = await request(app).get('/rest/captcha')
  assert.equal(captchaRes.status, 200)
  assert.equal(typeof captchaRes.body.captchaId, 'number')
  assert.equal(typeof captchaRes.body.answer, 'string')
  assert.ok(captchaRes.body.answer.length > 0)
  return {
    captchaId: captchaRes.body.captchaId as number,
    captcha: captchaRes.body.answer as string
  }
}

async function postFeedback (captcha: { captchaId: number, captcha: string }) {
  return await request(app)
    .post('/api/Feedbacks')
    .set(jsonHeader)
    .send({
      comment: 'customer feedback',
      rating: 1,
      captchaId: captcha.captchaId,
      captcha: captcha.captcha
    })
}

void describe('captcha timing history', { concurrency: false }, () => {
  void it('does not keep every timestamp when anonymous feedback is spaced beyond the twenty-second window', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: clockStart })

    for (let i = 0; i < submissionCount; i++) {
      if (i > 0) t.mock.timers.tick(slowGapMs)
      const captcha = await fetchCaptcha()
      const res = await postFeedback(captcha)
      assert.equal(res.status, 201)
    }

    const retained = retainedTimestamps()
    assert.ok(retained.length > 0)
    assert.ok(
      retained.length <= maxRetainedTimestamps && app.locals.captchaBypassReqTimes.length <= maxRetainedTimestamps,
      `captcha timing history kept ${retained.length} timestamps (array length ${app.locals.captchaBypassReqTimes.length}) after ${submissionCount} accepted feedbacks`
    )
    assert.equal(challenges.captchaBypassChallenge.solved, false)
  })

  void it('does not keep every timestamp when the same public captcha answer is submitted again', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: clockStart })
    const captcha = await fetchCaptcha()

    for (let i = 0; i < submissionCount; i++) {
      if (i > 0) t.mock.timers.tick(slowGapMs)
      const res = await postFeedback(captcha)
      assert.equal(res.status, 201)
    }

    const retained = retainedTimestamps()
    assert.ok(retained.length > 0)
    assert.ok(
      retained.length <= maxRetainedTimestamps && app.locals.captchaBypassReqTimes.length <= maxRetainedTimestamps,
      `captcha timing history kept ${retained.length} timestamps (array length ${app.locals.captchaBypassReqTimes.length}) after reusing one captcha answer ${submissionCount} times`
    )
    assert.equal(challenges.captchaBypassChallenge.solved, false)
  })

  void it('stops recording timestamps after ten feedbacks land inside twenty seconds', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: clockStart })

    for (let i = 0; i < maxRetainedTimestamps; i++) {
      if (i > 0) t.mock.timers.tick(fastGapMs)
      const captcha = await fetchCaptcha()
      const res = await postFeedback(captcha)
      assert.equal(res.status, 201)
    }

    assert.equal(challenges.captchaBypassChallenge.solved, true)
    const retainedAtSolve = retainedTimestamps()
    assert.ok(retainedAtSolve.length <= maxRetainedTimestamps)
    assert.ok(app.locals.captchaBypassReqTimes.length <= maxRetainedTimestamps)

    for (let i = 0; i < 5; i++) {
      t.mock.timers.tick(slowGapMs)
      const captcha = await fetchCaptcha()
      const res = await postFeedback(captcha)
      assert.equal(res.status, 201)
    }

    const retainedAfter = retainedTimestamps()
    assert.deepEqual(retainedAfter, retainedAtSolve)
    assert.ok(app.locals.captchaBypassReqTimes.length <= maxRetainedTimestamps)
    assert.equal(challenges.captchaBypassChallenge.solved, true)
  })

  void it('does not record a timestamp when the captcha answer is rejected', async () => {
    const captcha = await fetchCaptcha()
    const before = retainedTimestamps()
    const res = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment: 'customer feedback',
        rating: 1,
        captchaId: captcha.captchaId,
        captcha: 'not-the-answer'
      })

    assert.equal(res.status, 401)
    assert.deepEqual(retainedTimestamps(), before)
    assert.equal(challenges.captchaBypassChallenge.solved, false)
  })
})
