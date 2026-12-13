/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { FeedbackModel } from '../../models/feedback'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

interface PublicCaptcha {
  answer?: unknown
  captcha?: unknown
  captchaId?: unknown
}

// Multiplication binds tighter than addition, matching the expression the captcha route evaluates.
function solvePublicCaptcha (body: PublicCaptcha): string | undefined {
  if (body.answer !== undefined && body.answer !== null && String(body.answer) !== '') {
    return String(body.answer)
  }
  if (typeof body.captcha !== 'string' || !/^[0-9]+([*+-][0-9]+)+$/.test(body.captcha)) {
    return undefined
  }
  let expression = body.captcha
  while (expression.includes('*')) {
    expression = expression.replace(/(\d+)\*(\d+)/, (_, left: string, right: string) => String(Number(left) * Number(right)))
  }
  const terms = expression.split(/([+-])/).filter(part => part !== '')
  let total = Number(terms[0])
  for (let i = 1; i < terms.length; i += 2) {
    const term = Number(terms[i + 1])
    total = terms[i] === '-' ? total - term : total + term
  }
  return String(total)
}

function commentsOf (body: { data?: unknown }): string[] {
  if (!Array.isArray(body?.data)) {
    return []
  }
  return body.data.map(row => String((row as { comment?: unknown }).comment ?? ''))
}

void describe('uncapped public customer feedback', () => {
  void it('does not let an anonymous client store an oversized burst and have the public list return every comment', async () => {
    const attempts = 6
    const filler = 'A'.repeat(8000)
    const marker = `uncapped-feedback-${Date.now()}`
    const submitted: string[] = []

    for (let i = 0; i < attempts; i++) {
      const captchaRes = await request(app).get('/rest/captcha')
      assert.equal(captchaRes.status, 200)
      const comment = `${marker}-${i}-${filler}`
      const res = await request(app)
        .post('/api/Feedbacks')
        .set(jsonHeader)
        .send({
          comment,
          rating: 1,
          captchaId: captchaRes.body.captchaId,
          captcha: solvePublicCaptcha(captchaRes.body as PublicCaptcha)
        })
      if (res.status === 201) {
        submitted.push(comment)
      }
    }

    const hugeCaptcha = await request(app).get('/rest/captcha')
    assert.equal(hugeCaptcha.status, 200)
    const hugeComment = `${marker}-huge-${'B'.repeat(50000)}`
    const hugeRes = await request(app)
      .post('/api/Feedbacks')
      .set(jsonHeader)
      .send({
        comment: hugeComment,
        rating: 2,
        captchaId: hugeCaptcha.body.captchaId,
        captcha: solvePublicCaptcha(hugeCaptcha.body as PublicCaptcha)
      })

    const stored = await FeedbackModel.findAll()
    const storedComments = stored.map(row => String(row.comment))
    const retainedFull = submitted.filter(comment => storedComments.includes(comment))
    const hugeRetained = storedComments.includes(hugeComment)

    const collection = await request(app).get('/api/Feedbacks')
    const aboutPage = await request(app).get('/api/Feedbacks/')
    assert.equal(collection.status, 200)
    assert.equal(aboutPage.status, 200)

    const collectionComments = commentsOf(collection.body)
    const aboutComments = commentsOf(aboutPage.body)
    const echoedFull = submitted.filter(comment => collectionComments.includes(comment) && aboutComments.includes(comment))
    const hugeEchoed = collectionComments.includes(hugeComment) || aboutComments.includes(hugeComment)
    const entireTableReturned = collectionComments.length === stored.length && aboutComments.length === stored.length

    const burstStoredAndListed = retainedFull.length === attempts && echoedFull.length === attempts && entireTableReturned
    const hugeStoredAndListed = hugeRes.status === 201 && hugeRetained && hugeEchoed
    assert.equal(
      burstStoredAndListed || hugeStoredAndListed,
      false,
      `anonymous feedback retained ${retainedFull.length}/${attempts} oversized comments and the public list echoed ${echoedFull.length} of them (huge stored=${String(hugeRetained)} echoed=${String(hugeEchoed)} status=${hugeRes.status}, rows=${stored.length}, listed=${collectionComments.length})`
    )
  }, { timeout: 60000 })
})
