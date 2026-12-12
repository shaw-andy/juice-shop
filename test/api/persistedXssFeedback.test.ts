/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { challenges } from '../../data/datacache'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }

const maskedComment = '<<script>Foo</script>iframe src="javascript:alert(`xss`)">'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function solveCaptchaExpression (expression: string): string {
  if (!/^\d+[+*-]\d+[+*-]\d+$/.test(expression)) {
    throw new Error('Unexpected captcha expression')
  }
  const parts = expression.split(/([+*-])/).filter(part => part !== '')
  const folded: Array<string | number> = [Number(parts[0])]
  for (let i = 1; i < parts.length; i += 2) {
    const op = parts[i]
    const num = Number(parts[i + 1])
    if (op === '*') {
      folded[folded.length - 1] = Number(folded[folded.length - 1]) * num
    } else {
      folded.push(op, num)
    }
  }
  let result = Number(folded[0])
  for (let i = 1; i < folded.length; i += 2) {
    const op = folded[i]
    const num = Number(folded[i + 1])
    result = op === '+' ? result + num : result - num
  }
  return String(result)
}

function assertCommentIsNotExecutable (comment: string) {
  assert.equal(comment.includes('<iframe'), false)
  assert.equal(comment.includes('<script'), false)
  assert.equal(comment.includes('javascript:'), false)
  assert.equal(/onerror\s*=/i.test(comment), false)
  assert.equal(/onload\s*=/i.test(comment), false)
}

async function withPersistedXssChallengeEnabled (fn: () => Promise<void>) {
  const challenge = challenges.persistedXssFeedbackChallenge
  assert.ok(challenge)
  const previous = challenge.disabledEnv
  challenge.disabledEnv = null
  try {
    await fn()
  } finally {
    challenge.disabledEnv = previous
  }
}

void describe('stored comment XSS', () => {
  void it('does not return the captcha solution from the captcha endpoint', async () => {
    const captchaRes = await request(app).get('/rest/captcha')
    assert.equal(captchaRes.status, 200)
    const solution = solveCaptchaExpression(captchaRes.body.captcha)
    for (const [key, value] of Object.entries(captchaRes.body)) {
      if (key === 'captcha') {
        continue
      }
      assert.notEqual(String(value), solution)
    }
  })

  void it('does not store a masked iframe comment that anonymous visitors can read', async () => {
    await withPersistedXssChallengeEnabled(async () => {
      const captchaRes = await request(app).get('/rest/captcha')
      assert.equal(captchaRes.status, 200)
      const solution = captchaRes.body.answer !== undefined
        ? String(captchaRes.body.answer)
        : solveCaptchaExpression(captchaRes.body.captcha)

      const posted = await request(app)
        .post('/api/Feedbacks')
        .set(jsonHeader)
        .send({
          comment: maskedComment,
          rating: 1,
          captchaId: captchaRes.body.captchaId,
          captcha: solution
        })
      assert.equal(posted.status, 201)
      assertCommentIsNotExecutable(posted.body.data.comment)

      const listed = await request(app).get('/api/Feedbacks')
      assert.equal(listed.status, 200)
      const comments = listed.body.data.map((row: { comment: string }) => row.comment)
      assert.equal(comments.includes(posted.body.data.comment), true)
      for (const comment of comments) {
        assertCommentIsNotExecutable(comment)
      }
    })
  })
})
