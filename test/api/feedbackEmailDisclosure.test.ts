/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { UserModel } from '../../models/user'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('public customer feedback', () => {
  void it('does not reveal customer email addresses', async () => {
    const res = await request(app).get('/api/Feedbacks')
    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.data))
    assert.ok(res.body.data.length > 0)

    const users = await UserModel.findAll()
    const emails = users
      .map((user) => user.email)
      .filter((email): email is string => typeof email === 'string' && email.slice(3).length >= 8)
    assert.ok(emails.length > 0)

    const comments = res.body.data.map((feedback: { comment?: string }) => String(feedback.comment ?? ''))
    for (const email of emails) {
      const remainder = email.slice(3)
      for (const comment of comments) {
        assert.equal(comment.includes(email), false, 'public feedback comment contains a customer email')
        assert.equal(comment.includes(remainder), false, 'public feedback comment contains a customer email')
      }
    }
  })
})
