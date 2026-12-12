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
import * as db from '../../data/mongodb'

let app: Express
let customerAuthorization: string

const customerEmail = 'nosql-review-customer@example.com'
const customerPassword = 'placeholder-password'
const jsonHeader = { 'content-type': 'application/json' }

interface StoredReview {
  _id: string
  product: number
  message: string
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  const registered = await register(app, { email: customerEmail, password: customerPassword })
  assert.equal(registered.body.data.role, 'customer')
  const { token } = await login(app, { email: customerEmail, password: customerPassword })
  const payload = security.decode(token)
  const decoded = typeof payload === 'string' ? JSON.parse(payload) : payload
  assert.equal(decoded.data.role, 'customer')
  customerAuthorization = 'Bearer ' + token
}, { timeout: 120000 })

async function storedReviews (): Promise<StoredReview[]> {
  const docs = await db.reviewsCollection.find({}) as StoredReview[]
  return docs.map((review) => ({
    _id: review._id,
    product: review.product,
    message: review.message
  }))
}

function messagesById (reviews: StoredReview[]): Map<string, string> {
  return new Map(reviews.map((review) => [review._id, review.message]))
}

async function shopperMessages (productId: number): Promise<string[]> {
  const res = await request(app).get('/rest/products/' + productId + '/reviews')
  assert.equal(res.status, 200)
  const data = res.body.data as Array<{ message: string }>
  assert.ok(Array.isArray(data))
  return data.map((review) => review.message).sort()
}

void describe('PATCH /rest/products/reviews review id filter', () => {
  void it('updates only the review whose id is the string that was sent', async () => {
    const before = await storedReviews()
    assert.ok(before.length >= 2)
    const target = before[0]
    const others = before.filter((review) => review._id !== target._id)
    const replacement = 'single-review-edit-' + target._id

    const res = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: customerAuthorization, ...jsonHeader })
      .send({ id: target._id, message: replacement })

    assert.equal(res.status, 200)
    assert.equal(res.body.modified, 1)
    const after = messagesById(await storedReviews())
    assert.equal(after.get(target._id), replacement)
    for (const review of others) {
      assert.equal(after.get(review._id), review.message)
    }
    const visible = await shopperMessages(target.product)
    assert.ok(visible.includes(replacement))
    for (const review of others.filter((review) => review.product === target.product)) {
      assert.ok(visible.includes(review.message))
    }
  })

  void it('rejects an unauthenticated edit and leaves every review unchanged', async () => {
    const before = await storedReviews()
    const res = await request(app)
      .patch('/rest/products/reviews')
      .set(jsonHeader)
      .send({ id: { $ne: -1 }, message: 'unauthenticated-replacement' })

    assert.equal(res.status, 401)
    assert.deepEqual(messagesById(await storedReviews()), messagesById(before))
  })

  void it('rejects a non-string id and does not replace any stored review text', async () => {
    const selectors = [
      { $ne: -1 },
      { $exists: true },
      { $nin: ['not-a-review-id'] },
      { $gt: '' },
      0,
      [],
      null,
      {}
    ]

    for (const id of selectors) {
      const before = await storedReviews()
      assert.ok(before.length >= 2)
      const replacement = 'operator-review-replacement-' + JSON.stringify(id)
      const res = await request(app)
        .patch('/rest/products/reviews')
        .set({ Authorization: customerAuthorization, ...jsonHeader })
        .send({ id, message: replacement })

      const after = await storedReviews()
      assert.deepEqual(
        messagesById(after),
        messagesById(before),
        'stored review text changed for id ' + JSON.stringify(id) + ' (status ' + res.status + ', modified ' + String(res.body?.modified) + ')'
      )
      assert.equal(res.status, 400, 'expected rejection for id ' + JSON.stringify(id) + ' but got ' + res.status)
      for (const productId of new Set(before.map((review) => review.product))) {
        const visible = await shopperMessages(productId)
        assert.equal(visible.includes(replacement), false)
      }
    }
  })
})
