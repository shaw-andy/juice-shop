/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { reviewsCollection } from '../../data/mongodb'
import * as security from '../../lib/insecurity'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }

// Large enough to exhaust a process if repeated, and under the 100kb text body-parser limit
// so the HTTP parser does not reject it before the review handler runs.
const oversizedMessage = 'M'.repeat(50_000)
const maxRetainedChars = Math.floor(oversizedMessage.length / 4)

interface StoredReview {
  _id?: string
  author?: string
  message?: string
  product?: number | string
}

async function storedByAuthor (author: string): Promise<StoredReview[]> {
  const docs = await reviewsCollection.find({}) as StoredReview[]
  return docs.filter((doc) => doc.author === author)
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

void describe('unbounded in-memory product reviews', () => {
  void it('does not retain or serve an oversized anonymous review', async () => {
    const productId = '890001'
    const author = 'anon-oversized-review'

    await request(app)
      .put(`/rest/products/${productId}/reviews`)
      .set(jsonHeader)
      .send({ message: oversizedMessage, author })

    const listed = await request(app).get(`/rest/products/${productId}/reviews`)
    const payload = JSON.stringify(listed.body)
    assert.equal(payload.includes(oversizedMessage), false)

    const stored = await storedByAuthor(author)
    const retainedChars = stored.reduce((sum, doc) => sum + (doc.message?.length ?? 0), 0)
    assert.ok(
      retainedChars < maxRetainedChars,
      `anonymous review storage retained ${retainedChars} characters of a ${oversizedMessage.length} character message`
    )
  })

  void it('does not retain every anonymous review when product ids are rotated', async () => {
    const author = 'anon-review-flood'
    const productIds = Array.from({ length: 24 }, (_, index) => String(900000 + index))

    for (const productId of productIds) {
      await request(app)
        .put(`/rest/products/${productId}/reviews`)
        .set(jsonHeader)
        .send({ message: `flood-${productId}-${'r'.repeat(1024)}`, author })
    }

    const stored = await storedByAuthor(author)
    assert.ok(
      stored.length < productIds.length,
      `anonymous client stored ${stored.length} of ${productIds.length} reviews across distinct product ids`
    )

    let echoed = 0
    for (const productId of productIds) {
      const listed = await request(app).get(`/rest/products/${productId}/reviews`)
      const payload = JSON.stringify(listed.body)
      if (payload.includes(`flood-${productId}-`)) echoed++
    }
    assert.ok(
      echoed < productIds.length,
      `product review responses echoed ${echoed} of ${productIds.length} flooded reviews`
    )
  })

  void it('does not retain an oversized message written by a review update', async () => {
    const listed = await request(app).get('/rest/products/1/reviews')
    const review = listed.body?.data?.[0] as StoredReview | undefined
    assert.ok(review?._id, 'expected a seeded review to update')

    await request(app)
      .patch('/rest/products/reviews')
      .set(authHeader)
      .send({ id: review._id, message: oversizedMessage })

    const stored = await reviewsCollection.find({}) as StoredReview[]
    const updated = stored.find((doc) => doc._id === review._id)
    const retainedChars = updated?.message?.length ?? 0
    assert.ok(
      retainedChars < maxRetainedChars,
      `review update retained ${retainedChars} characters of a ${oversizedMessage.length} character message`
    )

    const again = await request(app).get('/rest/products/1/reviews')
    assert.equal(JSON.stringify(again.body).includes(oversizedMessage), false)
  })
})
