/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import { reviewsCollection } from '../../data/mongodb'
import { MAX_REVIEWS_PER_PRODUCT } from '../../routes/createProductReviews'

let app: Express

const authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/products/:id/reviews review cap', () => {
  void it('PUT product reviews stop being stored once a product reaches the review cap', async () => {
    const existing: number = await reviewsCollection.count({ product: 2 })
    const accepted = MAX_REVIEWS_PER_PRODUCT - existing
    const results = await Promise.all(Array.from({ length: accepted + 5 }, async () =>
      await request(app)
        .put('/rest/products/2/reviews')
        .set(authHeader)
        .send({ message: 'flood', author: 'Anonymous' })
    ))
    assert.equal(results.filter(r => r.status === 201).length, accepted)
    assert.equal(results.filter(r => r.status === 429).length, 5)
    assert.equal(await reviewsCollection.count({ product: 2 }), MAX_REVIEWS_PER_PRODUCT)
  })

  void it('PUT product reviews cannot bypass the cap with an alternate spelling of the product id', async () => {
    for (const id of ['02', '2.0', '%202']) {
      const res = await request(app)
        .put(`/rest/products/${id}/reviews`)
        .set(authHeader)
        .send({ message: 'flood', author: 'Anonymous' })
      assert.equal(res.status, 429)
    }
    assert.equal(await reviewsCollection.count({ product: 2 }), MAX_REVIEWS_PER_PRODUCT)
  })
})
