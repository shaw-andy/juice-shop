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
import { reviewsCollection } from '../../data/mongodb'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const customerEmail = 'race-liker@example.com'
const otherEmail = 'other-liker@example.com'
const placeholderPassword = 'placeholder-password'
const productId = 42
const concurrentLikes = 8

let customerToken: string
let otherToken: string

before(async () => {
  const result = await createTestApp()
  app = result.app
  await register(app, { email: customerEmail, password: placeholderPassword })
  await register(app, { email: otherEmail, password: placeholderPassword })
  customerToken = (await login(app, { email: customerEmail, password: placeholderPassword })).token
  otherToken = (await login(app, { email: otherEmail, password: placeholderPassword })).token
}, { timeout: 60000 })

interface StoredReview {
  _id: string
  message: string
  likesCount: number
  likedBy: string[]
}

async function createReview (message: string): Promise<StoredReview> {
  const created = await request(app)
    .put(`/rest/products/${productId}/reviews`)
    .set(jsonHeader)
    .send({ message, author: 'Anonymous' })
  assert.equal(created.status, 201)

  const listed = await request(app).get(`/rest/products/${productId}/reviews`)
  assert.equal(listed.status, 200)
  const review = (listed.body.data as StoredReview[]).find(item => item.message === message)
  assert.ok(review)
  assert.equal(review.likesCount, 0)
  assert.deepEqual(review.likedBy, [])
  return review
}

async function publicReview (reviewId: string): Promise<StoredReview> {
  const listed = await request(app).get(`/rest/products/${productId}/reviews`)
  assert.equal(listed.status, 200)
  const review = (listed.body.data as StoredReview[]).find(item => item._id === reviewId)
  assert.ok(review)
  return review
}

function likeReview (reviewId: string, token?: string) {
  const call = request(app)
    .post('/rest/products/reviews')
    .set(jsonHeader)
    .send({ id: reviewId })
  if (token !== undefined) {
    void call.set('Authorization', 'Bearer ' + token)
  }
  return call
}

function timesLikedBy (review: StoredReview, email: string) {
  return review.likedBy.filter(entry => entry === email).length
}

void describe('POST /rest/products/reviews like count', { concurrency: 1 }, () => {
  void it('keeps a single concurrent burst from one customer to one public like', async () => {
    const target = await createReview('race-target')
    const untouched = await createReview('race-untouched')

    const responses = await Promise.all(
      Array.from({ length: concurrentLikes }, () => likeReview(target._id, customerToken))
    )
    const shown = await publicReview(target._id)
    const other = await publicReview(untouched._id)
    const stored = `likesCount=${shown.likesCount} likedBy=${shown.likedBy.length} statuses=${responses.map(res => res.status).join(',')}`

    assert.equal(shown.likesCount, 1, stored)
    assert.equal(timesLikedBy(shown, customerEmail), 1, stored)
    assert.equal(other.likesCount, 0, stored)
    assert.equal(timesLikedBy(other, customerEmail), 0, stored)
  })

  void it('still counts one like when every liker-list read is held open before the write', async () => {
    const target = await createReview('held-open-target')
    const collection = reviewsCollection as unknown as {
      findOne: (query: object) => Promise<StoredReview | null>
    }
    const originalFindOne = collection.findOne.bind(collection)
    collection.findOne = async (query: object) => {
      const review = await originalFindOne(query)
      await new Promise(resolve => { setTimeout(resolve, 200) })
      return review
    }

    try {
      const responses = await Promise.all(
        Array.from({ length: concurrentLikes }, () => likeReview(target._id, customerToken))
      )
      const shown = await publicReview(target._id)
      const stored = `likesCount=${shown.likesCount} likedBy=${shown.likedBy.length} statuses=${responses.map(res => res.status).join(',')}`

      assert.equal(shown.likesCount, 1, stored)
      assert.equal(timesLikedBy(shown, customerEmail), 1, stored)
    } finally {
      collection.findOne = originalFindOne
    }
  })

  void it('refuses a second like after the first one has been stored', async () => {
    const target = await createReview('sequential-target')
    const first = await likeReview(target._id, customerToken)
    assert.equal(first.status, 200)

    const second = await likeReview(target._id, customerToken)
    const shown = await publicReview(target._id)

    assert.equal(second.status, 403)
    assert.equal(shown.likesCount, 1)
    assert.equal(timesLikedBy(shown, customerEmail), 1)
  })

  void it('lets a different customer like the same review once', async () => {
    const target = await createReview('two-customers')
    const first = await likeReview(target._id, customerToken)
    const second = await likeReview(target._id, otherToken)
    const shown = await publicReview(target._id)

    assert.equal(first.status, 200)
    assert.equal(second.status, 200)
    assert.equal(shown.likesCount, 2)
    assert.equal(timesLikedBy(shown, customerEmail), 1)
    assert.equal(timesLikedBy(shown, otherEmail), 1)
  })

  void it('does not change the public count when the caller is anonymous', async () => {
    const target = await createReview('anonymous-target')
    const response = await likeReview(target._id)
    const shown = await publicReview(target._id)

    assert.equal(response.status, 401)
    assert.equal(shown.likesCount, 0)
    assert.deepEqual(shown.likedBy, [])
  })
})
