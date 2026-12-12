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

const placeholderPassword = 'placeholder-password'

interface ListedReview {
  message?: string
  author?: string
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

void describe('product review author authorization', () => {
  void it('rejects an anonymous review named as another customer and does not publish or export it', async () => {
    const victimEmail = 'review-victim-anon@example.test'
    const forgedMessage = 'forged-anon-review-should-not-exist'
    await register(app, { email: victimEmail, password: placeholderPassword })

    const createRes = await request(app)
      .put('/rest/products/1/reviews')
      .set({ 'content-type': 'application/json' })
      .send({ message: forgedMessage, author: victimEmail })

    const published = await reviewsWithMessage(1, forgedMessage)
    const exported = await exportedReviews(victimEmail, placeholderPassword, forgedMessage)

    assert.deepEqual({
      status: createRes.status,
      publishedAuthors: published.map((review) => review.author),
      exportedAuthors: exported.map((review) => review.author)
    }, {
      status: 401,
      publishedAuthors: [],
      exportedAuthors: []
    })
  })

  void it('rejects an anonymous review that copies an author already shown on the public review list', async () => {
    const listBefore = await request(app).get('/rest/products/1/reviews')
    assert.equal(listBefore.status, 200)
    const publicAuthor = (listBefore.body.data as ListedReview[]).find((review) => typeof review.author === 'string' && review.author.includes('@'))?.author
    assert.equal(typeof publicAuthor, 'string')

    const forgedMessage = 'forged-public-author-review-should-not-exist'
    const createRes = await request(app)
      .put('/rest/products/1/reviews')
      .set({ 'content-type': 'application/json' })
      .send({ message: forgedMessage, author: publicAuthor })

    const published = await reviewsWithMessage(1, forgedMessage)
    assert.deepEqual({
      status: createRes.status,
      publishedAuthors: published.map((review) => review.author)
    }, {
      status: 401,
      publishedAuthors: []
    })
  })

  void it('rejects a signed-in customer who names a different account and does not store that author', async () => {
    const victimEmail = 'review-victim-mismatch@example.test'
    const attackerEmail = 'review-attacker-mismatch@example.test'
    const forgedMessage = 'forged-mismatch-review-should-not-exist'
    await register(app, { email: victimEmail, password: placeholderPassword })
    await register(app, { email: attackerEmail, password: placeholderPassword })
    const attacker = await login(app, { email: attackerEmail, password: placeholderPassword })

    const createRes = await request(app)
      .put('/rest/products/1/reviews')
      .set({ Authorization: 'Bearer ' + attacker.token, 'content-type': 'application/json' })
      .send({ message: forgedMessage, author: victimEmail })

    const published = await reviewsWithMessage(1, forgedMessage)
    const exportedToVictim = await exportedReviews(victimEmail, placeholderPassword, forgedMessage)
    const exportedToAttacker = await exportedReviews(attackerEmail, placeholderPassword, forgedMessage)

    assert.deepEqual({
      status: createRes.status,
      publishedAuthors: published.map((review) => review.author),
      exportedToVictim: exportedToVictim.map((review) => review.author),
      exportedToAttacker: exportedToAttacker.map((review) => review.author)
    }, {
      status: 403,
      publishedAuthors: [],
      exportedToVictim: [],
      exportedToAttacker: []
    })
  })

  void it('stores the signed-in customer as the author when the body does not name one', async () => {
    const customerEmail = 'review-customer-session-author@example.test'
    const message = 'session-author-review-should-belong-to-customer'
    await register(app, { email: customerEmail, password: placeholderPassword })
    const customer = await login(app, { email: customerEmail, password: placeholderPassword })

    const createRes = await request(app)
      .put('/rest/products/2/reviews')
      .set({ Authorization: 'Bearer ' + customer.token, 'content-type': 'application/json' })
      .send({ message })

    const published = await reviewsWithMessage(2, message)
    const exported = await exportedReviews(customerEmail, placeholderPassword, message)

    assert.equal(createRes.status, 201)
    assert.deepEqual(published.map((review) => review.author), [customerEmail])
    assert.deepEqual(exported.map((review) => review.author), [customerEmail])
  })

  void it('accepts a review whose author matches the signed-in customer', async () => {
    const customerEmail = 'review-customer-matching-author@example.test'
    const message = 'matching-author-review-should-belong-to-customer'
    await register(app, { email: customerEmail, password: placeholderPassword })
    const customer = await login(app, { email: customerEmail, password: placeholderPassword })

    const createRes = await request(app)
      .put('/rest/products/3/reviews')
      .set({ Authorization: 'Bearer ' + customer.token, 'content-type': 'application/json' })
      .send({ message, author: customerEmail })

    const published = await reviewsWithMessage(3, message)

    assert.equal(createRes.status, 201)
    assert.deepEqual(published.map((review) => review.author), [customerEmail])
  })
})

async function reviewsWithMessage (productId: number, message: string): Promise<ListedReview[]> {
  const listRes = await request(app).get(`/rest/products/${productId}/reviews`)
  assert.equal(listRes.status, 200)
  return (listRes.body.data as ListedReview[]).filter((review) => review.message === message)
}

async function exportedReviews (email: string, password: string, message: string): Promise<Array<{ message?: string, author?: string }>> {
  const { token } = await login(app, { email, password })
  const exportRes = await request(app)
    .post('/rest/user/data-export')
    .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
    .send({ format: '1' })
  assert.equal(exportRes.status, 200)
  const userData = JSON.parse(exportRes.body.userData) as { reviews?: Array<{ message?: string, author?: string }> }
  return (userData.reviews ?? []).filter((review) => review.message === message)
}
