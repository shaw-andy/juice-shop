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

const password = 'placeholder-password'
const victimEmail = 'review-victim@example.test'
const attackerEmail = 'review-attacker@example.test'
const jsonHeader = { 'content-type': 'application/json' }

interface StoredReview {
  _id: string
  message: string
  author: string
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  await register(app, { email: victimEmail, password })
  await register(app, { email: attackerEmail, password })
}, { timeout: 60000 })

async function tokenFor (email: string): Promise<string> {
  const auth = await login(app, { email, password })
  return auth.token
}

async function bearer (email: string): Promise<Record<string, string>> {
  return { Authorization: `Bearer ${await tokenFor(email)}`, ...jsonHeader }
}

async function publishReview (author: string, message: string): Promise<void> {
  const res = await request(app)
    .put('/rest/products/1/reviews')
    .set(jsonHeader)
    .send({ message, author })
  assert.equal(res.status, 201)
}

async function listedReviews (): Promise<StoredReview[]> {
  const res = await request(app).get('/rest/products/1/reviews')
  assert.equal(res.status, 200)
  return res.body.data
}

function reviewByMessage (reviews: StoredReview[], message: string): StoredReview {
  const review = reviews.find((entry) => entry.message === message)
  assert.ok(review, `review with message ${message} is on the public list`)
  return review
}

void describe('PATCH /rest/products/reviews author check', { concurrency: 1 }, () => {
  void it('does not let another signed-in customer rewrite a review that stays attributed to its author', async () => {
    const originalMessage = 'victim opinion that must stay theirs'
    await publishReview(victimEmail, originalMessage)
    const before = reviewByMessage(await listedReviews(), originalMessage)

    const patch = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(attackerEmail))
      .send({ id: before._id, message: 'text the attacker wrote' })

    const after = (await listedReviews()).find((entry) => entry._id === before._id)
    assert.ok(after)
    assert.deepEqual(
      { author: after.author, message: after.message },
      { author: victimEmail, message: originalMessage }
    )
    assert.ok(patch.status === 400 || patch.status === 403)
  })

  void it('does not apply a non-string id even when the first match is the caller own review', async () => {
    const victimMessage = 'second victim opinion'
    const attackerMessage = 'attacker opinion left untouched'
    await publishReview(victimEmail, victimMessage)
    await publishReview(attackerEmail, attackerMessage)
    const reviews = await listedReviews()
    const victimReview = reviewByMessage(reviews, victimMessage)
    const attackerReview = reviewByMessage(reviews, attackerMessage)
    const forgedMessage = 'applied through an operator id'

    const patch = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(attackerEmail))
      .send({
        id: { $in: [attackerReview._id, victimReview._id] },
        message: forgedMessage
      })

    const after = await listedReviews()
    const victimAfter = after.find((entry) => entry._id === victimReview._id)
    const attackerAfter = after.find((entry) => entry._id === attackerReview._id)
    assert.ok(victimAfter)
    assert.ok(attackerAfter)
    assert.deepEqual(
      { author: victimAfter.author, message: victimAfter.message },
      { author: victimEmail, message: victimMessage }
    )
    assert.deepEqual(
      { author: attackerAfter.author, message: attackerAfter.message },
      { author: attackerEmail, message: attackerMessage }
    )
    assert.equal(after.some((entry) => entry.message === forgedMessage), false)
    assert.equal(patch.status, 400)
  })

  void it('does not let a negated id rewrite every public review', async () => {
    const victimMessage = 'third victim opinion'
    await publishReview(victimEmail, victimMessage)
    const victimReview = reviewByMessage(await listedReviews(), victimMessage)
    const before = await listedReviews()
    const forgedMessage = 'rewritten by a negated id'

    const patch = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(attackerEmail))
      .send({ id: { $ne: -1 }, message: forgedMessage })

    const after = await listedReviews()
    const victimAfter = after.find((entry) => entry._id === victimReview._id)
    assert.ok(victimAfter)
    assert.deepEqual(
      { author: victimAfter.author, message: victimAfter.message },
      { author: before.find((entry) => entry._id === victimReview._id)?.author, message: victimMessage }
    )
    assert.equal(after.some((entry) => entry.message === forgedMessage), false)
    assert.equal(patch.status, 400)
  })

  void it('lets the author change only the review whose id was authorized', async () => {
    const victimMessage = 'fourth victim opinion'
    const attackerMessage = 'attacker opinion to edit'
    const updatedMessage = 'attacker revised opinion'
    await publishReview(victimEmail, victimMessage)
    await publishReview(attackerEmail, attackerMessage)
    const reviews = await listedReviews()
    const victimReview = reviewByMessage(reviews, victimMessage)
    const attackerReview = reviewByMessage(reviews, attackerMessage)

    const patch = await request(app)
      .patch('/rest/products/reviews')
      .set(await bearer(attackerEmail))
      .send({ id: attackerReview._id, message: updatedMessage })

    assert.equal(patch.status, 200)
    const after = await listedReviews()
    const victimAfter = after.find((entry) => entry._id === victimReview._id)
    const attackerAfter = after.find((entry) => entry._id === attackerReview._id)
    assert.ok(victimAfter)
    assert.ok(attackerAfter)
    assert.deepEqual(
      { author: victimAfter.author, message: victimAfter.message },
      { author: victimEmail, message: victimMessage }
    )
    assert.deepEqual(
      { author: attackerAfter.author, message: attackerAfter.message },
      { author: attackerEmail, message: updatedMessage }
    )
  })
})
