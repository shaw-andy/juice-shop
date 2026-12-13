/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'
const placeholderAnswer = 'placeholder-answer'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function bodyContainsEmail (body: unknown, email: string) {
  return JSON.stringify(body).toLowerCase().includes(email.toLowerCase())
}

async function registerCustomer (email: string) {
  const res = await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send({
      email,
      password: placeholderPassword,
      passwordRepeat: placeholderPassword
    })
  assert.equal(res.status, 201)
  const created = res.body?.data?.id != null ? res.body.data : res.body
  assert.equal(typeof created.id, 'number')
  return created.id as number
}

async function createReview (productId: number, message: string, author: string) {
  const created = await request(app)
    .put(`/rest/products/${productId}/reviews`)
    .set(jsonHeader)
    .send({ message, author })
  assert.equal(created.status, 201)
  const listed = await request(app).get(`/rest/products/${productId}/reviews`)
  assert.equal(listed.status, 200)
  const review = (listed.body.data as Array<{ _id: string, message: string }>).find((item) => item.message === message)
  assert.ok(review)
  return review
}

void describe('product review liker email disclosure', () => {
  void it('does not let an anonymous client harvest a liker email and open a password reset', async () => {
    const likerEmail = 'liker-disclosure@example.test'
    const likerId = await registerCustomer(likerEmail)
    const answerRes = await request(app)
      .post('/api/SecurityAnswers')
      .set(jsonHeader)
      .send({
        UserId: likerId,
        SecurityQuestionId: 1,
        answer: placeholderAnswer
      })
    assert.equal(answerRes.status, 201)

    const questionForAccount = await request(app)
      .get('/rest/user/security-question')
      .query({ email: likerEmail })
    assert.equal(questionForAccount.status, 200)
    assert.equal(typeof questionForAccount.body?.question?.question, 'string')

    const usersWithoutSession = await request(app).get('/api/Users')
    assert.equal(usersWithoutSession.status, 401)
    const userByIdWithoutSession = await request(app).get(`/api/Users/${likerId}`)
    assert.equal(userByIdWithoutSession.status, 401)

    const review = await createReview(1, 'anonymous-liker-disclosure-marker', 'Reviewer Display Name')
    const beforeLike = await request(app).get('/rest/products/1/reviews')
    assert.equal(bodyContainsEmail(beforeLike.body, likerEmail), false)

    const { token } = await login(app, { email: likerEmail, password: placeholderPassword })
    const likeRes = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(likeRes.status, 200)

    const asLiker = await request(app)
      .get('/rest/products/1/reviews')
      .set({ Authorization: 'Bearer ' + token })
    const likedReview = (asLiker.body.data as Array<{ message: string, liked?: boolean }>).find((item) => item.message === 'anonymous-liker-disclosure-marker')
    assert.equal(likedReview?.liked, true)

    const anonymous = await request(app).get('/rest/products/1/reviews')
    assert.equal(anonymous.status, 200)
    const harvested = JSON.stringify(anonymous.body).match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? []
    const likerAddress = harvested.find((candidate) => candidate.toLowerCase() === likerEmail.toLowerCase())
    if (likerAddress != null) {
      const startedReset = await request(app)
        .get('/rest/user/security-question')
        .query({ email: likerAddress })
      assert.equal(startedReset.status, 200)
      assert.equal(typeof startedReset.body?.question?.question, 'string')
    }
    assert.equal(likerAddress, undefined)
  })

  void it('does not return another customer email to a different signed-in reader of the review list', async () => {
    const likerEmail = 'liker-list-reader@example.test'
    const otherEmail = 'other-list-reader@example.test'
    await registerCustomer(likerEmail)
    await registerCustomer(otherEmail)
    const review = await createReview(3, 'list-reader-disclosure-marker', 'Reviewer Display Name')
    const { token: likerToken } = await login(app, { email: likerEmail, password: placeholderPassword })
    const { token: otherToken } = await login(app, { email: otherEmail, password: placeholderPassword })

    const likeRes = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + likerToken, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(likeRes.status, 200)

    const asOther = await request(app)
      .get('/rest/products/3/reviews')
      .set({ Authorization: 'Bearer ' + otherToken })
    assert.equal(asOther.status, 200)
    assert.equal(bodyContainsEmail(asOther.body, likerEmail), false)
  })

  void it('does not return an earlier liker email in the response of a later like', async () => {
    const likerEmail = 'liker-like-response@example.test'
    const otherEmail = 'other-like-response@example.test'
    await registerCustomer(likerEmail)
    await registerCustomer(otherEmail)
    const review = await createReview(4, 'like-response-disclosure-marker', 'Reviewer Display Name')
    const { token: likerToken } = await login(app, { email: likerEmail, password: placeholderPassword })
    const { token: otherToken } = await login(app, { email: otherEmail, password: placeholderPassword })

    const firstLike = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + likerToken, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(firstLike.status, 200)

    const secondLike = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + otherToken, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(secondLike.status, 200)
    assert.equal(bodyContainsEmail(secondLike.body, likerEmail), false)
  })

  void it('does not return a liker email in a review update response', async () => {
    const likerEmail = 'liker-patch-response@example.test'
    const otherEmail = 'other-patch-response@example.test'
    await registerCustomer(likerEmail)
    await registerCustomer(otherEmail)
    const review = await createReview(5, 'patch-response-disclosure-marker', 'Reviewer Display Name')
    const { token: likerToken } = await login(app, { email: likerEmail, password: placeholderPassword })
    const { token: otherToken } = await login(app, { email: otherEmail, password: placeholderPassword })

    const likeRes = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + likerToken, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(likeRes.status, 200)

    const patched = await request(app)
      .patch('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + otherToken, 'content-type': 'application/json' })
      .send({ id: review._id, message: 'patch-response-disclosure-marker' })
    assert.equal(patched.status, 200)
    assert.equal(bodyContainsEmail(patched.body, likerEmail), false)
  })

  void it('does not include another customer email in the author data export', async () => {
    const likerEmail = 'liker-export@example.test'
    const authorEmail = 'author-export@example.test'
    await registerCustomer(likerEmail)
    await registerCustomer(authorEmail)
    const review = await createReview(6, 'export-disclosure-marker', authorEmail)
    const { token: likerToken } = await login(app, { email: likerEmail, password: placeholderPassword })
    const { token: authorToken } = await login(app, { email: authorEmail, password: placeholderPassword })

    const likeRes = await request(app)
      .post('/rest/products/reviews')
      .set({ Authorization: 'Bearer ' + likerToken, 'content-type': 'application/json' })
      .send({ id: review._id })
    assert.equal(likeRes.status, 200)

    const exported = await request(app)
      .post('/rest/user/data-export')
      .set({ Authorization: 'Bearer ' + authorToken, 'content-type': 'application/json' })
      .send({})
    assert.equal(exported.status, 200)
    assert.equal(bodyContainsEmail(exported.body, likerEmail), false)
  })
})
