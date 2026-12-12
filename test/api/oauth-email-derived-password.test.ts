/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const attackerEmail = 'observer@example.com'
const attackerPassword = 'placeholder-not-a-secret'
const freshGoogleEmail = 'google-customer@example.com'
const seededGoogleEmail = 'bjoern.kimminich@gmail.com'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

// Same transform OAuthComponent applies to the Google profile email before
// registration and before the follow-up password login.
function passwordFromEmail (email: string) {
  return btoa(email.split('').reverse().join(''))
}

async function registerLikeGoogleSignIn (email: string) {
  const password = passwordFromEmail(email)
  return await request(app)
    .post('/api/Users/')
    .set(jsonHeader)
    .send({ email, password, passwordRepeat: password })
}

async function assertEmailDerivedPasswordOpensNoSession (email: string) {
  const password = passwordFromEmail(email)
  const loginRes = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })

  const token = loginRes.body?.authentication?.token as string | undefined
  const bearer = token === undefined ? {} : { Authorization: 'Bearer ' + token }
  const cookie = token === undefined ? {} : { Cookie: 'token=' + token }
  const replacement = 'replacement-placeholder'

  const wallet = await request(app).get('/rest/wallet/balance').set(bearer)
  const orders = await request(app).get('/rest/order-history').set({ ...bearer, ...jsonHeader })
  const profile = await request(app).get('/profile').set(cookie)
  const whoami = await request(app).get('/rest/user/whoami').set(cookie)
  const changed = await request(app)
    .get('/rest/user/change-password')
    .query({ current: password, new: replacement, repeat: replacement })
    .set(bearer)

  assert.equal(loginRes.status, 401)
  assert.equal(loginRes.body?.authentication, undefined)
  assert.equal(wallet.status, 401)
  assert.notEqual(orders.status, 200)
  assert.notEqual(profile.status, 200)
  assert.notEqual(whoami.body?.user?.email, email)
  assert.notEqual(changed.status, 200)
}

void describe('Google sign-in email-derived password', () => {
  void it('does not let a password login open the account created by Google sign-in', async () => {
    const registration = await registerLikeGoogleSignIn(freshGoogleEmail)

    if (registration.status === 201) {
      await request(app)
        .put('/rest/products/1/reviews')
        .set(jsonHeader)
        .send({ message: 'Signed in with Google', author: freshGoogleEmail })
        .expect(201)

      const reviews = await request(app).get('/rest/products/1/reviews')
      assert.equal(reviews.status, 200)
      const authors = (reviews.body.data as Array<{ author: string }>).map((review) => review.author)
      assert.ok(authors.includes(freshGoogleEmail))

      const attacker = await request(app)
        .post('/api/Users/')
        .set(jsonHeader)
        .send({
          email: attackerEmail,
          password: attackerPassword,
          passwordRepeat: attackerPassword
        })
      assert.equal(attacker.status, 201)

      const attackerLogin = await request(app)
        .post('/rest/user/login')
        .set(jsonHeader)
        .send({ email: attackerEmail, password: attackerPassword })
      assert.equal(attackerLogin.status, 200)
      const attackerToken = attackerLogin.body.authentication.token as string

      const directory = await request(app)
        .get('/api/Users')
        .set({ Authorization: 'Bearer ' + attackerToken })
      assert.equal(directory.status, 200)
      const emails = (directory.body.data as Array<{ email: string }>).map((user) => user.email)
      assert.ok(emails.includes(freshGoogleEmail))
    }

    await assertEmailDerivedPasswordOpensNoSession(freshGoogleEmail)
  })

  void it('does not let a password login open the shipped Google-linked account', async () => {
    await assertEmailDerivedPasswordOpensNoSession(seededGoogleEmail)
  })
})
