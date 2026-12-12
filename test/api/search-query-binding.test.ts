/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'
import type { Product as ProductConfig } from '../../lib/config.schema'
import { createTestApp } from './helpers/setup'

const christmasProduct = config.get<ProductConfig[]>('products').find((product) => product.useForChristmasSpecialChallenge)
const placeholderEmail = 'search-binding-placeholder@example.com'
const placeholderPassword = 'placeholder-password'

// Closes the quoted LIKE pattern and selects one expression per Products column.
// The comment drops the second copy of this text and the original WHERE tail.
const userUnion = "')) union select id, email, password, '4', '5', '6', '7', '8', '9' from Users--"

function bodyContains (body: unknown, value: string): boolean {
  return JSON.stringify(body).includes(value)
}

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('GET /rest/products/search query binding', () => {
  void it('returns a matching product for a plain search term', async () => {
    const res = await request(app).get('/rest/products/search').query({ q: 'o-saft' })
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    assert.equal(res.body.data.length, 1)
  })

  void it('does not return account emails or stored password hashes for a search text that closes the LIKE quote', async () => {
    assert.ok(userUnion.length <= 200)

    const created = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({ email: placeholderEmail, password: placeholderPassword })
    assert.equal(created.status, 201)

    const stored = await UserModel.findOne({ where: { email: placeholderEmail } })
    assert.ok(stored)
    assert.equal(stored.password, security.hash(placeholderPassword))

    const login = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email: placeholderEmail, password: placeholderPassword })
    assert.equal(login.status, 200)
    assert.equal(login.body.authentication.umail, placeholderEmail)

    const accounts = await UserModel.findAll()
    const emails = accounts.map((account) => account.email).filter((email) => email.length > 0)
    const passwordHashes = accounts.map((account) => account.password).filter((password) => password.length > 0)
    assert.ok(emails.includes(placeholderEmail))
    assert.ok(passwordHashes.includes(stored.password))

    const res = await request(app).get('/rest/products/search').query({ q: userUnion })
    assert.equal(res.status, 200)
    assert.equal(res.headers['content-type']?.includes('application/json'), true)
    assert.equal(res.body.status, 'success')
    for (const passwordHash of passwordHashes) {
      assert.equal(bodyContains(res.body, passwordHash), false, 'search JSON included a stored password hash')
    }
    for (const email of emails) {
      assert.equal(bodyContains(res.body, email), false, 'search JSON included an account email')
    }
  })

  void it('does not return account emails when a search text longer than 200 characters is shortened before use', async () => {
    const q = userUnion.padEnd(201, 'x')
    assert.ok(q.length > 200)
    assert.equal(q.substring(0, 200).includes('union select'), true)

    const accounts = await UserModel.findAll()
    const emails = accounts.map((account) => account.email).filter((email) => email.length > 0)
    assert.ok(emails.length > 0)

    const res = await request(app).get('/rest/products/search').query({ q })
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    for (const email of emails) {
      assert.equal(bodyContains(res.body, email), false, 'truncated search JSON included an account email')
    }
  })

  void it('does not return a logically deleted product when the search text comments out the rest of the statement', async () => {
    assert.ok(christmasProduct)
    const q = `${christmasProduct.name}'))--`
    const res = await request(app).get('/rest/products/search').query({ q })
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    const names = (res.body.data as Array<{ name: string }>).map((row) => row.name)
    assert.equal(names.includes(christmasProduct.name), false)
  })

  void it('does not answer a quoted search text with a database error', async () => {
    const res = await request(app).get('/rest/products/search').query({ q: '\';' })
    assert.equal(res.status, 200)
    assert.equal(res.body.status, 'success')
    assert.equal(bodyContains(res.body, 'SQLITE_ERROR'), false)
  })
})
