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

const STACK_FRAME = /\bat\s+[^\n<"]+:\d+:\d+/

const LOGIN_QUERY = 'FROM Users WHERE email'
const SEARCH_QUERY = 'FROM Products WHERE'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function assertNoInternalDisclosure (body: string, queryFragments: string[]) {
  assert.equal(
    STACK_FRAME.test(body),
    false,
    'error response includes an exception stack frame and server path'
  )
  for (const fragment of queryFragments) {
    assert.equal(
      body.includes(fragment),
      false,
      'error response includes the database statement that was running'
    )
  }
}

void describe('error responses do not disclose internals', () => {
  for (const accept of ['application/json', 'text/html', 'text/plain']) {
    void it(`invalid JSON on login is not disclosed as a stack (${accept})`, async () => {
      const res = await request(app)
        .post('/rest/user/login')
        .set('Content-Type', 'application/json')
        .set('Accept', accept)
        .send('{')

      assertNoInternalDisclosure(res.text, [])
    })
  }

  void it('invalid JSON on registration is not disclosed as a stack', async () => {
    const res = await request(app)
      .post('/api/Users')
      .set('Content-Type', 'application/json')
      .set('Accept', 'application/json')
      .send('{')

    assertNoInternalDisclosure(res.text, [])
  })

  void it('a failing public login query does not return the statement or stack', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set('Content-Type', 'application/json')
      .set('Accept', 'application/json')
      .send({ email: "'", password: 'placeholder' })

    assertNoInternalDisclosure(res.text, [LOGIN_QUERY])
  })

  void it('a failing public product search does not return the statement or stack', async () => {
    const res = await request(app)
      .get('/rest/products/search')
      .query({ q: '\')' })
      .set('Accept', 'application/json')

    assertNoInternalDisclosure(res.text, [SEARCH_QUERY])
  })

  void it('a failing login query is not disclosed as HTML', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set('Content-Type', 'application/json')
      .set('Accept', 'text/html')
      .send({ email: "'", password: 'placeholder' })

    assertNoInternalDisclosure(res.text, [LOGIN_QUERY])
  })

  void it('a failing login query is not disclosed as plain text', async () => {
    const res = await request(app)
      .post('/rest/user/login')
      .set('Content-Type', 'application/json')
      .set('Accept', 'text/plain')
      .send({ email: "'", password: 'placeholder' })

    assertNoInternalDisclosure(res.text, [LOGIN_QUERY])
  })
})
