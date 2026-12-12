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

let app: Express
let authHeader: Record<string, string>

before(async () => {
  const result = await createTestApp()
  app = result.app
  authHeader = { Authorization: `Bearer ${security.authorize()}`, 'content-type': 'application/json' }
}, { timeout: 60000 })

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'

const payloads = [
  '<iframe src="javascript:alert(`xss`)">',
  '</span><img src=x onerror="this.dataset.ran=1">'
]

async function registeredEmails (): Promise<string[]> {
  const listed = await request(app)
    .get('/rest/user/authentication-details')
    .set(authHeader)
  assert.equal(listed.status, 200)
  return listed.body.data.map((user: { email?: string }) => String(user.email ?? ''))
}

function keepsMarkup (email: string, payload: string): boolean {
  return email.includes('<') || email.toLowerCase().includes('javascript:') || email.includes(payload)
}

void describe('stored account email on the administration user list', () => {
  for (const payload of payloads) {
    void it(`does not keep HTML from an unauthenticated registration email (${payload.slice(0, 24)})`, async () => {
      const before = new Set(await registeredEmails())
      const res = await request(app)
        .post('/api/Users')
        .set(jsonHeader)
        .send({
          email: payload,
          password: placeholderPassword
        })

      const after = await registeredEmails()
      const introduced = after.filter((email) => !before.has(email))
      const returned = res.body?.data?.email
      if (res.status === 201 || res.status === 200) {
        assert.equal(keepsMarkup(String(returned ?? ''), payload), false, 'registration must not accept an HTML email')
      }
      for (const email of introduced) {
        assert.equal(keepsMarkup(email, payload), false, 'administration user list must not gain an HTML email')
      }
      assert.equal(after.some((email) => email.includes(payload)), false, 'administration user list must not return the HTML email')
    })
  }
})
