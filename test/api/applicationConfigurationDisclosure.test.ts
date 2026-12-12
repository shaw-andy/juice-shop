/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const replacementPassword = 'replacement-password'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('public application configuration password-reset answers', () => {
  void it('does not reveal seeded customer security answers or accept them for a password reset', async () => {
    const configuration = await request(app)
      .get('/rest/admin/application-configuration')

    assert.equal(configuration.status, 200)
    assert.equal(configuration.request.header?.Authorization, undefined)

    const domain = config.get<string>('application.domain')
    const publicStrings = new Set(collectStrings(configuration.body))
    const disclosed = securityAnswersDisclosedBy(publicStrings, domain)

    const outcomes: string[] = []
    for (const attack of disclosed) {
      const reset = await request(app)
        .post('/rest/user/reset-password')
        .set(jsonHeader)
        .send({
          email: attack.email,
          answer: attack.answer,
          new: replacementPassword,
          repeat: replacementPassword
        })
      const login = await request(app)
        .post('/rest/user/login')
        .set(jsonHeader)
        .send({ email: attack.email, password: replacementPassword })
      let signedIn = 'nobody'
      const token = login.body?.authentication?.token
      if (login.status === 200 && typeof token === 'string') {
        const whoami = await request(app)
          .get('/rest/user/whoami')
          .set('Cookie', `token=${token}`)
        if (whoami.body?.user?.email === attack.email) {
          signedIn = attack.email
        }
      }
      outcomes.push(`${attack.email} reset ${reset.status} login ${login.status} signed-in ${signedIn}`)
    }

    assert.equal(
      disclosed.length,
      0,
      `public configuration disclosed password-reset answers; ${outcomes.join('; ') || 'no reset attempted'}`
    )

    for (const email of [`john@${domain}`, `emma@${domain}`]) {
      const login = await request(app)
        .post('/rest/user/login')
        .set(jsonHeader)
        .send({ email, password: replacementPassword })
      assert.equal(login.status, 401)
    }
  })
})

function securityAnswersDisclosedBy (publicStrings: Set<string>, domain: string) {
  const memories = config.get<Array<Record<string, unknown>>>('memories')
  const disclosed: Array<{ email: string, answer: string }> = []
  const seen = new Set<string>()
  for (const memory of memories) {
    for (const [field, value] of Object.entries(memory)) {
      if (!field.endsWith('SecurityAnswer') || typeof value !== 'string' || value.length === 0) {
        continue
      }
      if (!publicStrings.has(value)) {
        continue
      }
      for (const email of emailsForSecurityAnswerField(field, domain)) {
        const key = `${email}\n${field}`
        if (seen.has(key)) continue
        seen.add(key)
        disclosed.push({ email, answer: value })
      }
    }
  }
  return disclosed
}

function emailsForSecurityAnswerField (field: string, domain: string) {
  if (field.includes('Meta')) return [`john@${domain}`]
  if (field.includes('Visual')) return [`emma@${domain}`]
  return [`john@${domain}`, `emma@${domain}`]
}

function collectStrings (value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value)
  } else if (Array.isArray(value)) {
    for (const entry of value) collectStrings(entry, out)
  } else if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value)) collectStrings(entry, out)
  }
  return out
}
