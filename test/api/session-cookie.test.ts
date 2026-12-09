/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'superagent'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { PrivacyRequestModel } from '../../models/privacyRequests'

const email = 'session-cookie@example.com'
const password = 'placeholder-password'
const renamedUsername = 'renamed-session-user'

let app: Express
let token: string

function tokenSetCookie (res: Response): string | undefined {
  const raw = res.headers['set-cookie']
  const list = Array.isArray(raw) ? raw : []
  return list.find((header) => header.startsWith('token='))
}

function cookieHeaderFromSetCookie (setCookie: string): string {
  return setCookie.split(';', 1)[0]
}

function assertProtectedSessionCookie (setCookie: string | undefined): void {
  assert.ok(setCookie, 'session cookie was not issued')
  const attributes = setCookie.slice(setCookie.indexOf(';'))
  assert.ok(/;\s*Secure\b/.test(attributes), 'session cookie is missing Secure')
  assert.ok(/;\s*HttpOnly\b/.test(attributes), 'session cookie is missing HttpOnly')
  assert.ok(/;\s*SameSite=(Lax|Strict)\b/.test(attributes), 'session cookie is missing SameSite')
}

async function issueSessionCookieOverHttp (): Promise<string> {
  delete security.authenticatedUsers.tokenMap[token]
  const res = await request(app)
    .get('/rest/user/whoami')
    .set('Cookie', 'token=' + token)

  assert.equal(res.status, 200)
  assert.equal(res.body.user.email, email)
  const issued = tokenSetCookie(res)
  assert.ok(issued)
  return issued
}

before(async () => {
  const result = await createTestApp()
  app = result.app

  const created = await request(app)
    .post('/api/Users')
    .set({ 'content-type': 'application/json' })
    .send({ email, password })
  assert.equal(created.status, 201)

  const loginRes = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email, password })
  assert.equal(loginRes.status, 200)
  assert.equal(typeof loginRes.body.authentication.token, 'string')
  assert.equal(tokenSetCookie(loginRes), undefined)
  token = loginRes.body.authentication.token
}, { timeout: 60000 })

void describe('HTTP session cookie', { concurrency: false }, () => {
  void it('rewrites a verified token into a Secure, HttpOnly, SameSite cookie', async () => {
    const issued = await issueSessionCookieOverHttp()
    const replay = await request(app)
      .get('/profile')
      .set('Cookie', cookieHeaderFromSetCookie(issued))

    assert.equal(replay.status, 200)
    assert.ok(replay.text.includes(email))
    assertProtectedSessionCookie(issued)
  })

  void it('reissues the profile-update cookie with Secure, HttpOnly, and SameSite', async () => {
    const res = await request(app)
      .post('/profile')
      .set('Cookie', 'token=' + token)
      .type('form')
      .send({ username: renamedUsername })
      .redirects(0)

    assert.equal(res.status, 302)
    const issued = tokenSetCookie(res)
    assert.ok(issued)

    const saved = await UserModel.findOne({ where: { email } })
    assert.equal(saved?.username, renamedUsername)

    const replay = await request(app)
      .get('/profile')
      .set('Cookie', cookieHeaderFromSetCookie(issued))
    assert.equal(replay.status, 200)
    assert.ok(replay.text.includes(renamedUsername))
    assertProtectedSessionCookie(issued)
  })

  void it('accepts that HTTP session cookie for profile image upload only when the cookie is protected', async () => {
    const issued = await issueSessionCookieOverHttp()
    const file = path.resolve('test/files/validProfileImage.jpg')
    const res = await request(app)
      .post('/profile/image/file')
      .set('Cookie', cookieHeaderFromSetCookie(issued))
      .attach('file', file)
      .redirects(0)

    assert.equal(res.status, 302)
    const saved = await UserModel.findOne({ where: { email } })
    assert.ok(saved?.profileImage?.includes(String(saved?.id)))
    assertProtectedSessionCookie(issued)
  })

  void it('accepts that HTTP session cookie for data erasure only when the cookie is protected', async () => {
    const issued = await issueSessionCookieOverHttp()
    const res = await request(app)
      .post('/dataerasure/')
      .set('Cookie', cookieHeaderFromSetCookie(issued))
      .type('form')
      .send({
        email,
        securityAnswer: 'placeholder-answer'
      })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('erasure request will be processed'))
    const saved = await UserModel.findOne({ where: { email } })
    const erasure = await PrivacyRequestModel.findOne({
      where: { UserId: saved?.id, deletionRequested: true }
    })
    assert.ok(erasure)
    assertProtectedSessionCookie(issued)
  })
})
