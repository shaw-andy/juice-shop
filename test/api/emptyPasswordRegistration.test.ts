/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { UserModel } from '../../models/user'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const nonEmptyPassword = 'placeholder-not-a-secret'

before(async () => {
  // Finale still writes the user after the empty-password response has already
  // been sent, and Express then rejects with ERR_HTTP_HEADERS_SENT. Keep that
  // rejection from aborting the test before the account and login checks run.
  const previous = process.rawListeners('unhandledRejection') as Array<(reason: unknown, promise: Promise<unknown>) => void>
  process.removeAllListeners('unhandledRejection')
  process.on('unhandledRejection', (reason, promise) => {
    if (typeof reason === 'object' && reason != null && 'code' in reason && reason.code === 'ERR_HTTP_HEADERS_SENT') {
      return
    }
    for (const listener of previous) {
      listener.call(process, reason, promise)
    }
  })

  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function sessionIssued (res: { status: number, body: unknown }): boolean {
  if (res.status !== 200 || res.body == null || typeof res.body !== 'object') {
    return false
  }
  return Object.hasOwn(res.body, 'authentication')
}

async function postUser (body: Record<string, unknown>) {
  return await request(app).post('/api/Users').set(jsonHeader).send(body)
}

async function login (email: string, password: string) {
  return await request(app).post('/rest/user/login').set(jsonHeader).send({ email, password })
}

async function usersFor (emails: string[]) {
  return await UserModel.findAll({ where: { email: emails }, paranoid: false })
}

void describe('POST /api/Users empty password', { concurrency: 1 }, () => {
  void it('does not keep a chosen email when the password and repeated password are empty', async () => {
    const email = 'blank-both@example.test'
    await postUser({ email, password: '', passwordRepeat: '' })
    assert.equal(sessionIssued(await login(email, '')), false)
    assert.equal((await usersFor([email])).length, 0)

    const legitimate = await postUser({ email, password: nonEmptyPassword, passwordRepeat: nonEmptyPassword })
    assert.equal(legitimate.status, 201)
    assert.equal(sessionIssued(await login(email, nonEmptyPassword)), true)
    assert.equal(sessionIssued(await login(email, '')), false)
  })

  void it('does not keep a chosen email when the repeated password is omitted and the password is empty', async () => {
    const email = 'blank-repeat-omitted@example.test'
    await postUser({ email, password: '' })
    assert.equal(sessionIssued(await login(email, '')), false)
    assert.equal((await usersFor([email])).length, 0)

    const legitimate = await postUser({ email, password: nonEmptyPassword, passwordRepeat: nonEmptyPassword })
    assert.equal(legitimate.status, 201)
    assert.equal(sessionIssued(await login(email, nonEmptyPassword)), true)
    assert.equal(sessionIssued(await login(email, '')), false)
  })

  void it('does not keep a chosen email when the password is empty and the repeated password is not', async () => {
    const email = 'blank-repeat-differs@example.test'
    await postUser({ email, password: '', passwordRepeat: 'placeholder-repeat' })
    assert.equal(sessionIssued(await login(email, '')), false)
    assert.equal((await usersFor([email])).length, 0)

    const legitimate = await postUser({ email, password: nonEmptyPassword, passwordRepeat: nonEmptyPassword })
    assert.equal(legitimate.status, 201)
    assert.equal(sessionIssued(await login(email, nonEmptyPassword)), true)
    assert.equal(sessionIssued(await login(email, '')), false)
  })

  void it('does not keep a chosen email when the password is empty after trimming', async () => {
    const email = 'blank-after-trim@example.test'
    await postUser({ email, password: '   ', passwordRepeat: '   ' })
    assert.equal(sessionIssued(await login(email, '')), false)
    assert.equal(sessionIssued(await login(email, '   ')), false)
    assert.equal((await usersFor([email, email.trim()])).length, 0)

    const legitimate = await postUser({ email, password: nonEmptyPassword, passwordRepeat: nonEmptyPassword })
    assert.equal(legitimate.status, 201)
    assert.equal(sessionIssued(await login(email, nonEmptyPassword)), true)
    assert.equal(sessionIssued(await login(email, '')), false)
  })

  void it('does not keep an empty email registered with an empty password', async () => {
    const before = await UserModel.count({ where: { email: '' }, paranoid: false })
    await postUser({ email: '', password: '', passwordRepeat: '' })
    assert.equal(sessionIssued(await login('', '')), false)
    const after = await UserModel.count({ where: { email: '' }, paranoid: false })
    assert.equal(after, before)
  })
})
