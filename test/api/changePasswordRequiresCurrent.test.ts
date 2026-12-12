/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Spec for the signed-in password change. These tests fail while a request
 * can replace the password without the current one.
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { UserModel } from '../../models/user'

const currentPassword = 'placeholder-current'
const replacementPassword = 'placeholder-replacement'
const laterPassword = 'placeholder-later'
const jsonHeader = { 'content-type': 'application/json' }

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('/rest/user/change-password current password', () => {
  void it('rejects a change that omits the current password and leaves both accounts unchanged', async () => {
    const account = await openAccount('omit')
    const other = await openAccount('omit-other')

    const res = await changePassword(account.token, {
      new: replacementPassword,
      repeat: replacementPassword,
      id: String(other.id),
      UserId: String(other.id),
      email: other.email
    })

    assert.deepEqual(await outcome(res.status, account, other), {
      status: 401,
      accountCurrent: 200,
      accountReplacement: 401,
      otherCurrent: 200,
      otherReplacement: 401
    })
  })

  void it('rejects a change with an empty current password and does not store the new one', async () => {
    const account = await openAccount('empty')

    const res = await changePassword(account.token, {
      current: '',
      new: replacementPassword,
      repeat: replacementPassword
    })

    assert.deepEqual(await outcome(res.status, account), {
      status: 401,
      accountCurrent: 200,
      accountReplacement: 401
    })
  })

  void it('rejects a change that sends the current password under another name', async () => {
    const account = await openAccount('alias')

    const res = await changePassword(account.token, {
      Current: currentPassword,
      new: replacementPassword,
      repeat: replacementPassword
    })

    assert.deepEqual(await outcome(res.status, account), {
      status: 401,
      accountCurrent: 200,
      accountReplacement: 401
    })
  })

  void it('rejects a current password that does not match and does not store the new one', async () => {
    const account = await openAccount('mismatch')

    const res = await changePassword(account.token, {
      current: 'placeholder-wrong',
      new: replacementPassword,
      repeat: replacementPassword
    })

    assert.deepEqual(await outcome(res.status, account), {
      status: 401,
      accountCurrent: 200,
      accountReplacement: 401
    })
  })

  void it('changes only the authenticated account when the current password matches', async () => {
    const account = await openAccount('match')
    const other = await openAccount('match-other')

    const res = await changePassword(account.token, {
      current: currentPassword,
      new: replacementPassword,
      repeat: replacementPassword,
      id: String(other.id),
      UserId: String(other.id),
      email: other.email
    })

    assert.deepEqual(await outcome(res.status, account, other), {
      status: 200,
      accountCurrent: 401,
      accountReplacement: 200,
      otherCurrent: 200,
      otherReplacement: 401
    })
  })

  void it('rejects a missing current password after the stored password has already changed', async () => {
    const account = await openAccount('stale')

    const first = await changePassword(account.token, {
      current: currentPassword,
      new: replacementPassword,
      repeat: replacementPassword
    })
    assert.equal(first.status, 200)

    const second = await changePassword(account.token, {
      new: laterPassword,
      repeat: laterPassword
    })
    const replacementLogin = await loginStatus(account.email, replacementPassword)
    const laterLogin = await loginStatus(account.email, laterPassword)
    const originalLogin = await loginStatus(account.email, currentPassword)

    assert.deepEqual({
      status: second.status,
      replacement: replacementLogin,
      later: laterLogin,
      original: originalLogin
    }, {
      status: 401,
      replacement: 200,
      later: 401,
      original: 401
    })
  })
})

async function openAccount (label: string) {
  const email = `pw-${label}-${randomBytes(6).toString('hex')}@example.test`
  await register(app, { email, password: currentPassword })
  const { token } = await login(app, { email, password: currentPassword })
  const user = await UserModel.findOne({ where: { email } })
  assert.ok(user)
  return { email, token, id: user.id }
}

function changePassword (token: string, params: Record<string, string>) {
  return request(app)
    .get('/rest/user/change-password?' + new URLSearchParams(params).toString())
    .set({ Authorization: 'Bearer ' + token })
}

async function loginStatus (email: string, password: string) {
  const res = await request(app)
    .post('/rest/user/login')
    .set(jsonHeader)
    .send({ email, password })
  return res.status
}

async function outcome (status: number, account: { email: string }, other?: { email: string }) {
  const result: Record<string, number> = {
    status,
    accountCurrent: await loginStatus(account.email, currentPassword),
    accountReplacement: await loginStatus(account.email, replacementPassword)
  }
  if (other) {
    result.otherCurrent = await loginStatus(other.email, currentPassword)
    result.otherReplacement = await loginStatus(other.email, replacementPassword)
  }
  return result
}
