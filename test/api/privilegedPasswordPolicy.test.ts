/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import { createTestApp } from './helpers/setup'
import { loadStaticUserData } from '../../data/staticData'
import * as security from '../../lib/insecurity'

const ordinaryEmail = 'ordinary-customer@example.test'
const ordinaryPassword = 'placeholder-customer'

async function supportAdministrator () {
  const users = await loadStaticUserData()
  const support = users.find((user) => user.key === 'support' && user.role === 'admin')
  if (support?.password == null || support.securityQuestion?.answer == null) {
    throw new Error('Seeded support administrator is missing from data/static/users.yml')
  }
  const domain = config.get<string>('application.domain')
  const email = support.customDomain === true ? support.email : `${support.email}@${domain}`
  return {
    email,
    password: support.password,
    answer: support.securityQuestion.answer
  }
}

function roleFromToken (token: unknown): string | undefined {
  if (typeof token !== 'string' || token.length === 0) {
    return undefined
  }
  const decoded = security.decode(token) as { data?: { role?: string } } | string | null
  const payload = typeof decoded === 'string' ? JSON.parse(decoded) : decoded
  return payload?.data?.role
}

async function loginAs (app: Express, email: string, password: string) {
  return await request(app)
    .post('/rest/user/login')
    .set('content-type', 'application/json')
    .send({ email, password })
}

async function registerOrdinaryCustomer (app: Express) {
  const res = await request(app)
    .post('/api/Users')
    .set('content-type', 'application/json')
    .send({
      email: ordinaryEmail,
      password: ordinaryPassword,
      passwordRepeat: ordinaryPassword
    })
  assert.equal(res.status, 201)
  assert.equal(typeof res.body?.data?.id, 'number')
  return res.body.data.id as number
}

async function requestPasswordChange (app: Express, token: string, nextPassword: string, currentPassword: string | undefined, otherUserId: number) {
  const params = new URLSearchParams()
  if (currentPassword !== undefined) {
    params.set('current', currentPassword)
  }
  params.set('new', nextPassword)
  params.set('repeat', nextPassword)
  params.set('id', String(otherUserId))
  return await request(app)
    .get('/rest/user/change-password?' + params.toString())
    .set('Authorization', 'Bearer ' + token)
}

async function assertPasswordNotAccepted (app: Express, email: string, password: string, label: string) {
  const res = await loginAs(app, email, password)
  const role = roleFromToken(res.body?.authentication?.token)
  assert.equal(res.status, 401, `${label} login status ${res.status}, session role ${role ?? 'none'}`)
  assert.equal(role, undefined)
  return res
}

async function assertStillAdministrator (app: Express, email: string, password: string) {
  const res = await loginAs(app, email, password)
  const token = res.body?.authentication?.token
  const role = roleFromToken(token)
  assert.equal(res.status, 200, `previous password login status ${res.status}, session role ${role ?? 'none'}`)
  assert.equal(role, security.roles.admin)
  const users = await request(app)
    .get('/api/Users')
    .set('Authorization', 'Bearer ' + token)
  assert.equal(users.status, 200)
  const support = (users.body?.data ?? []).find((user: { email?: string }) => user.email === email)
  assert.equal(support?.role, security.roles.admin)
}

void describe('privileged password policy', () => {
  void it('does not store a short password for the support administrator or open an administrator session with it', async () => {
    const { app } = await createTestApp()
    const support = await supportAdministrator()
    const otherUserId = await registerOrdinaryCustomer(app)
    const nonCompliantPassword = 'short'
    const { token } = (await loginAs(app, support.email, support.password)).body.authentication

    const change = await requestPasswordChange(app, token, nonCompliantPassword, support.password, otherUserId)

    await assertPasswordNotAccepted(app, support.email, nonCompliantPassword, 'changed')
    await assertPasswordNotAccepted(app, ordinaryEmail, nonCompliantPassword, 'other account')
    const ordinary = await loginAs(app, ordinaryEmail, ordinaryPassword)
    assert.equal(ordinary.status, 200)
    assert.equal(roleFromToken(ordinary.body?.authentication?.token), security.roles.customer)
    await assertStillAdministrator(app, support.email, support.password)
    assert.ok(change.status >= 400 && change.status < 500, `password change status ${change.status}`)
  }, { timeout: 120000 })

  void it('does not store a short password when the current password is omitted from the change', async () => {
    const { app } = await createTestApp()
    const support = await supportAdministrator()
    const otherUserId = await registerOrdinaryCustomer(app)
    const nonCompliantPassword = 'brief'
    const { token } = (await loginAs(app, support.email, support.password)).body.authentication

    const change = await requestPasswordChange(app, token, nonCompliantPassword, undefined, otherUserId)

    await assertPasswordNotAccepted(app, support.email, nonCompliantPassword, 'changed')
    await assertPasswordNotAccepted(app, ordinaryEmail, nonCompliantPassword, 'other account')
    await assertStillAdministrator(app, support.email, support.password)
    assert.ok(change.status >= 400 && change.status < 500, `password change status ${change.status}`)
  }, { timeout: 120000 })

  void it('does not store a short password for the support administrator through password reset', async () => {
    const { app } = await createTestApp()
    const support = await supportAdministrator()
    const nonCompliantPassword = 'words'

    const reset = await request(app)
      .post('/rest/user/reset-password')
      .set('content-type', 'application/json')
      .send({
        email: support.email,
        answer: support.answer,
        new: nonCompliantPassword,
        repeat: nonCompliantPassword
      })

    await assertPasswordNotAccepted(app, support.email, nonCompliantPassword, 'reset')
    await assertStillAdministrator(app, support.email, support.password)
    assert.ok(reset.status >= 400 && reset.status < 500, `password reset status ${reset.status}`)
  }, { timeout: 120000 })
})
