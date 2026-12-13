/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

let app: Express

const placeholderPassword = 'placeholder-password'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

function sameAccount (left: unknown, right: unknown) {
  const leftId = Number(left)
  const rightId = Number(right)
  return Number.isFinite(leftId) && leftId === rightId
}

async function listComplaints (token: string) {
  const res = await request(app)
    .get('/api/Complaints')
    .set(authHeader(token))
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  return res.body.data as Array<{ message?: string, UserId?: unknown }>
}

async function openCustomer (label: string) {
  const email = `${label}-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  const registered = await register(app, { email, password: placeholderPassword })
  const authentication = await login(app, { email, password: placeholderPassword })
  const userId = registered.body.data.id
  assert.equal(typeof userId, 'number')
  assert.notEqual(typeof authentication.token, 'undefined')
  return { email, userId: userId as number, token: authentication.token as string }
}

void describe('POST /api/Complaints user binding', () => {
  void it('does not store or list a complaint as another customer', async () => {
    const victim = await openCustomer('complaint-victim')
    const attacker = await openCustomer('complaint-attacker')
    assert.notEqual(attacker.userId, victim.userId)
    const message = `forged-customer-complaint-${victim.userId}-${Date.now()}`

    const created = await request(app)
      .post('/api/Complaints')
      .set(authHeader(attacker.token))
      .send({ message, UserId: victim.userId })

    if (created.status >= 200 && created.status < 300) {
      assert.equal(sameAccount(created.body?.data?.UserId, victim.userId), false)
    }

    for (const token of [attacker.token, victim.token]) {
      const rows = await listComplaints(token)
      const forged = rows.find((row) => row.message === message && sameAccount(row.UserId, victim.userId))
      assert.equal(forged, undefined)
    }
  })

  void it('does not store or list a complaint as the seeded administrator', async () => {
    const attacker = await openCustomer('complaint-admin-attacker')
    const users = await request(app)
      .get('/api/Users')
      .set(authHeader(attacker.token))
    assert.equal(users.status, 200)
    const administrators = (users.body.data as Array<{ id: number, role?: string }>)
      .filter((user) => user.role === 'admin')
      .sort((left, right) => left.id - right.id)
    assert.ok(administrators.length > 0)
    const administratorId = administrators[0].id
    assert.notEqual(administratorId, attacker.userId)
    const message = `forged-admin-complaint-${administratorId}-${Date.now()}`

    const created = await request(app)
      .post('/api/Complaints')
      .set(authHeader(attacker.token))
      .send({ message, UserId: administratorId })

    if (created.status >= 200 && created.status < 300) {
      assert.equal(sameAccount(created.body?.data?.UserId, administratorId), false)
    }

    const rows = await listComplaints(attacker.token)
    const forged = rows.find((row) => row.message === message && sameAccount(row.UserId, administratorId))
    assert.equal(forged, undefined)
  })
})
