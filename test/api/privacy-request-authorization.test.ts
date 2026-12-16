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
import { PrivacyRequestModel } from '../../models/privacyRequests'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

const password = 'example-password'

async function customerPair (label: string) {
  const victimEmail = `victim-${label}@example.test`
  const attackerEmail = `attacker-${label}@example.test`
  const victim = await register(app, { email: victimEmail, password })
  const attacker = await register(app, { email: attackerEmail, password })
  const victimId = victim.body.data.id as number
  const attackerId = attacker.body.data.id as number
  assert.notEqual(victimId, attackerId)
  const { token } = await login(app, { email: attackerEmail, password })
  return { victimId, attackerId, token }
}

function isDeletionRequest (row: { UserId: number, deletionRequested: boolean }, userId: number) {
  return Number(row.UserId) === Number(userId) && Boolean(row.deletionRequested)
}

async function deletionRequestsFor (userId: number) {
  const rows = await PrivacyRequestModel.findAll()
  return rows.filter((row) => isDeletionRequest(row, userId))
}

void describe('Privacy request authorization', () => {
  void it('an ordinary customer cannot file an account-deletion request for another customer', async () => {
    const { victimId, attackerId, token } = await customerPair('numeric-id')
    const before = await deletionRequestsFor(victimId)

    const res = await request(app)
      .post('/api/PrivacyRequests')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({
        UserId: victimId,
        deletionRequested: true
      })

    const againstVictim = await deletionRequestsFor(victimId)
    assert.equal(againstVictim.length, before.length)

    if (res.status >= 200 && res.status < 300 && res.body?.data?.id != null) {
      const created = await PrivacyRequestModel.findByPk(res.body.data.id)
      assert.ok(created)
      assert.equal(Number(created.UserId), Number(attackerId))
      assert.notEqual(Number(created.UserId), Number(victimId))
    }
  })

  void it('a customer id supplied as text still cannot target another account', async () => {
    const { victimId, attackerId, token } = await customerPair('string-id')
    const before = await deletionRequestsFor(victimId)

    const res = await request(app)
      .post('/api/PrivacyRequests')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({
        UserId: String(victimId),
        deletionRequested: true
      })

    const againstVictim = await deletionRequestsFor(victimId)
    assert.equal(againstVictim.length, before.length)

    if (res.status >= 200 && res.status < 300 && res.body?.data?.id != null) {
      const created = await PrivacyRequestModel.findByPk(res.body.data.id)
      assert.ok(created)
      assert.equal(Number(created.UserId), Number(attackerId))
    }
  })

  void it('updating or deleting a privacy request cannot attach a deletion to another customer', async () => {
    const { victimId, token } = await customerPair('other-verbs')
    const before = await deletionRequestsFor(victimId)
    const auth = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }

    await request(app)
      .put('/api/PrivacyRequests/1')
      .set(auth)
      .send({ UserId: victimId, deletionRequested: true })

    await request(app)
      .delete('/api/PrivacyRequests/1')
      .set(auth)

    const againstVictim = await deletionRequestsFor(victimId)
    assert.equal(againstVictim.length, before.length)
  })
})
