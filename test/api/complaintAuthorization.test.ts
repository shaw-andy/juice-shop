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
const seededComplaintMessage = 'I\'ll build my own eCommerce business! With Black Jack! And Hookers!'

interface ComplaintRow {
  id: number
  message: string
  UserId: number | null
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function registerAndLogin (email: string) {
  const registered = await register(app, { email, password: placeholderPassword })
  const userId = registered.body?.data?.id
  assert.equal(typeof userId, 'number')
  const authentication = await login(app, { email, password: placeholderPassword })
  assert.equal(typeof authentication.token, 'string')
  return {
    userId: userId as number,
    authorization: 'Bearer ' + authentication.token
  }
}

function rowsFrom (body: { data?: ComplaintRow[] }): ComplaintRow[] {
  assert.ok(Array.isArray(body.data))
  return body.data
}

function assertOnlyOwner (rows: ComplaintRow[], ownerId: number, foreignMessage: string, foreignId: number) {
  const leaked = rows.filter((row) => row.UserId !== ownerId || row.message === foreignMessage || row.id === foreignId)
  assert.deepEqual(leaked, [])
}

async function fileOwnedComplaint (label: string) {
  const suffix = `${Date.now()}-${Math.floor(Math.random() * 1e6)}`
  const owner = await registerAndLogin(`complaint-${label}-owner-${suffix}@example.com`)
  const reader = await registerAndLogin(`complaint-${label}-reader-${suffix}@example.com`)
  const ownerMessage = `owner-${label}-support-${suffix}`
  const created = await request(app)
    .post('/api/Complaints')
    .set('Authorization', owner.authorization)
    .set('content-type', 'application/json')
    .send({ message: ownerMessage, UserId: owner.userId })
  assert.equal(created.status, 201)
  return {
    owner,
    reader,
    ownerMessage,
    ownerComplaintId: created.body.data.id as number
  }
}

void describe('complaint reads are limited to the signed-in account', { concurrency: 1 }, () => {
  void it('GET /api/Complaints does not return another customer message or user id', async () => {
    const suffix = `${Date.now()}-${Math.floor(Math.random() * 1e6)}`
    const owner = await registerAndLogin(`complaint-owner-${suffix}@example.com`)
    const reader = await registerAndLogin(`complaint-reader-${suffix}@example.com`)
    const ownerMessage = `owner-private-support-${suffix}`

    const created = await request(app)
      .post('/api/Complaints')
      .set('Authorization', owner.authorization)
      .set('content-type', 'application/json')
      .send({ message: ownerMessage, UserId: owner.userId })
    assert.equal(created.status, 201)
    const ownerComplaintId = created.body.data.id as number
    assert.equal(created.body.data.UserId, owner.userId)
    assert.notEqual(owner.userId, reader.userId)

    const listed = await request(app)
      .get('/api/Complaints')
      .set('Authorization', reader.authorization)
    assert.equal(listed.status, 200)
    const rows = rowsFrom(listed.body)
    assertOnlyOwner(rows, reader.userId, ownerMessage, ownerComplaintId)
    assert.equal(rows.some((row) => row.message === seededComplaintMessage), false)

    const ownMessage = `reader-own-support-${suffix}`
    const own = await request(app)
      .post('/api/Complaints')
      .set('Authorization', reader.authorization)
      .set('content-type', 'application/json')
      .send({ message: ownMessage, UserId: reader.userId })
    assert.equal(own.status, 201)

    const listedAgain = await request(app)
      .get('/api/Complaints')
      .set('Authorization', reader.authorization)
    assert.equal(listedAgain.status, 200)
    const rowsAgain = rowsFrom(listedAgain.body)
    assertOnlyOwner(rowsAgain, reader.userId, ownerMessage, ownerComplaintId)
    const ownRows = rowsAgain.filter((row) => row.message === ownMessage)
    assert.equal(ownRows.length, 1)
    assert.equal(ownRows[0].UserId, reader.userId)
  })

  void it('GET /api/Complaints?UserId= cannot select another customer complaint', async () => {
    const { owner, reader, ownerMessage, ownerComplaintId } = await fileOwnedComplaint('user')
    const byUser = await request(app)
      .get('/api/Complaints')
      .query({ UserId: owner.userId })
      .set('Authorization', reader.authorization)
    assert.equal(byUser.status, 200)
    assertOnlyOwner(rowsFrom(byUser.body), reader.userId, ownerMessage, ownerComplaintId)
  })

  void it('GET /api/Complaints?id= cannot select another customer complaint', async () => {
    const { reader, ownerMessage, ownerComplaintId } = await fileOwnedComplaint('id-query')
    const byId = await request(app)
      .get('/api/Complaints')
      .query({ id: ownerComplaintId })
      .set('Authorization', reader.authorization)
    assert.equal(byId.status, 200)
    assertOnlyOwner(rowsFrom(byId.body), reader.userId, ownerMessage, ownerComplaintId)
  })

  void it('GET /api/Complaints?message= cannot select another customer complaint', async () => {
    const { reader, ownerMessage, ownerComplaintId } = await fileOwnedComplaint('message')
    const byMessage = await request(app)
      .get('/api/Complaints')
      .query({ message: ownerMessage })
      .set('Authorization', reader.authorization)
    assert.equal(byMessage.status, 200)
    assertOnlyOwner(rowsFrom(byMessage.body), reader.userId, ownerMessage, ownerComplaintId)
  })

  void it('GET /api/Complaints/:id does not return another customer complaint', async () => {
    const suffix = `${Date.now()}-${Math.floor(Math.random() * 1e6)}`
    const owner = await registerAndLogin(`complaint-id-owner-${suffix}@example.com`)
    const reader = await registerAndLogin(`complaint-id-reader-${suffix}@example.com`)
    const ownerMessage = `owner-id-support-${suffix}`

    const created = await request(app)
      .post('/api/Complaints')
      .set('Authorization', owner.authorization)
      .set('content-type', 'application/json')
      .send({ message: ownerMessage, UserId: owner.userId })
    assert.equal(created.status, 201)
    const ownerComplaintId = created.body.data.id as number

    const read = await request(app)
      .get(`/api/Complaints/${ownerComplaintId}`)
      .set('Authorization', reader.authorization)
    assert.equal(JSON.stringify(read.body).includes(ownerMessage), false)
    assert.notEqual(read.body?.data?.UserId, owner.userId)
    assert.notEqual(read.body?.data?.id, ownerComplaintId)
  })

  void it('GET /api/Complaints without a session is rejected', async () => {
    const res = await request(app).get('/api/Complaints')
    assert.equal(res.status, 401)
  })
})
