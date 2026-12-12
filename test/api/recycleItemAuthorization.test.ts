/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

let app: Express

const placeholderPassword = 'placeholder-password'
const ownerEmail = 'recycle-owner-a@example.test'
const otherEmail = 'recycle-owner-b@example.test'
const ownerQuantity = 918273
const otherQuantity = 918274
const pickupDate = '2031-04-02'

let owner: { id: number, token: string }
let other: { id: number, token: string }
let ownerRecycleId: number
let otherRecycleId: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  owner = await registerCustomer(ownerEmail)
  other = await registerCustomer(otherEmail)
  ownerRecycleId = await fileRecycle(owner, ownerQuantity)
  otherRecycleId = await fileRecycle(other, otherQuantity)
}, { timeout: 60000 })

void describe('GET /api/Recycles/:id authorization', () => {
  void it('does not return a recycling request to an anonymous caller by numeric id', async () => {
    const res = await request(app).get('/api/Recycles/' + ownerRecycleId)

    assert.equal(res.status, 401)
    assert.equal(mentionsQuantity(res.body, ownerQuantity), false)
    assert.equal(mentionsQuantity(res.body, otherQuantity), false)
  })

  void it('does not return a seeded recycling request to an anonymous caller', async () => {
    const res = await request(app).get('/api/Recycles/1')

    assert.equal(res.status, 401)
    assert.equal(hasRecycleRow(res.body), false)
  })

  void it('does not return recycling requests for a JSON array of ids without a session', async () => {
    const res = await request(app).get(arrayUrl([ownerRecycleId, otherRecycleId, 1]))

    assert.equal(res.status, 401)
    assert.equal(mentionsQuantity(res.body, ownerQuantity), false)
    assert.equal(mentionsQuantity(res.body, otherQuantity), false)
    assert.equal(hasRecycleRow(res.body), false)
  })

  void it('does not return another customer recycling request to a logged-in customer', async () => {
    const res = await request(app)
      .get('/api/Recycles/' + ownerRecycleId)
      .set(bearer(other.token))

    assert.equal(mentionsQuantity(res.body, ownerQuantity), false)
    assert.equal(rowForUser(res.body, owner.id), false)
  })

  void it('does not return another customer when the id is a JSON array that starts with the caller id', async () => {
    const res = await request(app)
      .get(arrayUrl([otherRecycleId, ownerRecycleId]))
      .set(bearer(other.token))

    assert.equal(mentionsQuantity(res.body, ownerQuantity), false)
    assert.equal(rowForUser(res.body, owner.id), false)
    assert.equal(mentionsQuantity(res.body, otherQuantity), false)
  })

  void it('does not treat a JSON object id as a recycling query', async () => {
    const res = await request(app).get('/api/Recycles/' + encodeURIComponent('{"gt":0}'))

    assert.equal(mentionsQuantity(res.body, ownerQuantity), false)
    assert.equal(mentionsQuantity(res.body, otherQuantity), false)
    assert.equal(hasRecycleRow(res.body), false)
  })

  void it('returns only the caller own recycling request for an integer id', async () => {
    const res = await request(app)
      .get('/api/Recycles/' + ownerRecycleId)
      .set(bearer(owner.token))

    assert.equal(res.status, 200)
    const row = singleRow(res.body)
    assert.equal(row.id, ownerRecycleId)
    assert.equal(row.UserId, owner.id)
    assert.equal(row.AddressId, 1)
    assert.equal(row.quantity, ownerQuantity)
    assert.equal(row.isPickup, true)
    assert.ok(row.date !== undefined && row.date !== null)
    assert.equal(String(row.date).startsWith(pickupDate), true)
    assert.equal(mentionsQuantity(res.body, otherQuantity), false)
  })

  void it('does not answer HEAD for a recycling id without a session', async () => {
    const res = await request(app).head('/api/Recycles/' + ownerRecycleId)

    assert.equal(res.status, 401)
  })
})

async function registerCustomer (email: string) {
  const created = await request(app)
    .post('/api/Users')
    .set({ 'content-type': 'application/json' })
    .send({
      email,
      password: placeholderPassword,
      passwordRepeat: placeholderPassword
    })
  assert.equal(created.status, 201)
  const authentication = await login(app, { email, password: placeholderPassword })
  return { id: created.body.data.id as number, token: authentication.token as string }
}

async function fileRecycle (customer: { id: number, token: string }, quantity: number) {
  const res = await request(app)
    .post('/api/Recycles')
    .set(bearer(customer.token))
    .send({
      UserId: customer.id,
      AddressId: 1,
      quantity,
      isPickup: true,
      date: pickupDate
    })
  assert.equal(res.status, 201)
  assert.equal(typeof res.body.data.id, 'number')
  return res.body.data.id as number
}

function bearer (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

function arrayUrl (ids: number[]) {
  return '/api/Recycles/' + encodeURIComponent(JSON.stringify(ids))
}

function rowsOf (body: any): any[] {
  const data = body?.data
  if (Array.isArray(data)) {
    return data
  }
  if (data && typeof data === 'object' && typeof data.id === 'number') {
    return [data]
  }
  return []
}

function hasRecycleRow (body: any) {
  return rowsOf(body).some((row) => typeof row?.UserId === 'number' && typeof row?.quantity === 'number')
}

function mentionsQuantity (body: any, quantity: number) {
  return JSON.stringify(body).includes(String(quantity))
}

function rowForUser (body: any, userId: number) {
  return rowsOf(body).some((row) => row?.UserId === userId)
}

function singleRow (body: any) {
  const rows = rowsOf(body)
  assert.equal(rows.length, 1)
  return rows[0]
}
