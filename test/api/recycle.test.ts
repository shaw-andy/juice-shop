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
import { login, register } from './helpers/auth'

let app: Express
const authHeader = { Authorization: 'Bearer ' + security.authorize(), 'content-type': 'application/json' }
let customerHeader: Record<string, string>
let customerAddressId: number

before(async () => {
  const result = await createTestApp()
  app = result.app

  const credentials = { email: 'recycler@example.com', password: 'placeholder-password' }
  await register(app, credentials)
  const { token } = await login(app, credentials)
  customerHeader = { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
  const address = await request(app)
    .post('/api/Addresss')
    .set(customerHeader)
    .send({ fullName: 'Recycler', mobileNum: '9800000000', zipCode: 'NX 101', streetAddress: '1 Pickup Lane', city: 'NYC', state: 'NY', country: 'USA' })
  customerAddressId = address.body.data.id
}, { timeout: 60000 })

void describe('/api/Recycles', () => {
  void it('POST new recycle', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(customerHeader)
      .send({
        quantity: 200,
        AddressId: customerAddressId,
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 201)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(typeof res.body.data.id, 'number')
    assert.equal(typeof res.body.data.createdAt, 'string')
    assert.equal(typeof res.body.data.updatedAt, 'string')
  })

  void it('POST new recycle ignores a UserId in the request body', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(customerHeader)
      .send({
        quantity: 300,
        UserId: 1,
        AddressId: customerAddressId,
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 201)
    assert.notEqual(res.body.data.UserId, 1)
  })

  void it('POST new recycle with an address of another user is refused', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(customerHeader)
      .send({
        quantity: 400,
        AddressId: 1,
        isPickup: true,
        date: '2017-05-31'
      })
    assert.equal(res.status, 400)
  })

  void it('POST new recycle without a user session is refused', async () => {
    const res = await request(app)
      .post('/api/Recycles')
      .set(authHeader)
      .send({
        quantity: 500,
        isPickup: false
      })
    assert.equal(res.status, 401)
  })

  void it('Will prevent GET all recycles from this endpoint', async () => {
    const res = await request(app)
      .get('/api/Recycles')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    assert.equal(res.body.data.err, 'Sorry, this endpoint is not supported.')
  })

  void it('Will GET existing recycle from this endpoint', async () => {
    // First create a recycle so we can GET it
    await request(app)
      .post('/api/Recycles')
      .set(customerHeader)
      .send({
        quantity: 100,
        AddressId: customerAddressId,
        isPickup: false,
        date: '2017-06-01'
      })

    const res = await request(app)
      .get('/api/Recycles/1')
    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('application/json'))
    const items = res.body.data
    assert.ok(Array.isArray(items))
    for (const item of items) {
      assert.equal(typeof item.id, 'number')
      assert.equal(typeof item.UserId, 'number')
      assert.equal(typeof item.AddressId, 'number')
      assert.equal(typeof item.quantity, 'number')
      assert.equal(typeof item.isPickup, 'boolean')
      assert.ok(item.date !== undefined)
      assert.equal(typeof item.createdAt, 'string')
      assert.equal(typeof item.updatedAt, 'string')
    }
  })

  void it('PUT update existing recycle is forbidden', async () => {
    const res = await request(app)
      .put('/api/Recycles/1')
      .set(authHeader)
      .send({
        quantity: 100000
      })
    assert.equal(res.status, 401)
  })

  void it('DELETE existing recycle is forbidden', async () => {
    const res = await request(app)
      .delete('/api/Recycles/1')
      .set(authHeader)
    assert.equal(res.status, 401)
  })
})
