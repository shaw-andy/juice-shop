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
import { RecycleModel } from '../../models/recycle'

let app: Express

const PLACEHOLDER_PASSWORD = 'placeholder-password'
const jsonHeader = { 'content-type': 'application/json' }

interface Customer {
  id: number
  email: string
  token: string
  addressId: number
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function userIdsIn (value: unknown, found: number[] = []): number[] {
  if (Array.isArray(value)) {
    for (const item of value) userIdsIn(item, found)
    return found
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>
    if ('quantity' in record && 'UserId' in record && record.UserId != null && record.UserId !== '') {
      found.push(Number(record.UserId))
    }
    for (const nested of Object.values(record)) userIdsIn(nested, found)
  }
  return found
}

async function registerCustomer (email: string): Promise<Customer> {
  const created = await register(app, { email, password: PLACEHOLDER_PASSWORD })
  assert.equal(typeof created.body?.data?.id, 'number')
  const id = created.body.data.id as number
  const { token } = await login(app, { email, password: PLACEHOLDER_PASSWORD })
  assert.equal(typeof token, 'string')
  assert.ok(token.length > 0)

  const address = await request(app)
    .post('/api/Addresss')
    .set({ Authorization: 'Bearer ' + token, ...jsonHeader })
    .send({
      fullName: 'Recycle Customer',
      mobileNum: '9800000000',
      zipCode: 'NX 101',
      streetAddress: '1 Pickup Lane',
      city: 'NYC',
      state: 'NY',
      country: 'USA',
      UserId: id + 1000
    })
  assert.equal(address.status, 201)
  assert.equal(typeof address.body?.data?.id, 'number')
  assert.equal(Number(address.body.data.UserId), id)

  return { id, email, token, addressId: address.body.data.id as number }
}

async function storedRecycles (quantity: number) {
  return await RecycleModel.findAll({ where: { quantity } })
}

async function assertRequestIsNotAttributedToOtherCustomer (options: {
  caller: Customer
  otherCustomerId: number
  addressId: number
  quantity: number
  userId: number | string
}) {
  const { caller, otherCustomerId, addressId, quantity, userId } = options
  const created = await request(app)
    .post('/api/Recycles')
    .set({ Authorization: 'Bearer ' + caller.token, ...jsonHeader })
    .send({
      quantity,
      UserId: userId,
      AddressId: addressId,
      isPickup: true,
      date: '2031-04-02'
    })

  const stored = await storedRecycles(quantity)
  for (const row of stored) {
    assert.notEqual(Number(row.UserId), otherCustomerId)
    assert.equal(Number(row.UserId), caller.id)
    assert.equal(row.quantity, quantity)
    assert.equal(row.isPickup, true)

    const published = await request(app).get('/api/Recycles/' + row.id)
    if (published.status === 200) {
      const publishedUserIds = userIdsIn(published.body).filter((id) => Number.isFinite(id))
      assert.ok(publishedUserIds.length > 0)
      for (const publishedUserId of publishedUserIds) {
        assert.notEqual(publishedUserId, otherCustomerId)
        assert.equal(publishedUserId, caller.id)
      }
    }
  }

  if (created.status >= 200 && created.status < 300) {
    assert.equal(stored.length, 1)
    const createdUserIds = userIdsIn(created.body)
    assert.ok(createdUserIds.length > 0)
    for (const createdUserId of createdUserIds) {
      assert.notEqual(createdUserId, otherCustomerId)
      assert.equal(createdUserId, caller.id)
    }
  } else {
    assert.equal(stored.length, 0)
  }
}

void describe('recycling request ownership', () => {
  void it('stores a request under the signed-in customer when the body names that same customer', async () => {
    const caller = await registerCustomer('recycle-owner@example.com')
    const quantity = 641
    const created = await request(app)
      .post('/api/Recycles')
      .set({ Authorization: 'Bearer ' + caller.token, ...jsonHeader })
      .send({
        quantity,
        UserId: caller.id,
        AddressId: caller.addressId,
        isPickup: true,
        date: '2031-04-02'
      })

    assert.equal(created.status, 201)
    const stored = await storedRecycles(quantity)
    assert.equal(stored.length, 1)
    assert.equal(Number(stored[0].UserId), caller.id)

    const published = await request(app).get('/api/Recycles/' + stored[0].id)
    assert.equal(published.status, 200)
    const publishedUserIds = userIdsIn(published.body)
    assert.deepEqual(publishedUserIds, [caller.id])
  })

  void it('does not attribute a request to another customer when the body supplies that customer id', async () => {
    const caller = await registerCustomer('recycle-caller@example.com')
    const other = await registerCustomer('recycle-other@example.com')
    assert.notEqual(caller.id, other.id)

    await assertRequestIsNotAttributedToOtherCustomer({
      caller,
      otherCustomerId: other.id,
      addressId: caller.addressId,
      quantity: 642,
      userId: other.id
    })
  })

  void it('does not attribute a request to another customer when that customer id is sent as text', async () => {
    const caller = await registerCustomer('recycle-caller-text@example.com')
    const other = await registerCustomer('recycle-other-text@example.com')

    await assertRequestIsNotAttributedToOtherCustomer({
      caller,
      otherCustomerId: other.id,
      addressId: caller.addressId,
      quantity: 643,
      userId: String(other.id)
    })
  })

  void it('does not attribute a request to another customer when the address belongs to that customer', async () => {
    const caller = await registerCustomer('recycle-caller-address@example.com')
    const other = await registerCustomer('recycle-other-address@example.com')

    await assertRequestIsNotAttributedToOtherCustomer({
      caller,
      otherCustomerId: other.id,
      addressId: other.addressId,
      quantity: 644,
      userId: other.id
    })
  })

  void it('does not store a recycling request when the caller has no session', async () => {
    const other = await registerCustomer('recycle-anonymous-target@example.com')
    const quantity = 645
    const created = await request(app)
      .post('/api/Recycles')
      .set(jsonHeader)
      .send({
        quantity,
        UserId: other.id,
        AddressId: other.addressId,
        isPickup: true,
        date: '2031-04-02'
      })

    assert.ok(created.status >= 400)
    const stored = await storedRecycles(quantity)
    assert.equal(stored.length, 0)
  })

  void it('does not move an existing request to another customer', async () => {
    const caller = await registerCustomer('recycle-update-caller@example.com')
    const other = await registerCustomer('recycle-update-other@example.com')
    const quantity = 646
    const created = await request(app)
      .post('/api/Recycles')
      .set({ Authorization: 'Bearer ' + caller.token, ...jsonHeader })
      .send({
        quantity,
        UserId: caller.id,
        AddressId: caller.addressId,
        isPickup: true,
        date: '2031-04-02'
      })
    assert.equal(created.status, 201)
    const stored = await storedRecycles(quantity)
    assert.equal(stored.length, 1)
    const recycleId = stored[0].id

    const updated = await request(app)
      .put('/api/Recycles/' + recycleId)
      .set({ Authorization: 'Bearer ' + caller.token, ...jsonHeader })
      .send({
        quantity,
        UserId: other.id,
        AddressId: other.addressId,
        isPickup: true,
        date: '2031-05-01'
      })

    assert.ok(updated.status >= 400)
    const afterUpdate = await RecycleModel.findByPk(recycleId)
    assert.ok(afterUpdate)
    assert.equal(Number(afterUpdate.UserId), caller.id)
    assert.equal(afterUpdate.quantity, quantity)
    assert.equal(afterUpdate.AddressId, caller.addressId)

    const published = await request(app).get('/api/Recycles/' + recycleId)
    assert.equal(published.status, 200)
    assert.deepEqual(userIdsIn(published.body), [caller.id])
  })
})
