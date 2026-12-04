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
import { AddressModel } from '../../models/address'
import { RecycleModel } from '../../models/recycle'
import { UserModel } from '../../models/user'

let app: Express

const placeholderPassword = 'placeholder-password'

interface Customer {
  email: string
  id: number
  header: { Authorization: string, 'content-type': string }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function openCustomer (label: string): Promise<Customer> {
  const email = `${label}-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  await register(app, { email, password: placeholderPassword })
  const { token } = await login(app, { email, password: placeholderPassword })
  const user = await UserModel.findOne({ where: { email } })
  assert.ok(user)
  return {
    email,
    id: user.id,
    header: {
      Authorization: 'Bearer ' + token,
      'content-type': 'application/json'
    }
  }
}

async function saveAddress (customer: Customer, streetAddress: string) {
  const res = await request(app)
    .post('/api/Addresss')
    .set(customer.header)
    .send({
      fullName: 'Customer',
      mobileNum: 9800000000,
      zipCode: 'NX 101',
      streetAddress,
      city: 'NYC',
      state: 'NY',
      country: 'USA'
    })
  assert.equal(res.status, 201)
  const address = await AddressModel.findByPk(res.body.data.id)
  assert.ok(address)
  assert.equal(address.UserId, customer.id)
  assert.equal(address.streetAddress, streetAddress)
  return address
}

function assertOwnershipRejected (res: { status: number, body: any }) {
  assert.ok(
    res.status === 400 || res.status === 403,
    `expected the recycle create to be rejected, got ${res.status} ${JSON.stringify(res.body)}`
  )
  assert.notEqual(res.body?.status, 'success')
}

async function assertNoRecycleStored (
  beforeIds: number[],
  addressId: number,
  streetAddress: string,
  ownerId: number
) {
  const rows = await RecycleModel.findAll({ where: { AddressId: addressId } })
  const created = rows.filter((row) => !beforeIds.includes(row.id))
  const loaded = await AddressModel.findByPk(addressId)
  assert.equal(
    created.length,
    0,
    `recycle ${created.map((row) => row.id).join(',')} for user ${created.map((row) => row.UserId).join(',')} was stored against address ${addressId} (${loaded?.streetAddress}) owned by user ${loaded?.UserId}; expected no pickup at ${streetAddress} for user ${ownerId}`
  )
  assert.equal(loaded?.streetAddress, streetAddress)
  assert.equal(loaded?.UserId, ownerId)
  const total = await RecycleModel.findAll()
  const extras = total.filter((row) => !beforeIds.includes(row.id) && row.AddressId === addressId)
  assert.equal(extras.length, 0)
}

void describe('POST /api/Recycles address ownership', { concurrency: 1 }, () => {
  void it('rejects a pickup that submits another customer address id', async () => {
    const attacker = await openCustomer('attacker')
    const victim = await openCustomer('victim')
    const victimAddress = await saveAddress(victim, '42 Victim Lane')
    const before = await RecycleModel.findAll()
    const beforeIds = before.map((row) => row.id)

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: victimAddress.id
      })

    assertOwnershipRejected(res)
    await assertNoRecycleStored(beforeIds, victimAddress.id, '42 Victim Lane', victim.id)
    const after = await RecycleModel.count()
    assert.equal(after, before.length)
  })

  void it('rejects the same pickup when the foreign address id is a string', async () => {
    const attacker = await openCustomer('attacker-string')
    const victim = await openCustomer('victim-string')
    const victimAddress = await saveAddress(victim, '7 String Street')
    const before = await RecycleModel.findAll()
    const beforeIds = before.map((row) => row.id)

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: String(victimAddress.id)
      })

    assertOwnershipRejected(res)
    await assertNoRecycleStored(beforeIds, victimAddress.id, '7 String Street', victim.id)
    const after = await RecycleModel.count()
    assert.equal(after, before.length)
  })

  void it('rejects a recycle that omits the pickup flag but still submits a foreign address id', async () => {
    const attacker = await openCustomer('attacker-box')
    const victim = await openCustomer('victim-box')
    const victimAddress = await saveAddress(victim, '9 Box Road')
    const before = await RecycleModel.findAll()
    const beforeIds = before.map((row) => row.id)

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        date: '2017-05-31',
        AddressId: victimAddress.id
      })

    assertOwnershipRejected(res)
    await assertNoRecycleStored(beforeIds, victimAddress.id, '9 Box Road', victim.id)
    const after = await RecycleModel.count()
    assert.equal(after, before.length)
  })

  void it('rejects a recycle whose address id does not exist', async () => {
    const attacker = await openCustomer('attacker-missing')
    const missingId = 900000001
    const before = await RecycleModel.count()

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: missingId
      })

    assertOwnershipRejected(res)
    assert.equal(await RecycleModel.count({ where: { AddressId: missingId } }), 0)
    assert.equal(await RecycleModel.count(), before)
  })

  void it('stores a pickup only against the caller address that was submitted', async () => {
    const attacker = await openCustomer('owner')
    const other = await saveAddress(attacker, '1 Other Place')
    const chosen = await saveAddress(attacker, '2 Chosen Place')
    const before = await RecycleModel.count()

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: chosen.id
      })

    assert.equal(res.status, 201)
    assert.equal(Number(res.body.data.AddressId), chosen.id)
    assert.notEqual(Number(res.body.data.AddressId), other.id)
    const stored = await RecycleModel.findByPk(res.body.data.id)
    assert.ok(stored)
    assert.equal(stored.AddressId, chosen.id)
    assert.equal(stored.UserId, attacker.id)
    const loaded = await AddressModel.findByPk(stored.AddressId)
    assert.ok(loaded)
    assert.equal(loaded.UserId, attacker.id)
    assert.equal(loaded.streetAddress, '2 Chosen Place')
    assert.equal(await RecycleModel.count(), before + 1)
  })

  void it('stores a pickup when the caller address id is sent as a string', async () => {
    const attacker = await openCustomer('owner-string')
    const chosen = await saveAddress(attacker, '3 String Place')

    const res = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: String(chosen.id)
      })

    assert.equal(res.status, 201)
    const stored = await RecycleModel.findByPk(res.body.data.id)
    assert.ok(stored)
    assert.equal(stored.AddressId, chosen.id)
    const loaded = await AddressModel.findByPk(stored.AddressId)
    assert.equal(loaded?.UserId, attacker.id)
    assert.equal(loaded?.streetAddress, '3 String Place')
  })

  void it('does not retarget an existing recycle onto another customer address', async () => {
    const attacker = await openCustomer('attacker-put')
    const victim = await openCustomer('victim-put')
    const ownAddress = await saveAddress(attacker, '4 Own Place')
    const victimAddress = await saveAddress(victim, '5 Victim Place')
    const created = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: ownAddress.id
      })
    assert.equal(created.status, 201)
    const recycleId = created.body.data.id
    const before = await RecycleModel.count()

    const updated = await request(app)
      .put('/api/Recycles/' + recycleId)
      .set(attacker.header)
      .send({
        AddressId: victimAddress.id,
        quantity: 30
      })

    assert.equal(updated.status, 401)
    const stored = await RecycleModel.findByPk(recycleId)
    assert.ok(stored)
    assert.equal(stored.AddressId, ownAddress.id)
    const loaded = await AddressModel.findByPk(stored.AddressId)
    assert.equal(loaded?.streetAddress, '4 Own Place')
    assert.equal(loaded?.UserId, attacker.id)
    assert.equal(await RecycleModel.count({ where: { AddressId: victimAddress.id, id: recycleId } }), 0)
    assert.equal(await RecycleModel.count(), before)
  })

  void it('does not delete a recycle through the recycle API', async () => {
    const attacker = await openCustomer('attacker-delete')
    const ownAddress = await saveAddress(attacker, '6 Delete Place')
    const created = await request(app)
      .post('/api/Recycles')
      .set(attacker.header)
      .send({
        UserId: attacker.id,
        quantity: 20,
        isPickup: true,
        date: '2017-05-31',
        AddressId: ownAddress.id
      })
    assert.equal(created.status, 201)
    const recycleId = created.body.data.id

    const deleted = await request(app)
      .delete('/api/Recycles/' + recycleId)
      .set(attacker.header)

    assert.equal(deleted.status, 401)
    const stored = await RecycleModel.findByPk(recycleId)
    assert.ok(stored)
    assert.equal(stored.AddressId, ownAddress.id)
  })
})
