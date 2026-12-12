/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { loadStaticUserData } from '../../data/staticData'
import { ordersCollection } from '../../data/mongodb'
import { QuantityModel } from '../../models/quantity'
import * as security from '../../lib/insecurity'
import { roles as uiRoles } from '../../frontend/src/app/roles'

let app: Express

const jsonHeader = { 'content-type': 'application/json' }
const placeholderPassword = 'placeholder-password'
const defaultProfileImage = '/assets/public/images/uploads/default.svg'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function register (email: string, role?: string) {
  const body: { email: string, password: string, role?: string } = {
    email,
    password: placeholderPassword
  }
  if (role !== undefined) {
    body.role = role
  }
  return await request(app)
    .post('/api/Users')
    .set(jsonHeader)
    .send(body)
}

async function loginRegistered (email: string) {
  return await login(app, { email, password: placeholderPassword })
}

function roleFromToken (token: string) {
  const decoded = security.decode(token) as { data?: { role?: string } } | string | null
  if (decoded == null || typeof decoded === 'string') {
    return undefined
  }
  return decoded.data?.role
}

function administrationScreenAllows (token: string) {
  const decoded = security.decode(token) as { data?: { role?: string } } | string | null
  if (decoded == null || typeof decoded === 'string') {
    return false
  }
  return Boolean(decoded.data && decoded.data.role === uiRoles.admin)
}

void describe('public registration ignores a client-chosen role', () => {
  void it('stores customer when the body asks for accounting', async () => {
    const res = await register('accounting-role@example.test', security.roles.accounting)

    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, security.roles.customer)
    assert.equal(res.body.data.password, undefined)
  })

  void it('stores customer and the default profile image when the body asks for admin', async () => {
    const res = await register('admin-role@example.test', security.roles.admin)

    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, security.roles.customer)
    assert.equal(res.body.data.profileImage, defaultProfileImage)
    assert.equal(res.body.data.password, undefined)
  })

  void it('stores customer when the body asks for deluxe', async () => {
    const res = await register('deluxe-role@example.test', security.roles.deluxe)

    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, security.roles.customer)
    assert.equal(res.body.data.password, undefined)
  })

  void it('stores customer when the body omits a role', async () => {
    const res = await register('omitted-role@example.test')

    assert.equal(res.status, 201)
    assert.equal(res.body.data.role, security.roles.customer)
  })
})

void describe('a self-registered account cannot use accounting order access', () => {
  void it('does not list every stored order', async () => {
    const email = 'accounting-orders@example.test'
    const registered = await register(email, security.roles.accounting)
    assert.equal(registered.status, 201)

    const { token } = await loginRegistered(email)
    const res = await request(app)
      .get('/rest/order-history/orders')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 403)
    assert.equal(res.body.error, 'Malicious activity detected')
    assert.equal(res.body.data, undefined)
    assert.equal(roleFromToken(token), security.roles.customer)
  })

  void it('does not change another order delivery status', async () => {
    const stored = await ordersCollection.find()
    const target = stored.find((order: { delivered?: boolean, _id?: string }) => order.delivered === false)
    assert.ok(target?._id)
    const deliveredBefore = target.delivered

    const email = 'accounting-delivery@example.test'
    const registered = await register(email, security.roles.accounting)
    assert.equal(registered.status, 201)
    const { token } = await loginRegistered(email)

    const res = await request(app)
      .put('/rest/order-history/' + target._id + '/delivery-status')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ deliveryStatus: false })

    const after = await ordersCollection.find({ _id: target._id })
    assert.equal(after.length, 1)
    assert.equal(after[0].delivered, deliveredBefore)
    assert.equal(res.status, 403)
    assert.equal(res.body.error, 'Malicious activity detected')
    assert.equal(roleFromToken(token), security.roles.customer)
  })

  void it('is rejected by the accounting check on a quantity update and leaves quantity unchanged', async () => {
    const before = await QuantityModel.findByPk(1)
    assert.ok(before)
    const quantityBefore = before.quantity

    const email = 'accounting-quantity@example.test'
    const registered = await register(email, security.roles.accounting)
    assert.equal(registered.status, 201)
    const { token } = await loginRegistered(email)

    const res = await request(app)
      .put('/api/Quantitys/1')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ quantity: quantityBefore + 17 })

    const after = await QuantityModel.findByPk(1)
    assert.equal(after?.quantity, quantityBefore)
    assert.equal(res.status, 403)
    assert.equal(res.body.error, 'Malicious activity detected')
    assert.equal(roleFromToken(token), security.roles.customer)
  })
})

void describe('a self-registered account cannot pass elevated screen guards', () => {
  void it('does not pass the administration screen guard after registering as admin', async () => {
    const email = 'admin-screen@example.test'
    const registered = await register(email, security.roles.admin)
    assert.equal(registered.status, 201)

    const { token } = await loginRegistered(email)
    assert.equal(administrationScreenAllows(token), false)
    assert.equal(roleFromToken(token), uiRoles.customer)
    assert.equal(registered.body.data.role, security.roles.customer)
  })

  void it('still offers deluxe membership after registering as deluxe', async () => {
    const email = 'deluxe-membership@example.test'
    const registered = await register(email, security.roles.deluxe)
    assert.equal(registered.status, 201)

    const { token } = await loginRegistered(email)
    const res = await request(app)
      .get('/rest/deluxe-membership')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })

    assert.equal(res.status, 200)
    assert.equal(res.body.data.membershipCost, 49)
    assert.equal(roleFromToken(token), security.roles.customer)
  })

  void it('still lets a seeded accounting user list orders and update delivery status', async () => {
    const users = await loadStaticUserData()
    const accountant = users.find((user) => user.key === 'accountant')
    assert.ok(accountant)
    const email = accountant.customDomain ? accountant.email : `${accountant.email}@${config.get<string>('application.domain')}`
    const { token } = await login(app, { email, password: accountant.password })

    const stored = await ordersCollection.find()
    const target = stored.find((order: { delivered?: boolean, _id?: string }) => order.delivered === true)
    assert.ok(target?._id)

    const listed = await request(app)
      .get('/rest/order-history/orders')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
    assert.equal(listed.status, 200)
    assert.ok(Array.isArray(listed.body.data))
    assert.ok(listed.body.data.length >= 2)
    assert.equal(typeof listed.body.data[0].email, 'string')
    assert.ok(listed.body.data[0].email.includes('*'))
    assert.ok(Array.isArray(listed.body.data[0].products))
    assert.ok(listed.body.data[0].products.length > 0)

    const updated = await request(app)
      .put('/rest/order-history/' + target._id + '/delivery-status')
      .set({ Authorization: 'Bearer ' + token, 'content-type': 'application/json' })
      .send({ deliveryStatus: target.delivered })
    assert.equal(updated.status, 200)

    const after = await ordersCollection.find({ _id: target._id })
    assert.equal(after[0].delivered, !target.delivered)
  })
})
