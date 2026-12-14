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
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'

let app: Express

const placeholderPassword = 'placeholder-password'
const customerEmail = 'customer-authz@example.test'

const sensitiveFields = ['email', 'role', 'deluxeToken', 'lastLoginIp'] as const

interface OwnAccount {
  id: number
  email: string
}

let customer: OwnAccount
let customerToken: string
let customerPasswordHash: string
let admin: { id: number, email: string, password: string, totpSecret: string }
let deluxe: { id: number, email: string, deluxeToken: string }
let accounting: OwnAccount
let accountingToken: string

function userRecords (body: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(body)) return body
  if (body == null || typeof body !== 'object') return []
  const data = (body as { data?: unknown }).data
  if (Array.isArray(data)) return data
  if (data != null && typeof data === 'object') return [data as Record<string, unknown>]
  return []
}

function disclosesAnotherAccount (body: unknown, own: OwnAccount): boolean {
  return userRecords(body).some(record => {
    if (record.id === own.id || record.email === own.email) return false
    return sensitiveFields.some(field => {
      const value = record[field]
      return value !== undefined && value !== null && value !== ''
    })
  })
}

function bodyContainsStoredSecret (body: unknown, secret: unknown): boolean {
  if (typeof secret !== 'string' || secret.length < 16) return false
  return JSON.stringify(body).includes(secret)
}

function bearer (token: string) {
  return { Authorization: `Bearer ${token}`, 'content-type': 'application/json' }
}

before(async () => {
  const result = await createTestApp()
  app = result.app

  const registered = await register(app, { email: customerEmail, password: placeholderPassword })
  customer = { id: registered.body.data.id, email: customerEmail }
  const authentication = await login(app, { email: customerEmail, password: placeholderPassword })
  customerToken = authentication.token
  const customerRow = await UserModel.findByPk(customer.id)
  assert.ok(customerRow)
  customerPasswordHash = customerRow.password

  const adminRow = await UserModel.findOne({ where: { role: security.roles.admin } })
  assert.ok(adminRow)
  admin = {
    id: adminRow.id,
    email: adminRow.email,
    password: adminRow.password,
    totpSecret: adminRow.totpSecret
  }

  const deluxeRow = await UserModel.findOne({ where: { role: security.roles.deluxe } })
  assert.ok(deluxeRow)
  assert.equal(deluxeRow.deluxeToken.length > 0, true)
  deluxe = { id: deluxeRow.id, email: deluxeRow.email, deluxeToken: deluxeRow.deluxeToken }

  const accountingRow = await UserModel.findOne({ where: { role: security.roles.accounting } })
  assert.ok(accountingRow)
  accounting = { id: accountingRow.id, email: accountingRow.email }
  accountingToken = security.authorize({
    data: { id: accountingRow.id, email: accountingRow.email, role: accountingRow.role }
  })
}, { timeout: 60000 })

void describe('user record authorization', () => {
  void it('a customer session cannot list other accounts', async () => {
    const res = await request(app).get('/api/Users').set(bearer(customerToken))
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.password), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.totpSecret), false)
    assert.equal(bodyContainsStoredSecret(res.body, deluxe.deluxeToken), false)
  })

  void it('a customer session cannot list other accounts with a role filter', async () => {
    const res = await request(app)
      .get('/api/Users')
      .query({ role: security.roles.admin })
      .set(bearer(customerToken))
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, deluxe.deluxeToken), false)
  })

  void it('a customer session cannot read the administrator record', async () => {
    const res = await request(app).get(`/api/Users/${admin.id}`).set(bearer(customerToken))
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.password), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.totpSecret), false)
    assert.equal(userRecords(res.body).some(record => record.email === admin.email), false)
  })

  void it('a customer session cannot read a deluxe membership record', async () => {
    const res = await request(app).get(`/api/Users/${deluxe.id}`).set(bearer(customerToken))
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, deluxe.deluxeToken), false)
    assert.equal(userRecords(res.body).some(record => record.email === deluxe.email), false)
  })

  void it('a customer session can read only their own record without secrets', async () => {
    const res = await request(app).get(`/api/Users/${customer.id}`).set(bearer(customerToken))
    assert.equal(res.status, 200)
    const records = userRecords(res.body)
    assert.equal(records.some(record => record.email === customer.email && record.id === customer.id), true)
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, customerPasswordHash), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.password), false)
  })

  void it('a customer session cannot read the authentication-details user list', async () => {
    const res = await request(app).get('/rest/user/authentication-details').set(bearer(customerToken))
    assert.equal(disclosesAnotherAccount(res.body, customer), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.password), false)
    assert.equal(bodyContainsStoredSecret(res.body, admin.totpSecret), false)
    assert.equal(bodyContainsStoredSecret(res.body, deluxe.deluxeToken), false)
  })

  void it('an accounting session cannot read other accounts', async () => {
    const list = await request(app).get('/api/Users').set(bearer(accountingToken))
    const record = await request(app).get(`/api/Users/${admin.id}`).set(bearer(accountingToken))
    const details = await request(app).get('/rest/user/authentication-details').set(bearer(accountingToken))
    assert.equal(disclosesAnotherAccount(list.body, accounting), false)
    assert.equal(userRecords(record.body).some(entry => entry.email === admin.email), false)
    assert.equal(disclosesAnotherAccount(details.body, accounting), false)
    assert.equal(bodyContainsStoredSecret(list.body, deluxe.deluxeToken), false)
    assert.equal(bodyContainsStoredSecret(details.body, deluxe.deluxeToken), false)
  })

  void it('an administrator session can read other accounts without stored secrets', async () => {
    const adminToken = security.authorize({
      data: { id: admin.id, email: admin.email, role: security.roles.admin }
    })
    const list = await request(app).get('/api/Users').set(bearer(adminToken))
    const record = await request(app).get(`/api/Users/${deluxe.id}`).set(bearer(adminToken))
    const details = await request(app).get('/rest/user/authentication-details').set(bearer(adminToken))

    assert.equal(list.status, 200)
    assert.equal(record.status, 200)
    assert.equal(details.status, 200)
    assert.equal(userRecords(list.body).some(entry => entry.email === customer.email), true)
    assert.equal(userRecords(list.body).some(entry => entry.email === admin.email), true)
    assert.equal(userRecords(record.body).some(entry => entry.email === deluxe.email), true)
    assert.equal(userRecords(details.body).some(entry => entry.email === customer.email), true)

    for (const body of [list.body, record.body, details.body]) {
      assert.equal(bodyContainsStoredSecret(body, admin.password), false)
      assert.equal(bodyContainsStoredSecret(body, admin.totpSecret), false)
    }
  })

  void it('an anonymous caller cannot read account records', async () => {
    const list = await request(app).get('/api/Users')
    const record = await request(app).get(`/api/Users/${admin.id}`)
    const details = await request(app).get('/rest/user/authentication-details')
    for (const res of [list, record, details]) {
      assert.equal(res.status === 200, false)
      assert.equal(disclosesAnotherAccount(res.body, customer), false)
    }
  })
})
