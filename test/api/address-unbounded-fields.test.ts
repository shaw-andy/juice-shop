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
let authHeader: { Authorization: string, 'content-type': string }

const oversizedLength = 8000

function oversized (mark: string) {
  return mark + 'x'.repeat(oversizedLength)
}

function validAddress (overrides: Record<string, string>) {
  return {
    fullName: 'Casey Customer',
    mobileNum: '9800000001',
    zipCode: '10001',
    streetAddress: '1 Test Street',
    city: 'Smallville',
    state: 'KS',
    country: 'US',
    ...overrides
  }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  const email = `address-limits-${Date.now()}@juice-sh.op`
  const password = 'placeholder-password'
  await register(app, { email, password })
  const { token } = await login(app, { email, password })
  authHeader = {
    Authorization: 'Bearer ' + token,
    'content-type': 'application/json'
  }
}, { timeout: 60000 })

void describe('saved address resource limits', () => {
  void it('does not store or return oversized address fields from a customer', async () => {
    const fullName = oversized('N')
    const city = oversized('C')
    const state = oversized('S')
    const country = oversized('Y')
    const formCountry = oversized('F')
    const needles = [fullName, city, state, country, formCountry]

    const creates = []
    for (let i = 0; i < 3; i++) {
      creates.push(await request(app)
        .post('/api/Addresss')
        .set(authHeader)
        .send(validAddress({
          fullName,
          mobileNum: '980000000' + (i + 1),
          zipCode: '1000' + (i + 1),
          streetAddress: (i + 1) + ' Test Street',
          city,
          state,
          country
        })))
    }

    const formRes = await request(app)
      .post('/api/Addresss')
      .set('Authorization', authHeader.Authorization)
      .type('form')
      .send(validAddress({
        fullName: 'Form Customer',
        mobileNum: '9800000004',
        zipCode: '10004',
        streetAddress: '4 Test Street',
        city: 'FormCity',
        state: 'FS',
        country: formCountry
      }))

    const created = await request(app)
      .post('/api/Addresss')
      .set(authHeader)
      .send(validAddress({
        mobileNum: '9800000005',
        zipCode: '10005',
        streetAddress: '5 Test Street'
      }))
    assert.equal(created.status, 201)
    const addressId = created.body.data.id

    const updated = await request(app)
      .put('/api/Addresss/' + addressId)
      .set(authHeader)
      .send({ fullName, city, state, country })

    const list = await request(app).get('/api/Addresss').set(authHeader)
    assert.equal(list.status, 200)
    const listed = JSON.stringify(list.body)
    for (const needle of needles) {
      assert.equal(listed.includes(needle), false)
    }

    const byId = await request(app).get('/api/Addresss/' + addressId).set(authHeader)
    const one = JSON.stringify(byId.body)
    for (const needle of [fullName, city, state, country]) {
      assert.equal(one.includes(needle), false)
    }

    for (const res of [...creates, formRes, updated]) {
      if (res.status < 400) {
        const echoed = JSON.stringify(res.body)
        for (const needle of needles) {
          assert.equal(echoed.includes(needle), false)
        }
      }
    }
  })
})
