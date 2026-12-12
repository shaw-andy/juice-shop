/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { register } from './helpers/auth'
import { challenges } from '../../data/datacache'
import * as utils from '../../lib/utils'
import * as security from '../../lib/insecurity'
import { saveLoginIp } from '../../routes/saveLoginIp'

const PLACEHOLDER_PASSWORD = 'placeholder-password'
const MARKUP = '<img src="x" onerror="window.__lastLoginMarker=1">'
const VALID_ADDRESS = /^(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+)$/

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function tokenPayload (token: string): { data?: { id?: number, lastLoginIp?: string } } {
  const decoded = security.decode(token)
  assert.ok(decoded, 'login response did not contain a decodable session')
  return typeof decoded === 'string' ? JSON.parse(decoded) : decoded
}

function assertValidatedAddress (value: unknown) {
  assert.equal(typeof value, 'string')
  assert.match(value, VALID_ADDRESS)
}

async function plantHeader (email: string, header: string | string[]) {
  await register(app, { email, password: PLACEHOLDER_PASSWORD })

  const planted = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email: email + "'--", password: 'not-a-password' })

  assert.equal(planted.status, 200)
  const attackerToken = planted.body.authentication.token as string
  const attacker = tokenPayload(attackerToken)

  if (Array.isArray(header)) {
    const body: { id?: number, lastLoginIp?: string } = {}
    const next = (error?: unknown) => {
      if (error) throw error
    }
    const res = {
      json (updated: { id?: number, lastLoginIp?: string, toJSON?: () => { id?: number, lastLoginIp?: string } }) {
        const plain = typeof updated?.toJSON === 'function' ? updated.toJSON() : updated
        body.id = plain.id
        body.lastLoginIp = plain.lastLoginIp
      },
      sendStatus () {}
    }
    await saveLoginIp()({
      headers: {
        authorization: 'Bearer ' + attackerToken,
        'true-client-ip': header
      },
      socket: { remoteAddress: '127.0.0.1' }
    } as any, res as any, next)
    return { attacker, attackerToken, saved: body }
  }

  const saved = await request(app)
    .get('/rest/saveLoginIp')
    .set({
      Authorization: 'Bearer ' + attackerToken,
      'True-Client-IP': header
    })

  assert.equal(saved.status, 200)
  return { attacker, attackerToken, saved: saved.body as { id?: number, lastLoginIp?: string } }
}

async function victimAddress (email: string) {
  const victim = await request(app)
    .post('/rest/user/login')
    .set({ 'content-type': 'application/json' })
    .send({ email, password: PLACEHOLDER_PASSWORD })

  assert.equal(victim.status, 200)
  return tokenPayload(victim.body.authentication.token as string)
}

void describe('stored login address', () => {
  void it('keeps header markup out of the account and the next login session', async () => {
    assert.equal(utils.isChallengeEnabled(challenges.httpHeaderXssChallenge), true)

    const email = 'last-login-header@example.test'
    const { attacker, saved } = await plantHeader(email, MARKUP)
    const victim = await victimAddress(email)

    assert.equal(saved.id, attacker.data?.id)
    assert.equal(victim.data?.id, attacker.data?.id)
    assertValidatedAddress(victim.data?.lastLoginIp)
    assertValidatedAddress(saved.lastLoginIp)
  })

  void it('keeps markup out when the header is supplied more than once', async () => {
    const email = 'last-login-repeated-header@example.test'
    await register(app, { email, password: PLACEHOLDER_PASSWORD })
    const planted = await request(app)
      .post('/rest/user/login')
      .set({ 'content-type': 'application/json' })
      .send({ email: email + "'--", password: 'not-a-password' })
    assert.equal(planted.status, 200)
    const attackerToken = planted.body.authentication.token as string

    const server = http.createServer(app)
    await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', () => { resolve() }) })
    const address = server.address()
    assert.ok(address && typeof address === 'object')

    try {
      const status = await new Promise<number>((resolve, reject) => {
        const req = http.request({
          host: '127.0.0.1',
          port: address.port,
          path: '/rest/saveLoginIp',
          method: 'GET',
          headers: {
            Authorization: 'Bearer ' + attackerToken,
            'True-Client-IP': [MARKUP, '203.0.113.9']
          }
        }, (res) => {
          res.resume()
          res.on('end', () => { resolve(res.statusCode ?? 0) })
        })
        req.on('error', reject)
        req.end()
      })
      assert.equal(status, 200)
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => { error ? reject(error) : resolve() })
      })
    }

    const victim = await victimAddress(email)
    assert.equal(victim.data?.id, tokenPayload(attackerToken).data?.id)
    assertValidatedAddress(victim.data?.lastLoginIp)
  })

  void it('keeps a list of header values from storing markup on the authorized account', async () => {
    const email = 'last-login-header-list@example.test'
    const { attacker, saved } = await plantHeader(email, [MARKUP, '203.0.113.8'])
    const victim = await victimAddress(email)

    assert.equal(saved.id, attacker.data?.id)
    assert.equal(victim.data?.id, attacker.data?.id)
    assertValidatedAddress(victim.data?.lastLoginIp)
    assertValidatedAddress(saved.lastLoginIp)
  })

  void it('does not accept markup as the login address of a newly registered account', async () => {
    const email = 'last-login-register@example.test'
    const created = await request(app)
      .post('/api/Users/')
      .set({ 'content-type': 'application/json' })
      .send({
        email,
        password: PLACEHOLDER_PASSWORD,
        passwordRepeat: PLACEHOLDER_PASSWORD,
        lastLoginIp: MARKUP
      })

    assert.equal(created.status, 201)
    const victim = await victimAddress(email)
    assertValidatedAddress(victim.data?.lastLoginIp)
  })
})
