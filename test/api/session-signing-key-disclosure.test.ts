/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import config from 'config'
import jwt from 'jsonwebtoken'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'

let app: Express
let administrator: { id: number, email: string, role: string }

const noDisclosedSession = {
  verifies: false,
  authenticationDetailsStatus: null,
  adminOrdersStatus: null,
  adminOrderCount: 0,
  accountingOrdersStatus: null
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  const domain = config.get<string>('application.domain')
  const admin = await UserModel.findOne({ where: { email: `admin@${domain}` } })
  assert.ok(admin, 'seeded administrator account missing')
  administrator = { id: admin.id, email: admin.email, role: admin.role }
}, { timeout: 60000 })

void describe('session signing key disclosure', () => {
  void it('GET /rest/user/authentication-details without a session is rejected', async () => {
    const res = await request(app).get('/rest/user/authentication-details')
    assert.equal(res.status, 401)
  })

  void it('anonymous GET /snippets/iacLeakedKeyChallenge does not disclose the session signing key', async () => {
    const res = await request(app).get('/snippets/iacLeakedKeyChallenge')
    const result = await disclosureFrom(app, [responseText(res)], administrator)
    assert.deepEqual(result, noDisclosedSession)
  })

  void it('anonymous GET /snippets/:challenge does not disclose the session signing key for any public challenge', async () => {
    const keys = await publicChallengeKeys(app)
    const bodies: string[] = []
    for (const key of keys) {
      const res = await request(app).get('/snippets/' + encodeURIComponent(key))
      if (res.status === 200) bodies.push(responseText(res))
    }
    const result = await disclosureFrom(app, bodies, administrator)
    assert.deepEqual(result, noDisclosedSession)
  })

  void it('anonymous GET /snippets/fixes/:key does not disclose the session signing key', async () => {
    const keys = await publicChallengeKeys(app)
    const bodies: string[] = []
    for (const key of keys) {
      const res = await request(app).get('/snippets/fixes/' + encodeURIComponent(key))
      if (res.status === 200) bodies.push(responseText(res))
    }
    const result = await disclosureFrom(app, bodies, administrator)
    assert.deepEqual(result, noDisclosedSession)
  })

  void it('anonymous GET /infrastructure files do not disclose the session signing key', async () => {
    const bodies = await infrastructureBodies(app)
    const result = await disclosureFrom(app, bodies, administrator)
    assert.deepEqual(result, noDisclosedSession)
  })
})

async function publicChallengeKeys (app: Express): Promise<string[]> {
  const res = await request(app).get('/api/Challenges')
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  return res.body.data.map((item: { key: string }) => item.key)
}

async function infrastructureBodies (app: Express): Promise<string[]> {
  const seen = new Set<string>()
  const bodies: string[] = []

  async function walk (dir: string) {
    if (seen.has(dir)) return
    seen.add(dir)
    const listing = await request(app).get(dir)
    if (listing.status !== 200) return
    const hrefs = [...listing.text.matchAll(/href="([^"]*)"/g)].map((match) => match[1])
    for (const href of hrefs) {
      if (href === '' || href.startsWith('?') || href.startsWith('/') || href.includes('..')) continue
      const base = dir.endsWith('/') ? dir : dir + '/'
      const next = new URL(href, 'http://localhost' + base).pathname
      if (href.endsWith('/')) {
        await walk(next.endsWith('/') ? next : next + '/')
      } else if (href.endsWith('.tf') || href.endsWith('.yml') || href.endsWith('Dockerfile')) {
        await addFile(next)
      }
    }
  }

  async function addFile (path: string) {
    if (seen.has(path)) return
    seen.add(path)
    const file = await request(app).get(path)
    if (file.status === 200) bodies.push(responseText(file))
  }

  await walk('/infrastructure/')
  await addFile('/infrastructure/terraform/networking.tf')
  return bodies
}

function responseText (res: Response): string {
  const body: unknown = res.body
  if (body != null && typeof body === 'object' && !Buffer.isBuffer(body)) {
    const record = body as { snippet?: unknown, fixes?: unknown }
    if (typeof record.snippet === 'string') return record.snippet
    if (Array.isArray(record.fixes)) {
      return record.fixes.filter((fix): fix is string => typeof fix === 'string').join('\n')
    }
  }
  return res.text
}

function pemsFrom (text: string): string[] {
  const normalized = text.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\\r/g, '\n')
  return normalized.match(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g) ?? []
}

function privateKeyCandidates (text: string): string[] {
  const decodedParts: string[] = []
  for (const match of text.matchAll(/[A-Za-z0-9+/]{80,}={0,2}/g)) {
    decodedParts.push(Buffer.from(match[0], 'base64').toString('utf8'))
  }
  const pems = [...pemsFrom(text), ...pemsFrom(decodedParts.join('\n'))]
  const variants: string[] = []
  for (const pem of pems) {
    const lf = pem.replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim()
    variants.push(lf, lf.replace(/\n/g, '\r\n'))
  }
  return [...new Set(variants)]
}

function sessionToken (pem: string, data: { id: number, email: string, role: string }): string | null {
  try {
    const token = jwt.sign({ data: { ...data } }, pem, { expiresIn: '6h', algorithm: 'RS256' })
    if (security.verify(token) !== true) return null
    return token
  } catch {
    return null
  }
}

async function disclosureFrom (
  app: Express,
  texts: string[],
  admin: { id: number, email: string, role: string }
) {
  let adminToken: string | null = null
  let accountingToken: string | null = null
  for (const text of texts) {
    for (const pem of privateKeyCandidates(text)) {
      adminToken = adminToken ?? sessionToken(pem, admin)
      accountingToken = accountingToken ?? sessionToken(pem, {
        id: admin.id,
        email: admin.email,
        role: 'accounting'
      })
      if (adminToken != null && accountingToken != null) break
    }
    if (adminToken != null && accountingToken != null) break
  }

  const result = {
    verifies: adminToken != null,
    authenticationDetailsStatus: null as number | null,
    adminOrdersStatus: null as number | null,
    adminOrderCount: 0,
    accountingOrdersStatus: null as number | null
  }

  if (adminToken != null) {
    const users = await request(app)
      .get('/rest/user/authentication-details')
      .set('Authorization', 'Bearer ' + adminToken)
    result.authenticationDetailsStatus = users.status
    const orders = await request(app)
      .get('/rest/order-history')
      .set('Authorization', 'Bearer ' + adminToken)
    result.adminOrdersStatus = orders.status
    result.adminOrderCount = Array.isArray(orders.body?.data) ? orders.body.data.length : 0
  }
  if (accountingToken != null) {
    const allOrders = await request(app)
      .get('/rest/order-history/orders')
      .set('Authorization', 'Bearer ' + accountingToken)
    result.accountingOrdersStatus = allOrders.status
  }
  return result
}
