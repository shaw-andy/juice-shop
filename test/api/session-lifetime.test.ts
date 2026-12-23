/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import config from 'config'
import * as security from '../../lib/insecurity'
import { loadStaticUserData } from '../../data/staticData'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'

const LOGIN_LIFETIME_MS = 6 * 60 * 60 * 1000
const INSIDE_LIFETIME_MS = 60 * 60 * 1000
const PAST_LIFETIME_MS = LOGIN_LIFETIME_MS + 60 * 1000

const OriginalDate = Date

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('login session lifetime', { concurrency: 1 }, () => {
  void it('keeps the customer basket available to a copied login token during the requested lifetime', async () => {
    const session = await customerLogin(app)

    const res = await atTime(session.issuedAtMs + INSIDE_LIFETIME_MS, async () => {
      return await getBasket(app, session.token, session.bid)
    })

    assert.equal(res.status, 200)
    assert.equal(res.body?.data?.id, session.bid)
  })

  void it('rejects a copied login token at the basket gate after the requested lifetime', async () => {
    const session = await customerLogin(app)

    const res = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getBasket(app, session.token, session.bid)
    })

    assert.equal(res.status, 401)
    assert.notEqual(res.body?.data?.id, session.bid)
  })

  void it('rejects order history and profile access from a copied login token after the requested lifetime while the live session is still cached', async () => {
    const session = await customerLogin(app)

    const orders = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getOrders(app, session.token)
    })
    const profile = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getProfile(app, session.token)
    })

    assert.notEqual(orders.status, 200)
    assert.notEqual(profile.status, 200)
    assert.equal(profile.text.includes(session.email), false)
    assert.equal(liveSessionPresent(session.token), false)
  })

  void it('reloads a still-valid copied login token after the live session map is cleared', async () => {
    const session = await customerLogin(app)
    forgetLiveSession(session.token)

    const basket = await atTime(session.issuedAtMs + INSIDE_LIFETIME_MS, async () => {
      return await getBasket(app, session.token, session.bid)
    })
    const orders = await atTime(session.issuedAtMs + INSIDE_LIFETIME_MS, async () => {
      return await getOrders(app, session.token)
    })
    const profile = await atTime(session.issuedAtMs + INSIDE_LIFETIME_MS, async () => {
      return await getProfile(app, session.token)
    })

    assert.equal(basket.status, 200)
    assert.equal(basket.body?.data?.id, session.bid)
    assert.equal(orders.status, 200)
    assert.equal(profile.status, 200)
    assert.equal(profile.text.includes(session.email), true)
    assert.equal(liveSessionPresent(session.token), true)
  })

  void it('does not restore basket, order, or profile access from a copied login token after the requested lifetime once the live session is gone', async () => {
    const session = await customerLogin(app)
    forgetLiveSession(session.token)

    const basket = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getBasket(app, session.token, session.bid)
    })
    const basketSessionRestored = liveSessionPresent(session.token)

    forgetLiveSession(session.token)
    const orders = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getOrders(app, session.token)
    })
    const ordersSessionRestored = liveSessionPresent(session.token)

    forgetLiveSession(session.token)
    const profile = await atTime(session.issuedAtMs + PAST_LIFETIME_MS, async () => {
      return await getProfile(app, session.token)
    })
    const profileSessionRestored = liveSessionPresent(session.token)
    assert.deepEqual({
      basketUnauthorized: basket.status === 401 && basket.body?.data?.id !== session.bid,
      basketSessionRestored,
      ordersAccepted: orders.status === 200,
      ordersSessionRestored,
      profileAccepted: profile.status === 200 || profile.text.includes(session.email),
      profileSessionRestored
    }, {
      basketUnauthorized: true,
      basketSessionRestored: false,
      ordersAccepted: false,
      ordersSessionRestored: false,
      profileAccepted: false,
      profileSessionRestored: false
    })
  })
})

async function customerLogin (app: Express) {
  const users = await loadStaticUserData()
  const customer = users.find((user) => user.key === 'jim')
  if (customer == null) {
    throw new Error('seeded customer jim is missing')
  }
  const email = customer.customDomain === true
    ? customer.email
    : `${customer.email}@${config.get<string>('application.domain')}`
  const authentication = await login(app, { email, password: customer.password })
  const token = authentication.token as string
  const payload = security.decode(token) as { iat?: number }
  if (typeof payload?.iat !== 'number') {
    throw new Error('login token is missing an issued-at time')
  }
  return { email, token, bid: authentication.bid as number, issuedAtMs: payload.iat * 1000 }
}

function forgetLiveSession (token: string) {
  const current = security.authenticatedUsers.get(token)
  delete security.authenticatedUsers.tokenMap[token]
  const id = current?.data?.id
  if (id != null) {
    delete security.authenticatedUsers.idMap[String(id)]
  }
}

function liveSessionPresent (token: string) {
  return security.authenticatedUsers.get(token) != null
}

function getBasket (app: Express, token: string, bid: number) {
  return request(app)
    .get(`/rest/basket/${bid}`)
    .set({ Authorization: `Bearer ${token}`, 'content-type': 'application/json' })
}

function getOrders (app: Express, token: string) {
  return request(app)
    .get('/rest/order-history')
    .set({ Authorization: `Bearer ${token}` })
}

function getProfile (app: Express, token: string) {
  return request(app)
    .get('/profile')
    .set('Cookie', `token=${token}`)
}

async function atTime<T> (epochMs: number, run: () => Promise<T>): Promise<T> {
  class ShiftedDate extends OriginalDate {
    constructor (...args: unknown[]) {
      if (args.length === 0) {
        super(epochMs)
      } else {
        super(...(args as ConstructorParameters<typeof OriginalDate>))
      }
    }

    static override now (): number {
      return epochMs
    }
  }
  ShiftedDate.parse = OriginalDate.parse
  ShiftedDate.UTC = OriginalDate.UTC
  globalThis.Date = ShiftedDate as DateConstructor
  try {
    return await run()
  } finally {
    globalThis.Date = OriginalDate
  }
}
