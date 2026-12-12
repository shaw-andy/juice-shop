/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { describe, it, before, mock } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as Prometheus from 'prom-client'
import * as security from '../../lib/insecurity'

// server.ts aborts the process when the frontend bundle is absent. That check is not
// on the /metrics path; keep the process alive so the route can be requested.
const exitProcess = process.exit.bind(process)
process.exit = ((code?: number) => {
  if (code !== undefined && code !== 0) {
    console.error(`ignored process.exit(${code}) from startup preconditions`)
    return undefined as never
  }
  return exitProcess(code)
}) as typeof process.exit

const capturedServers: http.Server[] = []
const OriginalServer = http.Server

function PatchedServer (this: http.Server, ...args: ConstructorParameters<typeof OriginalServer>) {
  const server = new OriginalServer(...args)
  capturedServers.push(server)
  return server
}

PatchedServer.prototype = OriginalServer.prototype
http.Server = PatchedServer as unknown as typeof http.Server

const shopTotalLine = /^(?!#).*(wallet_balance_total|users_registered(?:_total)?|orders_placed_total|user_social_interactions\{)/

let configuredApp: Express
let startupApp: Express
let challenges: { exposedMetricsChallenge: { solved: boolean } }
let UserModel: typeof import('../../models/user').UserModel

function disclosedShopTotals (body: string) {
  return body.split('\n').filter(line => shopTotalLine.test(line))
}

function sessionFor (user: { id: number, email: string, role: string }) {
  const authenticatedUser = {
    data: {
      id: user.id,
      email: user.email,
      role: user.role
    },
    bid: 1
  }
  const token = security.authorize(authenticatedUser as any)
  security.authenticatedUsers.put(token, authenticatedUser as any)
  return token
}

function assertShopTotalsHidden (res: request.Response, entry: string) {
  const disclosed = disclosedShopTotals(res.text ?? '')
  assert.deepEqual(
    disclosed,
    [],
    `${entry} published shop totals to a non-administrator (status ${res.status})`
  )
  assert.ok(
    res.status === 401 || res.status === 403,
    `${entry} must reject the caller before serving metrics, got ${res.status}`
  )
}

before(async () => {
  const { createTestApp } = await import('./helpers/setup')
  const metricsRoute = await import('../../routes/metrics')
  challenges = (await import('../../data/datacache')).challenges
  UserModel = (await import('../../models/user')).UserModel

  const result = await createTestApp()
  configuredApp = result.app

  const listener = capturedServers
    .flatMap(server => server.listeners('request'))
    .find(candidate => typeof (candidate as Express).handle === 'function') as Express | undefined
  assert.ok(listener, 'startup server must register the metrics route on the application listener')
  startupApp = listener

  const Metrics = metricsRoute.observeMetrics()
  metricsRoute.reRegisterMetrics()

  mock.timers.enable({ apis: ['setInterval'] })
  const loop = Metrics.updateLoop()
  mock.timers.tick(5000)
  clearInterval(loop)
  mock.timers.reset()

  const deadline = Date.now() + 15000
  let registryText = ''
  while (Date.now() < deadline) {
    registryText = await Prometheus.register.metrics()
    const lines = disclosedShopTotals(registryText)
    const hasWallet = lines.some(line => line.includes('wallet_balance_total'))
    const hasUsers = lines.some(line => line.includes('users_registered_total'))
    const hasRoles = lines.some(line => line.includes('users_registered{'))
    const hasOrders = lines.some(line => line.includes('orders_placed_total'))
    const hasReviews = lines.some(line => line.includes('type="review"'))
    const hasFeedback = lines.some(line => line.includes('type="feedback"'))
    const hasComplaints = lines.some(line => line.includes('type="complaint"'))
    if (hasWallet && hasUsers && hasRoles && hasOrders && hasReviews && hasFeedback && hasComplaints) break
    await new Promise<void>(resolve => setTimeout(resolve, 50))
  }

  const stored = disclosedShopTotals(registryText)
  assert.ok(stored.some(line => line.includes('wallet_balance_total')), 'update loop must store the wallet sum')
  assert.ok(stored.some(line => line.includes('users_registered_total')), 'update loop must store the user count')
  assert.ok(stored.some(line => line.includes('users_registered{')), 'update loop must store user counts by role')
  assert.ok(stored.some(line => line.includes('orders_placed_total')), 'update loop must store the order count')
  assert.ok(stored.some(line => line.includes('type="review"')), 'update loop must store the review count')
  assert.ok(stored.some(line => line.includes('type="feedback"')), 'update loop must store the feedback count')
  assert.ok(stored.some(line => line.includes('type="complaint"')), 'update loop must store the complaint count')
}, { timeout: 60000 })

void describe('public shop metrics', { concurrency: 1 }, () => {
  void it('anonymous GET /metrics on the configured application does not publish shop totals', async () => {
    challenges.exposedMetricsChallenge.solved = false

    const res = await request(configuredApp)
      .get('/metrics')
      .set('User-Agent', 'Mozilla/5.0 (compatible; browser)')

    assertShopTotalsHidden(res, 'configureApp GET /metrics')
    assert.equal(challenges.exposedMetricsChallenge.solved, false)
  })

  void it('anonymous GET /metrics on the startup application does not publish shop totals', async () => {
    challenges.exposedMetricsChallenge.solved = false

    const res = await request(startupApp)
      .get('/metrics')

    assertShopTotalsHidden(res, 'startup GET /metrics')
    assert.equal(challenges.exposedMetricsChallenge.solved, false)
  })

  void it('a customer session cannot read shop totals from either metrics registration', async () => {
    const customer = await UserModel.findOne({ where: { role: security.roles.customer } })
    assert.ok(customer)
    const token = sessionFor({ id: customer.id, email: customer.email, role: customer.role })

    for (const [entry, app] of [['configureApp', configuredApp], ['startup', startupApp]] as const) {
      challenges.exposedMetricsChallenge.solved = false
      const res = await request(app)
        .get('/metrics')
        .set('Authorization', `Bearer ${token}`)
        .set('User-Agent', 'Mozilla/5.0 (compatible; browser)')

      assertShopTotalsHidden(res, `${entry} GET /metrics as customer`)
      assert.equal(challenges.exposedMetricsChallenge.solved, false)
    }
  })

  void it('an administrator session can read the stored shop totals', async () => {
    const admin = await UserModel.findOne({ where: { role: security.roles.admin } })
    assert.ok(admin)
    const token = sessionFor({ id: admin.id, email: admin.email, role: admin.role })

    for (const app of [configuredApp, startupApp]) {
      const res = await request(app)
        .get('/metrics')
        .set('Authorization', `Bearer ${token}`)
        .set('User-Agent', 'Mozilla/5.0 (compatible; browser)')

      assert.equal(res.status, 200)
      const disclosed = disclosedShopTotals(res.text ?? '')
      assert.ok(disclosed.some(line => line.includes('wallet_balance_total')))
      assert.ok(disclosed.some(line => line.includes('users_registered_total')))
      assert.ok(disclosed.some(line => line.includes('users_registered{')))
      assert.ok(disclosed.some(line => line.includes('orders_placed_total')))
      assert.ok(disclosed.some(line => line.includes('type="review"')))
      assert.ok(disclosed.some(line => line.includes('type="feedback"')))
      assert.ok(disclosed.some(line => line.includes('type="complaint"')))
    }
  })
})
