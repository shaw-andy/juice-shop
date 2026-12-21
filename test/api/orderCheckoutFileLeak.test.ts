/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { WalletModel } from '../../models/wallet'
import { QuantityModel } from '../../models/quantity'
import * as security from '../../lib/insecurity'
import * as db from '../../data/mongodb'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function orderPrefix (email: string) {
  return `order_${security.hash(email).slice(0, 4)}-`
}

function orderFiles (prefix: string) {
  return fs.readdirSync('ftp').filter((name) => name.startsWith(prefix))
}

function orderDescriptors (prefix: string) {
  const hits: string[] = []
  for (const fd of fs.readdirSync('/proc/self/fd')) {
    try {
      const target = fs.readlinkSync(`/proc/self/fd/${fd}`)
      if (target.includes(`ftp/${prefix}`)) hits.push(fd)
    } catch {
      // The descriptor can close between readdir and readlink.
    }
  }
  return hits
}

function nofileLimit () {
  const output = execFileSync('prlimit', ['-n', '-p', String(process.pid), '--noheadings', '--output', 'SOFT,HARD'], { encoding: 'utf8' })
  const [soft, hard] = output.trim().split(/\s+/).map((value) => Number(value))
  return { soft, hard }
}

function setNofileLimit (soft: number, hard: number) {
  execFileSync('prlimit', [`--nofile=${soft}:${hard}`, `--pid=${process.pid}`])
}

function closeOrderDescriptors (prefix: string) {
  for (const fd of orderDescriptors(prefix)) {
    try {
      fs.closeSync(Number(fd))
    } catch {
      // Already closed.
    }
  }
}

async function customerWithProduct () {
  const email = `checkout-fd-${Date.now()}-${Math.random().toString(16).slice(2)}@example.test`
  const password = 'example-password'
  const registered = await register(app, { email, password })
  const userId = registered.body.data.id as number
  const auth = await login(app, { email, password })
  const header = { Authorization: 'Bearer ' + auth.token, 'content-type': 'application/json' }
  const existing = await WalletModel.findOne({ where: { UserId: userId } })
  if (existing == null) {
    await WalletModel.create({ UserId: userId, balance: 0 })
  }
  const added = await request(app)
    .post('/api/BasketItems')
    .set(header)
    .send({ BasketId: auth.bid, ProductId: 1, quantity: 1 })
  assert.equal(added.status, 200)
  return { email, userId, basketId: auth.bid as number, header, prefix: orderPrefix(email) }
}

async function refusedCheckout (basketId: number, header: { Authorization: string, 'content-type': string }, body?: Record<string, unknown>) {
  const res = await request(app)
    .post(`/rest/basket/${basketId}/checkout`)
    .set(header)
    .send(body ?? { orderDetails: { paymentId: 'wallet' } })
  assert.equal(res.body?.orderConfirmation, undefined)
  return res
}

async function assertCheckoutLeavesNoFile (prefix: string, action: () => Promise<void>) {
  const before = new Set(orderFiles(prefix))
  const seen: string[] = []
  const watcher = fs.watch('ftp', (_event, name) => {
    if (typeof name === 'string' && name.startsWith(prefix)) seen.push(name)
  })
  await new Promise((resolve) => setImmediate(resolve))
  try {
    await action()
  } finally {
    await new Promise((resolve) => setImmediate(resolve))
    watcher.close()
  }
  const created = orderFiles(prefix).filter((name) => !before.has(name))
  assert.equal(created.length, 0)
  assert.equal(seen.length, 0)
  assert.equal(orderDescriptors(prefix).length, 0)
}

void describe('POST /rest/basket/:id/checkout file handling', () => {
  void it('does not leave a confirmation file open when a new customer wallet cannot pay', async () => {
    const customer = await customerWithProduct()
    await assertCheckoutLeavesNoFile(customer.prefix, async () => {
      await refusedCheckout(customer.basketId, customer.header)
      await refusedCheckout(customer.basketId, customer.header)
    })
  })

  void it('does not leave a confirmation file open when stock lookup fails', async (t) => {
    const customer = await customerWithProduct()
    t.mock.method(QuantityModel, 'findOne', () => {
      throw new Error('quantity unavailable')
    })
    await assertCheckoutLeavesNoFile(customer.prefix, async () => {
      await refusedCheckout(customer.basketId, customer.header, {})
    })
  })

  void it('does not leave a confirmation file open when the wallet update fails', async (t) => {
    const customer = await customerWithProduct()
    await WalletModel.update({ balance: 1000 }, { where: { UserId: customer.userId } })
    t.mock.method(WalletModel, 'increment', () => {
      throw new Error('wallet update failed')
    })
    await assertCheckoutLeavesNoFile(customer.prefix, async () => {
      await refusedCheckout(customer.basketId, customer.header)
    })
  })

  void it('does not leave a confirmation file open when the order insert fails', async (t) => {
    const customer = await customerWithProduct()
    t.mock.method(db.ordersCollection, 'insert', async () => {
      throw new Error('order insert failed')
    })
    await assertCheckoutLeavesNoFile(customer.prefix, async () => {
      await refusedCheckout(customer.basketId, customer.header, { orderDetails: { paymentId: 'card' } })
    })
  })

  void it('keeps the process able to open files after many refused wallet checkouts', async () => {
    const customer = await customerWithProduct()
    const original = nofileLimit()
    const baseline = fs.readdirSync('/proc/self/fd').length
    const room = 20
    setNofileLimit(baseline + room, original.hard)
    const probe = path.join(os.tmpdir(), `juice-shop-fd-probe-${process.pid}`)
    try {
      for (let attempt = 0; attempt < room + 10; attempt++) {
        const basket = await request(app).get(`/rest/basket/${customer.basketId}`).set(customer.header)
        const products = basket.body?.data?.Products
        if (!Array.isArray(products) || products.length === 0) {
          const added = await request(app)
            .post('/api/BasketItems')
            .set(customer.header)
            .send({ BasketId: customer.basketId, ProductId: 1, quantity: 1 })
          assert.equal(added.status, 200)
        }
        await refusedCheckout(customer.basketId, customer.header)
      }
      assert.equal(orderFiles(customer.prefix).length, 0)
      assert.equal(orderDescriptors(customer.prefix).length, 0)
      assert.doesNotThrow(() => {
        const fd = fs.openSync(probe, 'w')
        fs.closeSync(fd)
      })
    } finally {
      closeOrderDescriptors(customer.prefix)
      for (const name of orderFiles(customer.prefix)) {
        fs.rmSync(path.join('ftp', name), { force: true })
      }
      fs.rmSync(probe, { force: true })
      setNofileLimit(original.soft, original.hard)
    }
  })
})
