/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { challenges } from '../../data/datacache'
import { UserModel } from '../../models/user'

const PLACEHOLDER = 'placeholder-password'

function sleep (ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

type Capture = {
  enabled: boolean
  inflight: number
  sawProductQuery: boolean
  fullAccountReads: number
  loadedStoredPassword: boolean
  storedPassword: string
  accountCount: number
  onStart: ((sql: string) => void) | null
  onEnd: ((sql: string, rows: number) => void) | null
}

function isUsersQuery (sql: string) {
  return /from\s+`?users`?/i.test(sql) && !/pragma/i.test(sql)
}

function isFullAccountSelect (sql: string) {
  const text = sql.toLowerCase()
  return text.includes('from `users`') && text.includes('password') && !text.includes('email =')
}

function isLoginQuery (sql: string) {
  return /from\s+users\s+where\s+email\s*=/i.test(sql)
}

let app: Express
let sequelize: Sequelize
const capture: Capture = {
  enabled: false,
  inflight: 0,
  sawProductQuery: false,
  fullAccountReads: 0,
  loadedStoredPassword: false,
  storedPassword: '',
  accountCount: 0,
  onStart: null,
  onEnd: null
}

function resetCapture () {
  capture.sawProductQuery = false
  capture.fullAccountReads = 0
  capture.loadedStoredPassword = false
  capture.onStart = null
  capture.onEnd = null
}

async function settle () {
  const deadline = Date.now() + 30000
  let idleSince = 0
  while (Date.now() < deadline) {
    if (capture.inflight > 0) {
      idleSince = 0
    } else if (idleSince === 0) {
      idleSince = Date.now()
    } else if (Date.now() - idleSince >= 200) {
      return
    }
    await sleep(10)
  }
}

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
  const conn = await sequelize.connectionManager.getConnection({ type: 'write' })
  const originalAll = conn.all.bind(conn)
  conn.all = (sql: string, params?: any, cb?: any) => {
    if (typeof params === 'function') {
      cb = params
      params = []
    }
    const text = String(sql)
    const track = capture.enabled
    if (track) {
      capture.inflight++
      capture.onStart?.(text)
    }
    return originalAll(sql, params ?? [], (err: Error | null, rows?: unknown[]) => {
      if (track) {
        capture.inflight--
        const list = Array.isArray(rows) ? rows : []
        if (/from\s+`?products`?/i.test(text)) capture.sawProductQuery = true
        const hasPassword = list.some((row) => {
          return Boolean(row) && typeof row === 'object' && Object.prototype.hasOwnProperty.call(row, 'password')
        })
        if (isUsersQuery(text) && hasPassword && capture.accountCount > 0 && list.length >= capture.accountCount) {
          capture.fullAccountReads++
        }
        if (capture.storedPassword && list.some((row) => {
          return Boolean(row) && typeof row === 'object' && (row as { password?: string }).password === capture.storedPassword
        })) {
          capture.loadedStoredPassword = true
        }
        capture.onEnd?.(text, list.length)
      }
      cb(err, rows)
    })
  }
}, { timeout: 60000 })

void describe('product search account reads', () => {
  void it('does not load every account password while union SQL injection is unsolved', async () => {
    assert.equal(challenges.unionSqlInjectionChallenge.solved, false)

    const rawEmail = `  acct-${Date.now()}@example.test `
    const registered = await request(app)
      .post('/api/Users/')
      .set('content-type', 'application/json')
      .send({
        email: rawEmail,
        password: PLACEHOLDER,
        passwordRepeat: PLACEHOLDER,
        securityQuestion: null,
        securityAnswer: null
      })
    assert.equal(registered.status, 201)

    const stored = await UserModel.findOne({ where: { email: rawEmail.trim() } })
    assert.ok(stored)
    assert.notEqual(stored.password, PLACEHOLDER)
    capture.storedPassword = stored.password
    capture.accountCount = await UserModel.count()
    assert.ok(capture.accountCount > 1)

    for (const path of ['/rest/products/search?q=apple', '/rest/products/search']) {
      resetCapture()
      capture.enabled = true
      const res = await request(app).get(path)
      await settle()
      capture.enabled = false

      assert.equal(res.status, 200)
      assert.equal(capture.sawProductQuery, true)
      assert.equal(capture.fullAccountReads, 0)
      assert.equal(capture.loadedStoredPassword, false)
      assert.equal(JSON.stringify(res.body).includes(capture.storedPassword), false)
    }
  }, { timeout: 60000 })

  void it('does not hold the shared database so a customer login waits on a full account read', async () => {
    assert.equal(challenges.unionSqlInjectionChallenge.solved, false)

    const email = `acct-${Date.now()}@example.test`
    const registered = await request(app)
      .post('/api/Users/')
      .set('content-type', 'application/json')
      .send({
        email,
        password: PLACEHOLDER,
        passwordRepeat: PLACEHOLDER,
        securityQuestion: null,
        securityAnswer: null
      })
    assert.equal(registered.status, 201)

    const extra = 60000
    const now = new Date().toISOString()
    const chunk = 400
    for (let offset = 0; offset < extra; offset += chunk) {
      const values: string[] = []
      const end = Math.min(extra, offset + chunk)
      for (let n = offset; n < end; n++) {
        values.push(`('load${n}-${Date.now()}@example.test','x','customer','','0.0.0.0','/assets/public/images/uploads/default.svg','',1,'${now}','${now}')`)
      }
      await sequelize.query(
        `INSERT INTO Users (email, password, role, deluxeToken, lastLoginIp, profileImage, totpSecret, isActive, createdAt, updatedAt) VALUES ${values.join(',')}`
      )
    }

    capture.accountCount = await UserModel.count()
    assert.ok(capture.accountCount > extra)
    capture.storedPassword = ''
    resetCapture()

    let loginQueryOpen = false
    let blockedLogin = false
    let loginStarted = false
    let resolveLogin: (status: number) => void = () => {}
    const loginResult = new Promise<number>((resolve) => {
      resolveLogin = resolve
    })
    capture.onStart = (sql) => {
      if (isFullAccountSelect(sql) && !loginStarted) {
        loginStarted = true
        void request(app)
          .post('/rest/user/login')
          .set('content-type', 'application/json')
          .send({ email, password: PLACEHOLDER })
          .then((res) => {
            resolveLogin(res.status)
          }, () => {
            resolveLogin(0)
          })
      }
      if (isLoginQuery(sql)) loginQueryOpen = true
    }
    capture.onEnd = (sql) => {
      if (isFullAccountSelect(sql) && loginQueryOpen) blockedLogin = true
      if (isLoginQuery(sql)) loginQueryOpen = false
    }
    capture.enabled = true

    const search = await request(app).get('/rest/products/search?q=juice')
    await settle()
    capture.enabled = false

    if (!loginStarted) {
      const login = await request(app)
        .post('/rest/user/login')
        .set('content-type', 'application/json')
        .send({ email, password: PLACEHOLDER })
      resolveLogin(login.status)
    }
    const loginStatus = await loginResult

    assert.equal(search.status, 200)
    assert.equal(loginStatus, 200)
    assert.equal(capture.sawProductQuery, true)
    assert.equal(capture.fullAccountReads, 0)
    assert.equal(blockedLogin, false)
  }, { timeout: 120000 })
})
