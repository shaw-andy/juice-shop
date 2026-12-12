/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import request from 'supertest'
import type { Express } from 'express'
import { QueryTypes, type Sequelize } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import * as security from '../../lib/insecurity'
import { SecurityAnswerModel } from '../../models/securityAnswer'

const json = { 'content-type': 'application/json' }
const ANSWER = 'placeholder-answer'
const ORIGINAL_PASSWORD = 'placeholder-original'
const REPLACEMENT_PASSWORD = 'placeholder-replaced'
const SEARCH_UNION = "')) UNION SELECT sa.UserId,u.email,'3','4',sa.answer,'6','7','8','9' FROM SecurityAnswers sa JOIN Users u ON u.id=sa.UserId--"

let app: Express
let sequelize: Sequelize
let sequence = 0

before(async () => {
  const result = await createTestApp()
  app = result.app
  sequelize = result.sequelize
}, { timeout: 60000 })

function nextEmail () {
  sequence += 1
  return `reset-answer-${sequence}@example.test`
}

function authHeader (token: string) {
  return { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
}

async function registerVictim (email: string) {
  const userRes = await request(app)
    .post('/api/Users')
    .set(json)
    .send({ email, password: ORIGINAL_PASSWORD, passwordRepeat: ORIGINAL_PASSWORD })
  assert.equal(userRes.status, 201)
  const userId = userRes.body.id ?? userRes.body.data?.id
  assert.equal(typeof userId, 'number')

  const answerRes = await request(app)
    .post('/api/SecurityAnswers')
    .set(json)
    .send({ UserId: userId, SecurityQuestionId: 1, answer: ANSWER })
  assert.equal(answerRes.status, 201)

  const row = await SecurityAnswerModel.findOne({ where: { UserId: userId } })
  assert.ok(row)
  return { userId: userId as number, stored: row.answer }
}

function sourceStringLiterals () {
  const roots = ['lib', 'models', 'routes', 'config', 'data', 'server.ts', 'app.ts']
  const files: string[] = []
  const walk = (entryPath: string) => {
    const stat = fs.statSync(entryPath)
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(entryPath)) {
        if (name === 'node_modules' || name === 'i18n') continue
        walk(path.join(entryPath, name))
      }
      return
    }
    if (/\.(ts|js|yml|yaml)$/.test(entryPath)) files.push(entryPath)
  }
  for (const root of roots) walk(root)

  const literals: string[] = []
  const pattern = /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\$])*`/g
  for (const file of files) {
    const text = fs.readFileSync(file, 'utf8')
    for (const match of text.matchAll(pattern)) {
      literals.push(match[0].slice(1, -1))
    }
  }
  return literals
}

function sha256Hmac (key: string, value: string) {
  return crypto.createHmac('sha256', key).update(value).digest('hex')
}

void describe('password-reset answer exposure', () => {
  void it('product search does not return stored security answers for a quote-breaking query', async () => {
    const email = nextEmail()
    const { stored } = await registerVictim(email)
    assert.ok(SEARCH_UNION.length <= 200)

    const search = await request(app)
      .get('/rest/products/search')
      .query({ q: SEARCH_UNION })

    assert.equal(search.status, 200)
    assert.equal(JSON.stringify(search.body).includes(stored), false)
  })

  void it('login does not return a stored security answer when the email field unions that table', async () => {
    const email = nextEmail()
    const { userId, stored } = await registerVictim(email)
    const columns = await sequelize.query<{ name: string }>('PRAGMA table_info(Users)', { type: QueryTypes.SELECT })
    const selected = columns.map((column) => {
      if (column.name === 'id') return String(userId)
      if (column.name === 'email') return 'sa.answer'
      if (column.name === 'role') return "'customer'"
      if (column.name === 'isActive') return '1'
      if (column.name === 'deletedAt') return 'NULL'
      if (column.name === 'createdAt' || column.name === 'updatedAt') return "datetime('now')"
      return "''"
    })
    const login = await request(app)
      .post('/rest/user/login')
      .set(json)
      .send({
        email: `' UNION SELECT ${selected.join(',')} FROM SecurityAnswers sa WHERE sa.UserId=${userId}--`,
        password: ORIGINAL_PASSWORD
      })

    const parts = [JSON.stringify(login.body), login.text]
    const token = login.body?.authentication?.token
    if (typeof token === 'string') {
      const payload = token.split('.')[1]
      if (payload) parts.push(Buffer.from(payload, 'base64url').toString('utf8'))
    }
    assert.equal(parts.join('\n').includes(stored), false)
  })

  void it('stored security answers are not a repository-keyed SHA-256 HMAC and differ per row', async () => {
    const first = await registerVictim(nextEmail())
    const second = await registerVictim(nextEmail())
    const matchesRepositoryLiteral = sourceStringLiterals().some((literal) => sha256Hmac(literal, ANSWER) === first.stored)
    const matchesExportedHmac = first.stored === security.hmac(ANSWER)
    const sameVerifier = first.stored === second.stored
    assert.deepEqual(
      {
        matchesRepositoryHmac: matchesRepositoryLiteral || matchesExportedHmac,
        sameVerifierForIdenticalAnswers: sameVerifier
      },
      { matchesRepositoryHmac: false, sameVerifierForIdenticalAnswers: false }
    )
  })

  void it('an anonymous client cannot reset a password from product search and then read cards or orders', async () => {
    const email = nextEmail()
    const { stored } = await registerVictim(email)
    const { token, bid } = await login(app, { email, password: ORIGINAL_PASSWORD })
    const header = authHeader(token)

    const card = await request(app).post('/api/Cards').set(header).send({
      fullName: 'Placeholder Customer',
      cardNum: 1234567887654321,
      expMonth: 1,
      expYear: 2085
    })
    assert.equal(card.status, 201)

    const item = await request(app).post('/api/BasketItems').set(header).send({
      BasketId: bid,
      ProductId: 1,
      quantity: 1
    })
    assert.equal(item.status, 200)

    const checkout = await request(app).post('/rest/basket/' + bid + '/checkout').set(header)
    assert.equal(checkout.status, 200)

    const search = await request(app).get('/rest/products/search').query({ q: SEARCH_UNION })
    const body = JSON.stringify(search.body)
    const storedAnswerLeaked = body.includes(stored)
    const verifierMatchesInRepoHmac = body.includes(security.hmac(ANSWER))

    let resetAccepted = false
    let takeoverLogin = false
    let cardsVisible = false
    let ordersVisible = false
    if (verifierMatchesInRepoHmac) {
      const reset = await request(app).post('/rest/user/reset-password').set(json).send({
        email,
        answer: ANSWER,
        new: REPLACEMENT_PASSWORD,
        repeat: REPLACEMENT_PASSWORD
      })
      resetAccepted = reset.status === 200
      const takeover = await request(app).post('/rest/user/login').set(json).send({
        email,
        password: REPLACEMENT_PASSWORD
      })
      takeoverLogin = takeover.status === 200
      const takeoverToken = takeover.body?.authentication?.token
      if (typeof takeoverToken === 'string') {
        const takeoverHeader = authHeader(takeoverToken)
        const cards = await request(app).get('/api/Cards').set(takeoverHeader)
        cardsVisible = JSON.stringify(cards.body).includes('************4321')
        const orders = await request(app).get('/rest/order-history').set(takeoverHeader)
        ordersVisible = Array.isArray(orders.body?.data) && orders.body.data.length > 0
      }
    }

    assert.deepEqual(
      {
        searchStatus: search.status,
        storedAnswerLeaked,
        verifierMatchesInRepoHmac,
        resetAccepted,
        takeoverLogin,
        cardsVisible,
        ordersVisible
      },
      {
        searchStatus: 200,
        storedAnswerLeaked: false,
        verifierMatchesInRepoHmac: false,
        resetAccepted: false,
        takeoverLogin: false,
        cardsVisible: false,
        ordersVisible: false
      }
    )
  })
})
