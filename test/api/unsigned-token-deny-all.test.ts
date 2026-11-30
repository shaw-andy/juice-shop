/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import * as security from '../../lib/insecurity'
import { UserModel } from '../../models/user'
import { CardModel } from '../../models/card'
import { HintModel } from '../../models/hint'
import { ProductModel } from '../../models/product'
import { RecycleModel } from '../../models/recycle'
import { QuantityModel } from '../../models/quantity'
import { FeedbackModel } from '../../models/feedback'
import { ComplaintModel } from '../../models/complaint'
import { ChallengeModel } from '../../models/challenge'
import { SecurityAnswerModel } from '../../models/securityAnswer'
import { PrivacyRequestModel } from '../../models/privacyRequests'
import { SecurityQuestionModel } from '../../models/securityQuestion'

let app: Express

const attackerAnswer = 'attacker-chosen-answer'
const replacementPassword = 'replacement-password'

type Method = 'get' | 'post' | 'put' | 'delete'

function unsignedAuthorization () {
  const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
  const payload = Buffer.from(JSON.stringify({ status: 'unsigned' })).toString('base64url')
  return {
    Authorization: `Bearer ${header}.${payload}.`,
    'content-type': 'application/json'
  }
}

function signedAuthorization () {
  return {
    Authorization: 'Bearer ' + security.authorize(),
    'content-type': 'application/json'
  }
}

async function snapshot (model: { findAll: (options: object) => Promise<Array<{ get: (options: { plain: true }) => Record<string, unknown> }>> }, fields: string[]) {
  const rows = await model.findAll({
    attributes: ['id', 'updatedAt', ...fields],
    order: [['id', 'ASC']],
    paranoid: false
  })
  return JSON.stringify(rows.map((row) => {
    const value = row.get({ plain: true })
    const picked: Record<string, unknown> = { id: value.id, updatedAt: value.updatedAt }
    for (const field of fields) picked[field] = value[field]
    return picked
  }))
}

async function call (method: Method, path: string, headers: Record<string, string>, body?: Record<string, unknown>) {
  const req = request(app)[method](path).set(headers)
  if (body !== undefined) return await req.send(body)
  return await req
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('unsigned tokens on routes closed with denyAll', { concurrency: 1 }, () => {
  void it('GET /api/SecurityAnswers does not return stored answers', async () => {
    const stored = await SecurityAnswerModel.findAll()
    assert.ok(stored.length > 0)
    const res = await call('get', '/api/SecurityAnswers', unsignedAuthorization())
    const body = JSON.stringify(res.body)
    for (const row of stored) {
      assert.ok(!body.includes(row.answer), 'security answer list included a stored answer')
    }
    assert.equal(res.status, 401)
  })

  void it('PUT /api/SecurityAnswers/:id does not replace an answer or reset the password', async () => {
    const answers = await SecurityAnswerModel.findAll()
    let answer = answers[0]
    let user = answer ? await UserModel.findByPk(answer.UserId) : null
    for (const row of answers) {
      const owner = await UserModel.findByPk(row.UserId)
      if (owner && !owner.totpSecret) {
        answer = row
        user = owner
        break
      }
    }
    assert.ok(answer)
    assert.ok(user)

    const answerBefore = answer.answer
    const passwordBefore = user.password
    const res = await call('put', `/api/SecurityAnswers/${answer.id}`, unsignedAuthorization(), {
      answer: attackerAnswer
    })
    const reset = await call('post', '/rest/user/reset-password', { 'content-type': 'application/json' }, {
      email: user.email,
      answer: attackerAnswer,
      new: replacementPassword,
      repeat: replacementPassword
    })
    const login = await call('post', '/rest/user/login', { 'content-type': 'application/json' }, {
      email: user.email,
      password: replacementPassword
    })

    await answer.reload()
    await user.reload()
    assert.ok(answer.answer === answerBefore, 'security answer row was replaced')
    assert.ok(answer.answer !== security.hmac(attackerAnswer), 'security answer stored the attacker-chosen value')
    assert.ok(user.password === passwordBefore, 'password hash changed after the reset request')
    assert.equal(login.status, 401)
    assert.equal(reset.status, 401)
    assert.equal(res.status, 401)
  })

  void it('PUT /api/Cards/:id does not return or change the saved card', async () => {
    const card = await CardModel.findOne({ order: [['id', 'ASC']] })
    assert.ok(card)
    const nameBefore = card.fullName
    const storedNumber = String(card.cardNum)
    const res = await call('put', `/api/Cards/${card.id}`, unsignedAuthorization(), {
      fullName: 'Unsigned Token'
    })
    await card.reload()
    assert.ok(!JSON.stringify(res.body).includes(storedNumber), 'card update response included the stored card number')
    assert.equal(card.fullName, nameBefore)
    assert.equal(String(card.cardNum), storedNumber)
    assert.equal(res.status, 401)
  })

  void it('DELETE /api/Products/:id leaves the catalog product in place', async () => {
    const product = await ProductModel.create({
      name: 'Fixture Juice',
      description: 'fixture',
      price: 1.23,
      deluxePrice: 2.34,
      image: 'fixture.jpg'
    })
    const res = await call('delete', `/api/Products/${product.id}`, unsignedAuthorization())
    const stillThere = await ProductModel.findByPk(product.id)
    const listed = await call('get', `/api/Products/${product.id}`, { 'content-type': 'application/json' })
    assert.ok(stillThere, 'catalog product was deleted')
    assert.equal(stillThere.name, product.name)
    assert.equal(listed.status, 200)
    assert.equal(res.status, 401)
  })

  void it('PUT and DELETE /api/Users/:id do not modify an account created for this check', async () => {
    const created = await request(app)
      .post('/api/Users')
      .set({ 'content-type': 'application/json' })
      .send({ email: 'unsigned-deny-target@example.test', password: 'placeholder-password' })
    assert.equal(created.status, 201)
    const id = created.body.data?.id ?? created.body.id
    const user = await UserModel.findByPk(id)
    assert.ok(user)
    const emailBefore = user.email
    const passwordBefore = user.password

    const put = await call('put', `/api/Users/${id}`, unsignedAuthorization(), {
      email: 'replaced-by-unsigned-token@example.test'
    })
    await user.reload()
    const del = await call('delete', `/api/Users/${id}`, unsignedAuthorization())
    const afterDelete = await UserModel.findByPk(id, { paranoid: false })

    assert.equal(put.status, 401)
    assert.equal(user.email, emailBefore)
    assert.ok(user.password === passwordBefore, 'user password hash changed')
    assert.equal(del.status, 401)
    assert.ok(afterDelete, 'user row was deleted')
    assert.equal(afterDelete.deletedAt, null)
  })

  const closed: Array<{ name: string, method: Method, path: () => Promise<string>, body?: Record<string, unknown>, unchanged: () => Promise<string> }> = [
    {
      name: 'POST /api/Challenges',
      method: 'post',
      path: async () => '/api/Challenges',
      body: { name: 'unauthorized', description: 'unauthorized', difficulty: 1, key: 'restfulXssChallenge', category: 'unauthorized' },
      unchanged: async () => await snapshot(ChallengeModel, ['name', 'key'])
    },
    {
      name: 'GET /api/Challenges/:id',
      method: 'get',
      path: async () => '/api/Challenges/' + (await ChallengeModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(ChallengeModel, ['name', 'key'])
    },
    {
      name: 'PUT /api/Challenges/:id',
      method: 'put',
      path: async () => '/api/Challenges/' + (await ChallengeModel.create({
        name: 'fixture challenge',
        description: 'fixture',
        difficulty: 1,
        key: 'restfulXssChallenge',
        category: 'fixture',
        tags: 'fixture',
        solved: false,
        hasCodingChallenge: false
      })).id,
      body: { name: 'Unsigned Token' },
      unchanged: async () => await snapshot(ChallengeModel, ['name', 'key'])
    },
    {
      name: 'DELETE /api/Challenges/:id',
      method: 'delete',
      path: async () => '/api/Challenges/' + (await ChallengeModel.create({
        name: 'fixture challenge',
        description: 'fixture',
        difficulty: 1,
        key: 'restfulXssChallenge',
        category: 'fixture',
        tags: 'fixture',
        solved: false,
        hasCodingChallenge: false
      })).id,
      unchanged: async () => await snapshot(ChallengeModel, ['name', 'key'])
    },
    {
      name: 'POST /api/Hints',
      method: 'post',
      path: async () => '/api/Hints',
      body: { ChallengeId: 1, text: 'unsigned token hint', order: 1 },
      unchanged: async () => await snapshot(HintModel, ['text'])
    },
    {
      name: 'GET /api/Hints/:id',
      method: 'get',
      path: async () => '/api/Hints/' + (await HintModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(HintModel, ['text'])
    },
    {
      name: 'DELETE /api/Hints/:id',
      method: 'delete',
      path: async () => '/api/Hints/' + (await HintModel.create({ ChallengeId: 1, text: 'fixture hint', order: 1, unlocked: false })).id,
      unchanged: async () => await snapshot(HintModel, ['text'])
    },
    {
      name: 'GET /api/Complaints/:id',
      method: 'get',
      path: async () => '/api/Complaints/' + (await ComplaintModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(ComplaintModel, ['message'])
    },
    {
      name: 'PUT /api/Complaints/:id',
      method: 'put',
      path: async () => '/api/Complaints/' + (await ComplaintModel.create({ UserId: 1, message: 'fixture complaint' })).id,
      body: { message: 'unsigned token complaint' },
      unchanged: async () => await snapshot(ComplaintModel, ['message'])
    },
    {
      name: 'DELETE /api/Complaints/:id',
      method: 'delete',
      path: async () => '/api/Complaints/' + (await ComplaintModel.create({ UserId: 1, message: 'fixture complaint' })).id,
      unchanged: async () => await snapshot(ComplaintModel, ['message'])
    },
    {
      name: 'PUT /api/Recycles/:id',
      method: 'put',
      path: async () => '/api/Recycles/' + (await RecycleModel.findOne({ order: [['id', 'ASC']] }))?.id,
      body: { quantity: 9 },
      unchanged: async () => await snapshot(RecycleModel, ['quantity'])
    },
    {
      name: 'DELETE /api/Recycles/:id',
      method: 'delete',
      path: async () => {
        const existing = await RecycleModel.findOne({ order: [['id', 'ASC']] })
        assert.ok(existing)
        const created = await RecycleModel.create({
          UserId: existing.UserId,
          AddressId: existing.AddressId,
          quantity: 1,
          isPickup: false,
          date: existing.date
        })
        return '/api/Recycles/' + created.id
      },
      unchanged: async () => await snapshot(RecycleModel, ['quantity'])
    },
    {
      name: 'POST /api/SecurityQuestions',
      method: 'post',
      path: async () => '/api/SecurityQuestions',
      body: { question: 'unauthorized question' },
      unchanged: async () => await snapshot(SecurityQuestionModel, ['question'])
    },
    {
      name: 'GET /api/SecurityQuestions/:id',
      method: 'get',
      path: async () => '/api/SecurityQuestions/' + (await SecurityQuestionModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(SecurityQuestionModel, ['question'])
    },
    {
      name: 'PUT /api/SecurityQuestions/:id',
      method: 'put',
      path: async () => '/api/SecurityQuestions/' + (await SecurityQuestionModel.create({ question: 'fixture question' })).id,
      body: { question: 'unsigned token question' },
      unchanged: async () => await snapshot(SecurityQuestionModel, ['question'])
    },
    {
      name: 'DELETE /api/SecurityQuestions/:id',
      method: 'delete',
      path: async () => '/api/SecurityQuestions/' + (await SecurityQuestionModel.create({ question: 'fixture question' })).id,
      unchanged: async () => await snapshot(SecurityQuestionModel, ['question'])
    },
    {
      name: 'GET /api/SecurityAnswers/:id',
      method: 'get',
      path: async () => '/api/SecurityAnswers/' + (await SecurityAnswerModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(SecurityAnswerModel, [])
    },
    {
      name: 'DELETE /api/SecurityAnswers/:id',
      method: 'delete',
      path: async () => {
        const existing = await SecurityAnswerModel.findOne({ order: [['id', 'DESC']] })
        assert.ok(existing)
        return '/api/SecurityAnswers/' + existing.id
      },
      unchanged: async () => await snapshot(SecurityAnswerModel, [])
    },
    {
      name: 'POST /api/Quantitys',
      method: 'post',
      path: async () => '/api/Quantitys',
      body: { ProductId: 1, quantity: 7, limitPerUser: 1 },
      unchanged: async () => await snapshot(QuantityModel, ['quantity', 'ProductId'])
    },
    {
      name: 'DELETE /api/Quantitys/:id',
      method: 'delete',
      path: async () => '/api/Quantitys/' + (await QuantityModel.findOne({ order: [['id', 'ASC']] }))?.id,
      unchanged: async () => await snapshot(QuantityModel, ['quantity', 'ProductId'])
    },
    {
      name: 'PUT /api/Feedbacks/:id',
      method: 'put',
      path: async () => '/api/Feedbacks/' + (await FeedbackModel.findOne({ order: [['id', 'ASC']] }))?.id,
      body: { comment: 'unsigned token feedback', rating: 1 },
      unchanged: async () => await snapshot(FeedbackModel, ['comment', 'rating'])
    },
    {
      name: 'GET /api/PrivacyRequests',
      method: 'get',
      path: async () => '/api/PrivacyRequests',
      unchanged: async () => await snapshot(PrivacyRequestModel, ['UserId', 'deletionRequested'])
    },
    {
      name: 'GET /api/PrivacyRequests/:id',
      method: 'get',
      path: async () => '/api/PrivacyRequests/' + (await PrivacyRequestModel.create({ UserId: 1, deletionRequested: false })).id,
      unchanged: async () => await snapshot(PrivacyRequestModel, ['UserId', 'deletionRequested'])
    },
    {
      name: 'PUT /api/PrivacyRequests/:id',
      method: 'put',
      path: async () => '/api/PrivacyRequests/' + (await PrivacyRequestModel.create({ UserId: 1, deletionRequested: false })).id,
      body: { deletionRequested: true },
      unchanged: async () => await snapshot(PrivacyRequestModel, ['UserId', 'deletionRequested'])
    },
    {
      name: 'DELETE /api/PrivacyRequests/:id',
      method: 'delete',
      path: async () => '/api/PrivacyRequests/' + (await PrivacyRequestModel.create({ UserId: 1, deletionRequested: false })).id,
      unchanged: async () => await snapshot(PrivacyRequestModel, ['UserId', 'deletionRequested'])
    }
  ]

  const useRouteModels = {
    Challenges: { model: ChallengeModel, fields: ['name'] },
    Complaints: { model: ComplaintModel, fields: ['message'] },
    SecurityQuestions: { model: SecurityQuestionModel, fields: ['question'] },
    SecurityAnswers: { model: SecurityAnswerModel, fields: [] as string[] },
    PrivacyRequests: { model: PrivacyRequestModel, fields: ['deletionRequested'] }
  }
  for (const resource of Object.keys(useRouteModels) as Array<keyof typeof useRouteModels>) {
    for (const method of ['post', 'patch'] as Method[]) {
      const spec = useRouteModels[resource]
      closed.push({
        name: `${method.toUpperCase()} /api/${resource}/:id`,
        method,
        path: async () => `/api/${resource}/1`,
        body: { name: 'unsigned', message: 'unsigned', question: 'unsigned', answer: attackerAnswer, deletionRequested: true },
        unchanged: async () => await snapshot(spec.model, spec.fields)
      })
    }
  }

  for (const operation of closed) {
    void it(`${operation.name} rejects an unsigned token without changing stored rows`, async () => {
      const path = await operation.path()
      const before = await operation.unchanged()
      const res = await call(operation.method, path, unsignedAuthorization(), operation.body)
      const after = await operation.unchanged()
      assert.ok(before === after, `${operation.name} changed stored rows`)
      assert.equal(res.status, 401)
    })
  }

  void it('a signed shop session is rejected on the same closed routes', async () => {
    const header = signedAuthorization()
    const checks: Array<{ method: Method, path: string }> = [
      { method: 'get', path: '/api/SecurityAnswers' },
      { method: 'put', path: '/api/SecurityAnswers/1' },
      { method: 'put', path: '/api/Cards/1' },
      { method: 'delete', path: '/api/Products/1' },
      { method: 'put', path: '/api/Feedbacks/1' },
      { method: 'get', path: '/api/PrivacyRequests' },
      { method: 'post', path: '/api/Challenges' },
      { method: 'delete', path: '/api/Quantitys/1' }
    ]
    for (const check of checks) {
      const res = await call(check.method, check.path, header, { answer: attackerAnswer, fullName: 'Signed Session', comment: 'signed', rating: 1 })
      assert.equal(res.status, 401, `${check.method.toUpperCase()} ${check.path} accepted a signed session`)
    }
  })
})
