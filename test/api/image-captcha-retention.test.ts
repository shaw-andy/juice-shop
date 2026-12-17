/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { Op } from 'sequelize'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'
import { ImageCaptchaModel } from '../../models/imageCaptcha'
import { UserModel } from '../../models/user'

let app: Express

const placeholderPassword = 'placeholder-password'
const captchaCheckWindowMs = 5 * 60 * 1000

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function registerCustomer () {
  const email = `image-captcha-${Date.now()}-${Math.random().toString(16).slice(2)}@example.com`
  await register(app, { email, password: placeholderPassword })
  const { token } = await login(app, { email, password: placeholderPassword })
  const user = await UserModel.findOne({ where: { email } })
  assert.ok(user?.id)
  assert.equal(user.role, 'customer')
  return {
    userId: user.id,
    auth: { Authorization: 'Bearer ' + token, 'content-type': 'application/json' }
  }
}

async function rowsFor (userId: number) {
  return await ImageCaptchaModel.findAll({ where: { UserId: userId } })
}

function retainedBytes (rows: Array<{ image?: string | null }>) {
  return rows.reduce((sum, row) => sum + Buffer.byteLength(row.image ?? ''), 0)
}

void describe('image captcha retention', () => {
  void it('repeated image-captcha requests from a self-registered customer do not keep a picture row per request', async () => {
    const { userId, auth } = await registerCustomer()
    const attempts = 8
    const issuedImages: string[] = []

    for (let attempt = 0; attempt < attempts; attempt++) {
      const before = await rowsFor(userId)
      const res = await request(app)
        .get('/rest/image-captcha')
        .set(auth)
      const after = await rowsFor(userId)
      const issued = res.status === 200 && typeof res.body?.image === 'string' && res.body.image.length > 0
      if (!issued) {
        assert.ok(after.length <= before.length, 'a refused image-captcha request must not insert a row')
      } else {
        issuedImages.push(res.body.image)
      }
    }

    const stored = await rowsFor(userId)
    const largestIssued = issuedImages.reduce((max, image) => Math.max(max, Buffer.byteLength(image)), 0)
    assert.ok(
      stored.length <= 1 && retainedBytes(stored) <= largestIssued,
      `one account retained ${stored.length} image-captcha rows (${retainedBytes(stored)} bytes) after ${issuedImages.length} issued pictures`
    )
  })

  void it('a failed image-captcha check deletes that account\'s pictures and leaves other accounts alone', async () => {
    const victim = await registerCustomer()
    const attacker = await registerCustomer()

    const victimIssued = await request(app)
      .get('/rest/image-captcha')
      .set(victim.auth)
    assert.equal(victimIssued.status, 200)

    const attackerIssued = await request(app)
      .get('/rest/image-captcha')
      .set(attacker.auth)
    assert.equal(attackerIssued.status, 200)
    const victimRows = (await rowsFor(victim.userId)).map((row) => row.id)

    const rejected = await request(app)
      .post('/rest/user/data-export')
      .set(attacker.auth)
      .send({ answer: 'definitely-not-the-captcha', format: 1 })

    assert.equal(rejected.status, 401)
    assert.equal((await rowsFor(attacker.userId)).length, 0)
    assert.deepEqual((await rowsFor(victim.userId)).map((row) => row.id), victimRows)
  })

  void it('a successful image-captcha check does not leave the account\'s pictures stored', async () => {
    const { userId, auth } = await registerCustomer()
    const issued = await request(app)
      .get('/rest/image-captcha')
      .set(auth)
    assert.equal(issued.status, 200)

    const stored = await ImageCaptchaModel.findOne({
      where: { UserId: userId },
      order: [['createdAt', 'DESC']]
    })
    const answer = typeof issued.body?.answer === 'string' ? issued.body.answer : stored?.answer
    assert.equal(typeof answer, 'string')

    const exported = await request(app)
      .post('/rest/user/data-export')
      .set(auth)
      .send({ answer, format: 1 })

    assert.equal(exported.status, 200)
    assert.equal((await rowsFor(userId)).length, 0)
  })

  void it('an image-captcha picture is not kept past the check window', async () => {
    const { userId, auth } = await registerCustomer()
    const issued = await request(app)
      .get('/rest/image-captcha')
      .set(auth)
    assert.equal(issued.status, 200)

    const existing = await rowsFor(userId)
    if (existing.length > 0) {
      const expiredAt = new Date(Date.now() - (60 * 60 * 1000))
      const [aged] = await ImageCaptchaModel.update(
        { createdAt: expiredAt },
        { where: { UserId: userId }, silent: true }
      )
      assert.ok(aged >= 1)
    }

    const again = await request(app)
      .get('/rest/image-captcha')
      .set(auth)
    if (again.status !== 200) {
      assert.ok((await rowsFor(userId)).every((row) => row.createdAt.getTime() > Date.now() - captchaCheckWindowMs))
    }

    const expired = await ImageCaptchaModel.count({
      where: {
        UserId: userId,
        createdAt: { [Op.lt]: new Date(Date.now() - captchaCheckWindowMs) }
      }
    })
    const stored = await rowsFor(userId)
    assert.equal(expired, 0)
    assert.ok(stored.length <= 1)
    for (const row of stored) {
      assert.ok(row.image.length > 0)
      assert.ok(row.createdAt.getTime() > Date.now() - captchaCheckWindowMs)
    }
  })
})
