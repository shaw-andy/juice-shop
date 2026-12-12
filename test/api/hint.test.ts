/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { HintModel } from '../../models/hint'

let app: Express
const jsonHeader = { 'content-type': 'application/json' }

interface HintState {
  id: number
  text: string | null
  order: number
  ChallengeId: number
  unlocked: boolean
}

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

async function publicHints (): Promise<HintState[]> {
  const res = await request(app).get('/api/Hints')
  assert.equal(res.status, 200)
  assert.ok(Array.isArray(res.body.data))
  assert.ok(res.body.data.length >= 2)
  return res.body.data
}

async function storedHint (id: number): Promise<HintState> {
  const row = await HintModel.findByPk(id)
  assert.ok(row)
  return {
    id: row.id,
    text: row.text,
    order: row.order,
    ChallengeId: row.ChallengeId,
    unlocked: row.unlocked
  }
}

async function restoreHint (saved: HintState) {
  await HintModel.update({
    text: saved.text,
    order: saved.order,
    ChallengeId: saved.ChallengeId,
    unlocked: saved.unlocked
  }, { where: { id: saved.id } })
}

function assertSameHint (actual: HintState, expected: HintState) {
  assert.equal(actual.id, expected.id)
  assert.equal(actual.text, expected.text)
  assert.equal(actual.order, expected.order)
  assert.equal(actual.ChallengeId, expected.ChallengeId)
  assert.equal(actual.unlocked, expected.unlocked)
}

async function assertPublicHintUnchanged (saved: HintState) {
  const row = await storedHint(saved.id)
  assertSameHint(row, saved)
  const res = await request(app).get('/api/Hints')
  assert.equal(res.status, 200)
  const listed = res.body.data.find((hint: HintState) => hint.id === saved.id)
  assert.ok(listed)
  assert.equal(listed.text, saved.text)
  assert.equal(listed.order, saved.order)
  assert.equal(listed.ChallengeId, saved.ChallengeId)
  assert.equal(listed.unlocked, saved.unlocked)
  for (const hint of res.body.data) {
    assert.equal(typeof hint.text, 'string')
  }
}

void describe('PUT /api/Hints/:id', { concurrency: 1 }, () => {
  void it('rejects an unauthenticated JSON text replacement and leaves the shared hint unchanged', async () => {
    const listed = (await publicHints())[0]
    const saved = await storedHint(listed.id)
    const replacement = 'attacker-controlled hint wording'
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({ text: replacement })
      const row = await storedHint(saved.id)
      assert.equal(row.text, saved.text)
      const after = await request(app).get('/api/Hints')
      assert.equal(after.status, 200)
      assert.equal(JSON.stringify(after.body).includes(replacement), false)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('rejects an unauthenticated JSON null text so the public hint list still loads', async () => {
    const listed = (await publicHints())[0]
    const saved = await storedHint(listed.id)
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({ text: null })
      const after = await request(app).get('/api/Hints')
      assert.equal(after.status, 200)
      const row = await storedHint(saved.id)
      assert.equal(row.text, saved.text)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('rejects an unauthenticated change to hint order', async () => {
    const listed = (await publicHints())[0]
    const saved = await storedHint(listed.id)
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({ order: saved.order + 50 })
      const row = await storedHint(saved.id)
      assert.equal(row.order, saved.order)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('rejects an unauthenticated change to the hint challenge', async () => {
    const hints = await publicHints()
    const listed = hints[0]
    const other = hints.find((hint) => hint.ChallengeId !== listed.ChallengeId)
    assert.ok(other)
    const saved = await storedHint(listed.id)
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({ ChallengeId: other.ChallengeId })
      const row = await storedHint(saved.id)
      assert.equal(row.ChallengeId, saved.ChallengeId)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('does not apply unlocked when the same request also sends other hint fields', async () => {
    const hints = await publicHints()
    const listed = hints.find((hint) => hint.unlocked === false) ?? hints[0]
    const other = hints.find((hint) => hint.ChallengeId !== listed.ChallengeId)
    assert.ok(other)
    const saved = await storedHint(listed.id)
    const replacement = 'attacker-controlled hint wording mixed with unlock'
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({
          unlocked: true,
          text: replacement,
          order: saved.order + 50,
          ChallengeId: other.ChallengeId
        })
      const row = await storedHint(saved.id)
      assertSameHint(row, saved)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
      const neighbor = await storedHint(other.id)
      assert.equal(neighbor.text, other.text)
      assert.equal(neighbor.ChallengeId, other.ChallengeId)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('rejects an unauthenticated form-encoded hint text change', async () => {
    const listed = (await publicHints())[1]
    const saved = await storedHint(listed.id)
    const replacement = 'form-encoded attacker hint wording'
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .type('form')
        .send({ text: replacement })
      const row = await storedHint(saved.id)
      assert.equal(row.text, saved.text)
      const after = await request(app).get('/api/Hints')
      assert.equal(after.status, 200)
      assert.equal(JSON.stringify(after.body).includes(replacement), false)
      assert.equal(put.status, 400)
      await assertPublicHintUnchanged(saved)
    } finally {
      await restoreHint(saved)
    }
  })

  void it('still lets an unauthenticated client unlock a hint without changing its text', async () => {
    const hints = await publicHints()
    const listed = hints.find((hint) => hint.unlocked === false)
    assert.ok(listed)
    const saved = await storedHint(listed.id)
    try {
      const put = await request(app)
        .put(`/api/Hints/${saved.id}`)
        .set(jsonHeader)
        .send({ unlocked: true })
      assert.equal(put.status, 200)
      assert.equal(put.body.status, 'success')
      assert.equal(put.body.data.unlocked, true)
      assert.equal(put.body.data.text, saved.text)
      assert.equal(put.body.data.order, saved.order)
      assert.equal(put.body.data.ChallengeId, saved.ChallengeId)
      const after = await request(app).get('/api/Hints')
      assert.equal(after.status, 200)
      const shown = after.body.data.find((hint: HintState) => hint.id === saved.id)
      assert.ok(shown)
      assert.equal(shown.unlocked, true)
      assert.equal(shown.text, listed.text)
      assert.equal(shown.order, listed.order)
      assert.equal(shown.ChallengeId, listed.ChallengeId)
    } finally {
      await restoreHint(saved)
    }
  })
})
