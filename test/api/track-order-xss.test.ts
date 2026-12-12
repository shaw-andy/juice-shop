/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'

let app: Express

const iframePayload = '<iframe src="javascript:alert(`xss`)">'
const imagePayload = '<img src=x onerror=alert(localStorage.token)>'

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function assertTrackingIdIsNotMarkup (orderId: unknown): void {
  assert.equal(typeof orderId, 'string')
  const echoed = orderId as string
  assert.equal(echoed.includes('<'), false)
  assert.equal(echoed.includes('>'), false)
  assert.equal(echoed.toLowerCase().includes('javascript:'), false)
  assert.equal(/onerror|onload/i.test(echoed), false)
}

void describe('/rest/track-order/:id reflected markup', () => {
  void it('does not echo an unmatched iframe tracking id as markup', async () => {
    assert.ok(iframePayload.length <= 60)
    const res = await request(app)
      .get('/rest/track-order/' + encodeURIComponent(iframePayload))
    assert.equal(res.status, 200)
    assert.equal(Array.isArray(res.body.data), true)
    assertTrackingIdIsNotMarkup(res.body.data[0]?.orderId)
  })

  void it('does not echo an unmatched image-handler tracking id as markup', async () => {
    assert.ok(imagePayload.length <= 60)
    const res = await request(app)
      .get('/rest/track-order/' + encodeURIComponent(imagePayload))
    assert.equal(res.status, 200)
    assert.equal(Array.isArray(res.body.data), true)
    assertTrackingIdIsNotMarkup(res.body.data[0]?.orderId)
  })
})
