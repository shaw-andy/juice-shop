/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { spawn } from 'node:child_process'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const password = 'placeholder-password'
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')

interface StoredReview {
  _id: string
  likesCount: number
  message: string
  likedBy: string[]
}

let app: Express
let customerToken: string

const selectorObjects = [
  { $ne: -1 },
  { $gt: '' },
  { $regex: '.*' },
  { $nin: ['not-a-real-review-id'] }
]

const otherNonStrings = [
  null,
  0,
  false,
  ['review-id'],
  { notAnOperator: true }
]

before(async () => {
  const result = await createTestApp()
  app = result.app
  customerToken = await openCustomerSession(app, 'review-operator')
}, { timeout: 60000 })

async function openCustomerSession (application: Express, prefix: string) {
  const email = `${prefix}-${Date.now()}@example.com`
  await register(application, { email, password })
  const authentication = await login(application, { email, password })
  return authentication.token as string
}

async function storedReviews (application: Express): Promise<StoredReview[]> {
  const products = await request(application).get('/api/Products')
  assert.equal(products.status, 200)
  const reviews: StoredReview[] = []
  for (const product of products.body.data as Array<{ id: number }>) {
    const res = await request(application).get(`/rest/products/${product.id}/reviews`)
    assert.equal(res.status, 200)
    for (const review of res.body.data as StoredReview[]) {
      reviews.push({
        _id: review._id,
        likesCount: review.likesCount,
        message: review.message,
        likedBy: [...review.likedBy]
      })
    }
  }
  reviews.sort((left, right) => left._id.localeCompare(right._id))
  assert.ok(reviews.length > 0)
  return reviews
}

async function postLike (token: string | undefined, id: unknown) {
  const req = request(app)
    .post('/rest/products/reviews')
    .set('content-type', 'application/json')
  if (token !== undefined) {
    req.set('Authorization', 'Bearer ' + token)
  }
  return await req.send({ id })
}

async function patchReview (token: string, id: unknown, message: string) {
  return await request(app)
    .patch('/rest/products/reviews')
    .set('Authorization', 'Bearer ' + token)
    .set('content-type', 'application/json')
    .send({ id, message })
}

function assertReviewsUntouched (beforeReviews: StoredReview[], afterReviews: StoredReview[], detail: string) {
  assert.deepEqual(afterReviews, beforeReviews, detail)
}

void describe('POST /rest/products/reviews', () => {
  void it('likes only the review whose string id was sent', async () => {
    const token = await openCustomerSession(app, 'review-like-string')
    const beforeReviews = await storedReviews(app)
    const target = beforeReviews[0]
    const res = await postLike(token, target._id)
    const afterReviews = await storedReviews(app)

    assert.equal(res.status, 200)
    for (const review of afterReviews) {
      const previous = beforeReviews.find(candidate => candidate._id === review._id)
      assert.ok(previous)
      if (review._id === target._id) {
        assert.equal(review.likesCount, previous.likesCount + 1)
        assert.ok(review.likedBy.length === previous.likedBy.length + 1)
      } else {
        assert.deepEqual(review, previous)
      }
    }
  })

  for (const id of selectorObjects) {
    void it('rejects selector ' + JSON.stringify(id) + ' before any review changes', async () => {
      const beforeReviews = await storedReviews(app)
      const res = await postLike(customerToken, id)
      const afterReviews = await storedReviews(app)
      assertReviewsUntouched(beforeReviews, afterReviews, `http ${res.status} for ${JSON.stringify(id)}`)
      assert.equal(res.status, 400)
    })
  }

  for (const id of otherNonStrings) {
    void it('rejects non-string id ' + JSON.stringify(id), async () => {
      const beforeReviews = await storedReviews(app)
      const res = await postLike(customerToken, id)
      const afterReviews = await storedReviews(app)
      assertReviewsUntouched(beforeReviews, afterReviews, `http ${res.status} for ${JSON.stringify(id)}`)
      assert.equal(res.status, 400)
    })
  }

  void it('does not query with a selector when the caller is anonymous', async () => {
    const beforeReviews = await storedReviews(app)
    const res = await postLike(undefined, { $ne: -1 })
    const afterReviews = await storedReviews(app)
    assertReviewsUntouched(beforeReviews, afterReviews, `http ${res.status}`)
    assert.equal(res.status, 401)
  })

  void it('rejects a regular-expression operator before the query runs', async () => {
    const child = spawn(process.execPath, [
      '--import', './test/api/helpers/test-env.mjs',
      '--import', 'tsx',
      'test/api/product-review-id-probe.ts'
    ], { cwd: repoRoot })
    let output = ''
    child.stdout.on('data', (chunk: Buffer) => {
      output += chunk.toString()
    })
    child.stderr.on('data', (chunk: Buffer) => {
      output += chunk.toString()
    })

    const waitUntil = async (predicate: () => boolean, timeoutMs: number) => {
      const started = Date.now()
      while (!predicate()) {
        if (Date.now() - started > timeoutMs) return false
        await new Promise(resolve => setTimeout(resolve, 25))
      }
      return true
    }

    try {
      const sawRequest = await waitUntil(() => output.includes('REQUEST'), 90000)
      assert.ok(sawRequest, output)
      const sawResult = await waitUntil(() => output.includes('RESULT'), 2500)
      assert.ok(sawResult, 'operator regular expression blocked the event loop before a response: ' + output)
      const line = output.split('\n').find(entry => entry.startsWith('RESULT'))
      assert.ok(line)
      const parts = line.split(' ')
      assert.equal(Number(parts[1]), 400)
      assert.ok(Number(parts[2]) < 1000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill('SIGKILL')
      }
    }
  }, { timeout: 120000 })
})

void describe('PATCH /rest/products/reviews', () => {
  for (const id of selectorObjects) {
    void it('rejects selector ' + JSON.stringify(id) + ' before any review changes', async () => {
      const beforeReviews = await storedReviews(app)
      const res = await patchReview(customerToken, id, 'operator-injection-must-not-apply ' + JSON.stringify(id))
      const afterReviews = await storedReviews(app)
      assertReviewsUntouched(beforeReviews, afterReviews, `http ${res.status} for ${JSON.stringify(id)}`)
      assert.equal(res.status, 400)
    })
  }

  void it('still updates one review when the id is that review string', async () => {
    const beforeReviews = await storedReviews(app)
    const target = beforeReviews[0]
    const message = 'string-id-update-' + Date.now()
    const res = await patchReview(customerToken, target._id, message)
    const afterReviews = await storedReviews(app)

    assert.equal(res.status, 200)
    for (const review of afterReviews) {
      const previous = beforeReviews.find(candidate => candidate._id === review._id)
      assert.ok(previous)
      if (review._id === target._id) {
        assert.equal(review.message, message)
        assert.equal(review.likesCount, previous.likesCount)
      } else {
        assert.equal(review.message, previous.message)
      }
    }
  })
})
