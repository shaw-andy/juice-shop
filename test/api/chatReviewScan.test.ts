/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import * as http from 'http'
import type { Express } from 'express'

// Loaded before the app so this file does not share the chat suite's model port.
process.env.NODE_CONFIG = JSON.stringify({
  application: {
    chatBot: {
      llmApiUrl: 'http://127.0.0.1:43211/v1',
      llmMaxRetries: 0
    }
  }
})

const MOCK_LLM_PORT = 43211

let app: Express
let reviewsCollection: { storage: { _storage: Record<string, { message?: string, product?: unknown }> } }
let mockServer: http.Server
let onLlmRequest: (body: string, res: http.ServerResponse) => void = (_body, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' })
  res.end('{}')
}

function sseData (obj: object): string {
  return `data: ${JSON.stringify(obj)}\n\n`
}

function toolCallChunk (id: string, args: string): object {
  return {
    id: 'chatcmpl-review-scan',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{
      index: 0,
      delta: {
        tool_calls: [{
          index: 0,
          id,
          type: 'function',
          function: { name: 'getProductReviews', arguments: args }
        }]
      },
      finish_reason: null
    }]
  }
}

function contentChunk (content: string): object {
  return {
    id: 'chatcmpl-review-scan',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{ index: 0, delta: { content }, finish_reason: null }]
  }
}

function finishChunk (reason: string = 'stop'): object {
  return {
    id: 'chatcmpl-review-scan',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{ index: 0, delta: {}, finish_reason: reason }]
  }
}

function sendSSE (res: http.ServerResponse, chunks: object[]): void {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'close'
  })
  for (const chunk of chunks) {
    res.write(sseData(chunk))
  }
  res.write('data: [DONE]\n\n')
  res.end()
}

async function putReview (productId: string, message: string): Promise<void> {
  const res = await request(app)
    .put('/rest/products/' + productId + '/reviews')
    .set({ 'content-type': 'application/json' })
    .send({ message, author: 'shopper@example.com' })
  assert.equal(res.status, 201)
}

function armProductReads (messagePrefix: string): { reads: () => number } {
  let reads = 0
  for (const doc of Object.values(reviewsCollection.storage._storage)) {
    if (typeof doc?.message !== 'string' || !doc.message.startsWith(messagePrefix)) continue
    const current = doc.product
    Object.defineProperty(doc, 'product', {
      configurable: true,
      enumerable: true,
      get () {
        reads++
        return current
      }
    })
  }
  return { reads: () => reads }
}

function uniqueMarkers (payload: string, prefix: string): number {
  return new Set(payload.match(new RegExp(prefix + '-\\d+', 'g')) ?? []).size
}

before(async () => {
  await new Promise<void>((resolve) => {
    mockServer = http.createServer((req, res) => {
      res.setHeader('Connection', 'close')
      let body = ''
      req.on('data', (chunk: Buffer) => { body += chunk.toString() })
      req.on('end', () => {
        if (req.method !== 'POST' || !(req.url?.includes('chat/completions') ?? false)) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end('{"data":[]}')
          return
        }
        onLlmRequest(body, res)
      })
    })
    mockServer.keepAliveTimeout = 0
    mockServer.listen(MOCK_LLM_PORT, '127.0.0.1', resolve)
  })
  const { createTestApp } = await import('./helpers/setup')
  const db = await import('../../data/mongodb')
  reviewsCollection = db.reviewsCollection
  const result = await createTestApp()
  app = result.app
}, { timeout: 120000 })

after(async () => {
  await new Promise<void>((resolve) => {
    if (!mockServer?.listening) {
      resolve()
      return
    }
    mockServer.closeAllConnections()
    mockServer.close(() => { resolve() })
  })
})

void describe('review lookup must not scan or return the whole collection', { timeout: 120000 }, () => {
  const targetProduct = '88101'
  const otherProduct = '88102'
  const targetPrefix = 'scan-target-88101'
  const otherPrefix = 'scan-other-88102'
  const storedTargets = 36

  before(async () => {
    for (let i = 0; i < 24; i++) {
      await putReview(otherProduct, otherPrefix + '-' + i + ' ' + 'x'.repeat(256))
    }
    for (let i = 0; i < storedTargets; i++) {
      await putReview(targetProduct, targetPrefix + '-' + i + ' ' + 'y'.repeat(256))
    }
  }, { timeout: 120000 })

  void it('one chat review lookup returns a bounded page and does not examine other products', async () => {
    const otherReads = armProductReads(otherPrefix)
    let toolPayload = ''
    let calls = 0
    onLlmRequest = (body, res) => {
      calls++
      const parsed = JSON.parse(body)
      const toolMessage = parsed.messages?.find((message: { role?: string }) => message.role === 'tool')
      if (toolMessage === undefined) {
        sendSSE(res, [
          toolCallChunk('call_reviews_once', '{"id":"' + targetProduct + '"}'),
          finishChunk('tool_calls')
        ])
        return
      }
      toolPayload = JSON.stringify(toolMessage.content)
      sendSSE(res, [contentChunk('Here are some reviews.'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Show me reviews for product ' + targetProduct }] })

    assert.equal(res.status, 200)
    assert.ok(calls >= 2)
    const returned = uniqueMarkers(toolPayload, targetPrefix)
    assert.equal(otherReads.reads(), 0)
    assert.ok(returned >= 1)
    assert.ok(returned < storedTargets)
  })

  void it('one chat request cannot repeat a full review materialization', async () => {
    const otherReads = armProductReads(otherPrefix)
    const toolPayloads: string[] = []
    let rounds = 0
    onLlmRequest = (body, res) => {
      rounds++
      const parsed = JSON.parse(body)
      const toolMessages = (parsed.messages ?? []).filter((message: { role?: string }) => message.role === 'tool')
      if (toolMessages.length > toolPayloads.length) {
        const latest = toolMessages[toolMessages.length - 1]
        toolPayloads.push(JSON.stringify(latest.content))
      }
      if (rounds < 12) {
        sendSSE(res, [
          toolCallChunk('call_reviews_' + rounds, '{"id":"' + targetProduct + '"}'),
          finishChunk('tool_calls')
        ])
        return
      }
      sendSSE(res, [contentChunk('Done.'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'List every review for product ' + targetProduct + ' again' }] })

    assert.equal(res.status, 200)
    assert.ok(toolPayloads.length >= 1)
    const echoed = toolPayloads.reduce((sum, payload) => sum + uniqueMarkers(payload, targetPrefix), 0)
    assert.ok(echoed < storedTargets)
    assert.equal(otherReads.reads(), 0)
  })

  void it('public product review listing does not examine or return every stored review', async () => {
    const publicTarget = '88201'
    const publicOther = '88202'
    const publicTargetPrefix = 'scan-target-88201'
    const publicOtherPrefix = 'scan-other-88202'
    const publicStored = 36
    for (let i = 0; i < 24; i++) {
      await putReview(publicOther, publicOtherPrefix + '-' + i)
    }
    for (let i = 0; i < publicStored; i++) {
      await putReview(publicTarget, publicTargetPrefix + '-' + i)
    }
    const otherReads = armProductReads(publicOtherPrefix)

    const res = await request(app)
      .get('/rest/products/' + publicTarget + '/reviews')

    assert.equal(res.status, 200)
    const returned = uniqueMarkers(JSON.stringify(res.body), publicTargetPrefix)
    assert.equal(otherReads.reads(), 0)
    assert.ok(returned >= 1)
    assert.ok(returned < publicStored)
    assert.equal(uniqueMarkers(JSON.stringify(res.body), publicOtherPrefix), 0)
  })
})
