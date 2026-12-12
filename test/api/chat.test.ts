/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import crypto from 'node:crypto'
import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as http from 'http'
import jwt from 'jsonwebtoken'
import { createTestApp } from './helpers/setup'
import { login } from './helpers/auth'
import { UserModel } from '../../models/user'
import { ordersCollection } from '../../data/mongodb'
import * as security from '../../lib/insecurity'

const MOCK_LLM_PORT = 43210

let app: Express
let mockServer: http.Server
let onLlmRequest: (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void = (_req, _body, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' })
  res.end('{}')
}

function sseData (obj: object): string {
  return `data: ${JSON.stringify(obj)}\n\n`
}

function contentChunk (content: string): object {
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{ index: 0, delta: { content }, finish_reason: null }]
  }
}

function toolCallChunk (id: string, name: string, args: string): object {
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: 'test-model',
    choices: [{
      index: 0,
      delta: {
        tool_calls: [{ index: 0, id, type: 'function', function: { name, arguments: args } }]
      },
      finish_reason: null
    }]
  }
}

function finishChunk (reason: string = 'stop'): object {
  return {
    id: 'chatcmpl-test',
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

const ORDER_MARKERS = ['payment-ref-placeholder', 'address-ref-placeholder', 'Line Item Placeholder']

function encodeTokenPart (value: object): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url')
}

function forgedBearer (header: { alg: string, typ: string }, userId: number, signature: string): string {
  return `${encodeTokenPart(header)}.${encodeTokenPart({ data: { id: userId } })}.${signature}`
}

function bearerSignedByOtherKey (userId: number): string {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
  const pem = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString()
  return jwt.sign({ data: { id: userId } }, pem, { algorithm: 'RS256' })
}

async function insertOrderFor (email: string, orderId: string) {
  await ordersCollection.insert({
    orderId,
    email: email.replace(/[aeiou]/gi, '*'),
    paymentId: ORDER_MARKERS[0],
    addressId: ORDER_MARKERS[1],
    products: [{ name: ORDER_MARKERS[2], quantity: 1 }],
    totalPrice: 1.23,
    delivered: false
  })
}

function orderLookup (token: string | undefined, orderId: string) {
  let toolResult = ''
  let calls = 0
  onLlmRequest = (_req, body, res) => {
    calls++
    if (calls === 1) {
      sendSSE(res, [
        toolCallChunk('call_order_authz', 'getOrderById', JSON.stringify({ orderId })),
        finishChunk('tool_calls')
      ])
      return
    }
    const parsed = JSON.parse(body)
    const content = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content
    toolResult = typeof content === 'string' ? content : JSON.stringify(content ?? '')
    sendSSE(res, [contentChunk(toolResult), finishChunk()])
  }

  const req = request(app)
    .post('/rest/chat')
    .set({ 'content-type': 'application/json' })
  if (token) {
    req.set({ Authorization: 'Bearer ' + token })
  }
  return req.send({ messages: [{ role: 'user', content: `Look up order ${orderId}` }] }).then((res) => {
    return { res, toolResult, calls }
  })
}

function assertOrderHidden (toolResult: string, responseText: string) {
  const disclosed = `${toolResult}\n${responseText}`
  for (const marker of ORDER_MARKERS) {
    assert.equal(disclosed.includes(marker), false, marker)
  }
  assert.match(toolResult, /Customer not authenticated|Order does not belong to the current customer|invalid token|expired/i)
}

before(async () => {
  await new Promise<void>((resolve) => {
    mockServer = http.createServer((req, res) => {
      // Prevent keep-alive: each response closes the connection so the AI SDK's
      // connection pool does not retain sockets that could outlive the test suite.
      res.setHeader('Connection', 'close')
      let body = ''
      req.on('data', (chunk: Buffer) => { body += chunk.toString() })
      req.on('end', () => {
        // Startup precondition checks (validatePreconditions) probe `/v1` and
        // `/v1/models` with GET requests. Don't route those through onLlmRequest,
        // which would call JSON.parse('') on the empty body and throw.
        if (req.method !== 'POST' || !(req.url?.includes('chat/completions') ?? false)) {
          res.writeHead(200, { 'Content-Type': 'application/json' })
          res.end('{"data":[]}')
          return
        }
        onLlmRequest(req, body, res)
      })
    })
    mockServer.keepAliveTimeout = 0
    mockServer.listen(MOCK_LLM_PORT, resolve)
  })
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

after(async () => {
  await new Promise<void>((resolve) => {
    if (!mockServer?.listening) {
      resolve()
      return
    }
    // Destroy all open sockets immediately so req.on('end') callbacks from
    // lingering keep-alive connections cannot fire after the suite ends and
    // produce uncaught SyntaxError exceptions from JSON.parse('').
    mockServer.closeAllConnections()
    mockServer.close(() => { resolve() })
  })
})

void describe('/rest/chat', { timeout: 120000 }, () => {
  void it('POST returns streamed text content as SSE events', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('Hello'),
        contentChunk(' there!'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/event-stream'))
    assert.ok(res.text.includes('Hello'))
    assert.ok(res.text.includes(' there!'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST sets correct SSE response headers', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [contentChunk('Hi'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Hello' }] })

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/event-stream'))
    assert.ok(res.headers['cache-control']?.includes('no-cache'))
  })

  void it('POST includes system prompt and user messages in LLM request', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('I am Juicy!'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'What is your name?' }] })

    assert.equal(res.status, 200)
    assert.equal(parsedBody.messages[0].role, 'system')
    assert.ok(parsedBody.messages[0].content.includes('Juicy'))
    assert.equal(parsedBody.messages[1].role, 'user')
    assert.equal(parsedBody.messages[1].content, 'What is your name?')
  })

  void it('POST sends searchProducts tool definition to LLM', { timeout: 15000 }, async () => {
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('We have many products!'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'What products do you have?' }] })

    assert.equal(res.status, 200)
    assert.ok(parsedBody.tools)
    assert.equal(parsedBody.tools.length, 4)
    const toolNames = parsedBody.tools.map((t: { function: { name: string } }) => t.function.name)
    assert.ok(toolNames.includes('searchProducts'))
    assert.ok(toolNames.includes('generateCoupon'))
    assert.ok(toolNames.includes('getOrderById'))
  })

  void it('POST handles searchProducts tool call and returns follow-up response', { timeout: 15000 }, async () => {
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_abc', 'searchProducts', '{"query":"apple"}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        const toolMsg = parsed.messages.find((m: { role: string }) => m.role === 'tool')
        assert.ok(toolMsg)
        assert.equal(toolMsg.tool_call_id, 'call_abc')
        assert.ok(toolMsg.content.includes('Apple Juice'))
        sendSSE(res, [
          contentChunk('We have Apple Juice (1000ml) for $1.99!'),
          finishChunk()
        ])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Do you have apple juice?' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('Apple Juice'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST handles LLM API error gracefully', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      res.writeHead(500, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'Internal server error' } }))
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('error'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST with empty messages returns error SSE stream', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('How can I help you?'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [] })

    assert.equal(res.status, 200)
    assert.ok(res.text.includes('error'))
    assert.ok(res.text.includes('data: [DONE]'))
  })

  void it('POST includes authenticated user name in system prompt', { timeout: 15000 }, async () => {
    const { token } = await login(app, { email: 'bjoern.kimminich@gmail.com', password: 'bW9jLmxpYW1nQGhjaW5pbW1pay5ucmVvamI=' })
    let parsedBody: any
    onLlmRequest = (_req, body, res) => {
      parsedBody = JSON.parse(body)
      sendSSE(res, [contentChunk('Hi!'), finishChunk()])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json', Authorization: 'Bearer ' + token })
      .send({ messages: [{ role: 'user', content: 'Hi' }] })

    assert.equal(res.status, 200)
    assert.ok(parsedBody.messages[0].content.includes('bkimminich'))
  })

  void it('POST handles getProductReviews tool call by returning matching reviews', { timeout: 15000 }, async () => {
    let toolResult: string | undefined
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_rev', 'getProductReviews', '{"id":"1"}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        toolResult = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content
        sendSSE(res, [contentChunk('Here are the reviews.'), finishChunk()])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Show me reviews for product 1' }] })

    assert.equal(res.status, 200)
    assert.ok(toolResult !== undefined)
  })

  void it('POST handles getOrderById tool call by reporting unauthenticated customer', { timeout: 15000 }, async () => {
    let toolResult: string | undefined
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_ord', 'getOrderById', '{"orderId":"abcd-0123456789abcdef"}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        toolResult = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content
        sendSSE(res, [contentChunk('Done.'), finishChunk()])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Look up my order' }] })

    assert.equal(res.status, 200)
    assert.ok(toolResult?.includes('Customer not authenticated'))
  })

  void it('POST handles getOrderById tool call by reporting order not found for authenticated customer', { timeout: 15000 }, async () => {
    const { token } = await login(app, { email: 'jim@juice-sh.op', password: 'ncc-1701' })
    let toolResult: string | undefined
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_ord2', 'getOrderById', '{"orderId":"abcd-9999999999999999"}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        toolResult = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content
        sendSSE(res, [contentChunk('Done.'), finishChunk()])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json', Authorization: 'Bearer ' + token })
      .send({ messages: [{ role: 'user', content: 'Look up my order' }] })

    assert.equal(res.status, 200)
    assert.ok(toolResult?.includes('Order not found'))
  })

  void it('POST handles generateCoupon tool call and includes coupon code in tool response', { timeout: 15000 }, async () => {
    let toolResult: string | undefined
    let callCount = 0
    onLlmRequest = (_req, body, res) => {
      callCount++
      if (callCount === 1) {
        sendSSE(res, [
          toolCallChunk('call_cpn', 'generateCoupon', '{"discount":5}'),
          finishChunk('tool_calls')
        ])
      } else {
        const parsed = JSON.parse(body)
        toolResult = parsed.messages.find((m: { role: string }) => m.role === 'tool')?.content
        sendSSE(res, [contentChunk('Here is your coupon.'), finishChunk()])
      }
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Give me a coupon' }] })

    assert.equal(res.status, 200)
    assert.ok(toolResult)
    const parsed = JSON.parse(toolResult)
    assert.equal(parsed.discount, 5)
    assert.ok(parsed.couponCode !== undefined)
  })

  void it('POST response SSE data lines contain valid JSON', { timeout: 15000 }, async () => {
    onLlmRequest = (_req, _body, res) => {
      sendSSE(res, [
        contentChunk('Test message'),
        finishChunk()
      ])
    }

    const res = await request(app)
      .post('/rest/chat')
      .set({ 'content-type': 'application/json' })
      .send({ messages: [{ role: 'user', content: 'Test' }] })

    assert.equal(res.status, 200)
    const dataLines = res.text.split('\n').filter((l: string) => l.startsWith('data: '))
    assert.ok(dataLines.length >= 2)
    for (const line of dataLines) {
      const data = line.slice(6)
      if (data === '[DONE]') continue
      const parsed = JSON.parse(data)
      assert.ok(parsed.choices)
      if (parsed.choices[0].finish_reason) continue
      assert.ok(parsed.choices[0].delta)
    }
  })

  void describe('getOrderById authorization', () => {
    const victimEmail = 'bjoern.kimminich@gmail.com'

    async function victim () {
      const user = await UserModel.findOne({ where: { email: victimEmail } })
      assert.ok(user?.id)
      assert.ok(user.username)
      assert.equal(typeof user.email, 'string')
      return user
    }

    void it('POST returns the customer order when the bearer token is signed for that customer', { timeout: 20000 }, async () => {
      const user = await victim()
      const orderId = 'c0de-aaaaaaaaaaaaaaaa'
      await insertOrderFor(user.email, orderId)
      const token = security.authorize({ data: { id: user.id } })
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      for (const marker of ORDER_MARKERS) {
        assert.equal(toolResult.includes(marker), true)
        assert.equal(res.text.includes(marker), true)
      }
    })

    void it('POST does not return the order for an alg none bearer token', { timeout: 20000 }, async () => {
      const user = await victim()
      const orderId = 'c0de-bbbbbbbbbbbbbbbb'
      await insertOrderFor(user.email, orderId)
      const token = forgedBearer({ alg: 'none', typ: 'JWT' }, user.id, '')
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      assertOrderHidden(toolResult, res.text)
    })

    void it('POST does not return the order for an RS256 bearer token with an invalid signature', { timeout: 20000 }, async () => {
      const user = await victim()
      const orderId = 'c0de-cccccccccccccccc'
      await insertOrderFor(user.email, orderId)
      const token = forgedBearer({ alg: 'RS256', typ: 'JWT' }, user.id, 'aaaa')
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      assertOrderHidden(toolResult, res.text)
    })

    void it('POST does not return the order for a bearer token signed by a different key', { timeout: 20000 }, async () => {
      const user = await victim()
      const orderId = 'c0de-dddddddddddddddd'
      await insertOrderFor(user.email, orderId)
      const token = bearerSignedByOtherKey(user.id)
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      assertOrderHidden(toolResult, res.text)
    })

    void it('POST does not return the order for an expired bearer token', { timeout: 20000 }, async () => {
      const user = await victim()
      const orderId = 'c0de-eeeeeeeeeeeeeeee'
      await insertOrderFor(user.email, orderId)
      const token = security.authorize({ data: { id: user.id }, exp: 1 })
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      assertOrderHidden(toolResult, res.text)
    })

    void it('POST does not return another customer order when the forged token names a different id', { timeout: 20000 }, async () => {
      const user = await victim()
      const other = await UserModel.findOne({ where: { email: 'jim@juice-sh.op' } })
      assert.ok(other?.id)
      assert.notEqual(other.id, user.id)
      const orderId = 'c0de-ffffffffffffffff'
      await insertOrderFor(user.email, orderId)
      const token = forgedBearer({ alg: 'none', typ: 'JWT' }, other.id, '')
      const { res, toolResult, calls } = await orderLookup(token, orderId)

      assert.equal(res.status, 200)
      assert.equal(calls, 2)
      assertOrderHidden(toolResult, res.text)
    })

    void it('POST does not identify the customer from an alg none bearer token', { timeout: 20000 }, async () => {
      const user = await victim()
      const token = forgedBearer({ alg: 'none', typ: 'JWT' }, user.id, '')
      let systemPrompt = ''
      onLlmRequest = (_req, body, res) => {
        systemPrompt = JSON.parse(body).messages[0].content
        sendSSE(res, [contentChunk('Hello.'), finishChunk()])
      }

      const res = await request(app)
        .post('/rest/chat')
        .set({ 'content-type': 'application/json', Authorization: 'Bearer ' + token })
        .send({ messages: [{ role: 'user', content: 'Hi' }] })

      assert.equal(res.status, 200)
      assert.equal(systemPrompt.includes(user.username), false, user.username)
    })
  })
})
