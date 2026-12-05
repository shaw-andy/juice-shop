/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import assert from 'node:assert/strict'
import request from 'supertest'
import config from 'config'
import type { Express } from 'express'

export const redactedLlmError = 'LLM API is not reachable'

export async function postAnonymousChat (app: Express) {
  return await request(app)
    .post('/rest/chat')
    .set({ 'content-type': 'application/json' })
    .send({ messages: [{ role: 'user', content: 'Hi' }] })
}

export function assertChatErrorRedacted (body: string, forbidden: string[]): void {
  const errorEvents = body
    .split('\n')
    .filter(line => line.startsWith('data: '))
    .map(line => line.slice('data: '.length))
    .filter(data => data !== '[DONE]')
    .map(data => JSON.parse(data) as { error?: unknown })
    .filter(event => Object.prototype.hasOwnProperty.call(event, 'error'))

  assert.equal(errorEvents.length, 1, `expected one chat error event, got ${body}`)
  assert.equal(errorEvents[0].error, redactedLlmError, `chat error event disclosed provider details: ${body}`)
  for (const secret of forbidden) {
    assert.equal(body.includes(secret), false, `chat response disclosed ${secret}: ${body}`)
  }
}

export function assertConfiguredLlmTarget (llmApiUrl: string, llmMaxRetries: number): void {
  assert.equal(config.get('application.chatBot.llmApiUrl'), llmApiUrl)
  assert.equal(config.get('application.chatBot.llmMaxRetries'), llmMaxRetries)
}
