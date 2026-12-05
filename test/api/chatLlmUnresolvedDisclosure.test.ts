/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { llmApiUrl, llmHost, llmMaxRetries, llmPort } from './helpers/llm-unresolved-disclosure-env'
import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { assertChatErrorRedacted, assertConfiguredLlmTarget, postAnonymousChat } from './helpers/chatLlmErrorDisclosure'

let app: Express

before(async () => {
  assertConfiguredLlmTarget(llmApiUrl, llmMaxRetries)
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('POST /rest/chat unresolved language-model host', () => {
  void it('does not disclose the configured host to an anonymous caller', { timeout: 30000 }, async () => {
    const res = await postAnonymousChat(app)

    assert.equal(res.status, 200)
    assert.ok(res.headers['content-type']?.includes('text/event-stream'))
    assertChatErrorRedacted(res.text, [
      llmHost,
      String(llmPort),
      llmApiUrl,
      'ENOTFOUND',
      'Cannot connect to API'
    ])
  })
})
