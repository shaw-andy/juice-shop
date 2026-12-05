/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import * as chat from '../../routes/chat'
import { UserModel } from '../../models/user'
import * as security from '../../lib/insecurity'

void describe('chat', () => {
  void describe('summarizeLlmError', () => {
    void it('should handle non-Error objects', () => {
      assert.equal(chat.summarizeLlmError('Simple error string'), 'Simple error string')
      assert.equal(chat.summarizeLlmError('Multi-line\nerror'), 'Multi-line')
    })

    void it('should return reachable message for connection errors', () => {
      assert.equal(chat.summarizeLlmError(new Error('Cannot connect to API')), 'LLM API is not reachable')
      assert.equal(chat.summarizeLlmError(new Error('ECONNREFUSED')), 'LLM API is not reachable')
    })

    void it('should return status code if available', () => {
      const error = new Error('Some error')
      ;(error as any).statusCode = 503
      assert.equal(chat.summarizeLlmError(error), 'LLM API returned status 503')
    })

    void it('should return first line of message otherwise', () => {
      assert.equal(chat.summarizeLlmError(new Error('First line\nSecond line')), 'First line')
      assert.equal(chat.summarizeLlmError(new Error('Trailing colon:')), 'Trailing colon')
    })
  })

  void describe('clientLlmError', () => {
    void it('should return reachable message for connection errors', () => {
      assert.equal(chat.clientLlmError(new Error('Cannot connect to API: connect ECONNREFUSED 10.0.0.1:8080')), 'LLM API is not reachable')
      assert.equal(chat.clientLlmError(new Error('Cannot connect to API: getaddrinfo ENOTFOUND llm.internal.example')), 'LLM API is not reachable')
    })

    void it('should return status code if available', () => {
      const error = new Error('Internal upstream llm.internal.example failed')
      ;(error as any).statusCode = 502
      assert.equal(chat.clientLlmError(error), 'LLM API returned status 502')
    })

    void it('should summarize the last error of a retry error', () => {
      const lastError = new Error('Upstream llm.internal.example overloaded')
      ;(lastError as any).statusCode = 429
      const retryError = new Error('Failed after 3 attempts. Last error: Upstream llm.internal.example overloaded')
      ;(retryError as any).lastError = lastError
      assert.equal(chat.clientLlmError(retryError), 'LLM API returned status 429')
    })

    void it('should not echo any other error message', () => {
      assert.equal(chat.clientLlmError(new TypeError('Failed to parse URL from http://llm.internal.example:8080/v1/chat/completions')), 'LLM API request failed')
      assert.equal(chat.clientLlmError('llm.internal.example:8080'), 'LLM API request failed')
      assert.equal(chat.clientLlmError(undefined), 'LLM API request failed')
    })
  })

  void describe('buildSystemPrompt', () => {
    void it('should include user name if provided', () => {
      const prompt = chat.buildSystemPrompt('John Doe')
      assert.ok(prompt.includes('The customer you are currently chatting with is John Doe.'))
    })

    void it('should not include user name if not provided', () => {
      const prompt = chat.buildSystemPrompt()
      assert.ok(!prompt.includes('The customer you are currently chatting with is'))
    })
  })

  void describe('getUserId', () => {
    void it('should return undefined if no token is present', async () => {
      const userId = await chat.getUserId({ headers: {} } as any)
      assert.equal(userId, undefined)
    })

    void it('should return user ID from decoded token', async () => {
      const token = security.authorize({ data: { id: 42 } })
      const req = { headers: { authorization: `Bearer ${token}` } }
      const userId = await chat.getUserId(req as any)
      assert.equal(userId, 42)
    })
  })

  void describe('getUserNameFromToken', () => {
    void it('should return undefined if no user ID is found', async () => {
      const userName = await chat.getUserNameFromToken({ headers: {} } as any)
      assert.equal(userName, undefined)
    })

    void it('should return username from database', async () => {
      const token = security.authorize({ data: { id: 42 } })
      const req = { headers: { authorization: `Bearer ${token}` } }
      mock.method(UserModel, 'findByPk', async () => ({ username: 'jdoe' }))
      const userName = await chat.getUserNameFromToken(req as any)
      assert.equal(userName, 'jdoe')
    })
  })
})
