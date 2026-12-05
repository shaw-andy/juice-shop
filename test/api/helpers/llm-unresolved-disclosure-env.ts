/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Imported before the application so node-config picks up a hostname that does
 * not resolve. llmMaxRetries 0 leaves the provider error unwrapped.
 */

export const llmHost = 'llm.juice-shop.invalid'
export const llmPort = 8443
export const llmApiUrl = `http://${llmHost}:${llmPort}/v1`
export const llmMaxRetries = 0

process.env.NODE_CONFIG = JSON.stringify({
  application: {
    chatBot: {
      llmApiUrl,
      llmMaxRetries
    }
  }
})
