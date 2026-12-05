/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 *
 * Imported before the application so node-config picks up a closed chatbot
 * address. Default installs use llmMaxRetries 2 (config/default.yml).
 */

export const llmHost = '127.0.0.1'
export const llmPort = 41237
export const llmApiUrl = `http://${llmHost}:${llmPort}/v1`
export const llmMaxRetries = 2

process.env.NODE_CONFIG = JSON.stringify({
  application: {
    chatBot: {
      llmApiUrl,
      llmMaxRetries
    }
  }
})
