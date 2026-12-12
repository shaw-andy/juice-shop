/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

let app: Express

const RECOVERY_PHRASE_LENGTHS = [12, 15, 18, 21, 24]

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

void describe('Wallet recovery material in customer feedback', () => {
  void it('anonymous feedback list and records do not yield a phrase the NFT unlock accepts', async () => {
    const listed = await request(app).get('/api/Feedbacks')
    assert.equal(listed.status, 200)

    const bodies = [listed.body]
    const ids = feedbackIds(listed.body)
    for (const id of ids) {
      bodies.push((await request(app).get(`/api/Feedbacks/${id}`)).body)
    }

    assert.equal(await disclosedPhraseUnlocksWallet(app, bodies), false)
  })

  void it('an ordinary customer account does not receive a feedback phrase the NFT unlock accepts', async () => {
    const email = `customer-${Date.now()}@juice-sh.op`
    const password = 'customer-password'
    await register(app, { email, password })
    const { token } = await login(app, { email, password })
    const auth = { Authorization: `Bearer ${token}` }

    const listed = await request(app).get('/api/Feedbacks').set(auth)
    assert.equal(listed.status, 200)

    const bodies = [listed.body]
    for (const id of feedbackIds(listed.body)) {
      bodies.push((await request(app).get(`/api/Feedbacks/${id}`).set(auth)).body)
    }

    assert.equal(await disclosedPhraseUnlocksWallet(app, bodies), false)
  })
})

function feedbackIds (body: unknown): number[] {
  const data = (body as { data?: unknown })?.data
  if (!Array.isArray(data)) {
    return []
  }
  return data
    .map((row) => (row as { id?: unknown }).id)
    .filter((id): id is number => typeof id === 'number')
}

function candidatePhrases (text: string): string[] {
  const words = text.toLowerCase().split(/[^a-z]+/).filter((word) => word.length > 0)
  const phrases: string[] = []
  for (const length of RECOVERY_PHRASE_LENGTHS) {
    for (let i = 0; i + length <= words.length; i++) {
      phrases.push(words.slice(i, i + length).join(' '))
    }
  }
  return phrases
}

/**
 * Derives a wallet the same way the NFT unlock route does, then submits that
 * key to the real unlock endpoint. Returns true when customer-visible text
 * contains a phrase the unlock accepts.
 */
async function disclosedPhraseUnlocksWallet (app: Express, bodies: unknown[]): Promise<boolean> {
  const { HDNodeWallet } = await import('ethers')
  const seen = new Set<string>()
  for (const body of bodies) {
    for (const phrase of candidatePhrases(JSON.stringify(body ?? ''))) {
      if (seen.has(phrase)) {
        continue
      }
      seen.add(phrase)
      let privateKey: string
      try {
        privateKey = HDNodeWallet.fromPhrase(phrase).privateKey
      } catch {
        continue
      }
      const unlock = await request(app)
        .post('/rest/web3/submitKey')
        .send({ privateKey })
      if (unlock.status === 200 && unlock.body?.success === true) {
        return true
      }
    }
  }
  return false
}
