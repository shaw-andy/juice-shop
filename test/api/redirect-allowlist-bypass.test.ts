/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import { createTestApp } from './helpers/setup'
import { challenges } from '../../data/datacache'
import { redirectAllowlist } from '../../lib/insecurity'

/**
 * Targets an outside origin. The allowlisted partner URL is only embedded in
 * the address, so a substring check accepts it while the browser would leave
 * the shop.
 */
const ATTACKER_ORIGIN = 'https://example.com'

let app: Express

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

/**
 * Shapes of the same substring bypass. Each one parses to the attacker origin,
 * so re-running the includes() check on the original string still redirects there.
 */
function bypassTargets (allowedUrl: string): Array<{ shape: string, to: string }> {
  return [
    { shape: 'query value', to: `${ATTACKER_ORIGIN}/?partner=${allowedUrl}` },
    { shape: 'path', to: `${ATTACKER_ORIGIN}/${allowedUrl}` },
    { shape: 'fragment', to: `${ATTACKER_ORIGIN}/#${allowedUrl}` },
    { shape: 'protocol-relative query value', to: `//example.com/?partner=${allowedUrl}` }
  ]
}

function browserDestination (to: string): URL {
  return new URL(to, 'https://shop.example')
}

void describe('GET /redirect substring allowlist bypass', () => {
  for (const allowedUrl of redirectAllowlist) {
    for (const { shape, to } of bypassTargets(allowedUrl)) {
      void it(`rejects ${shape} embedding ${allowedUrl} and does not redirect to ${browserDestination(to).origin}`, async () => {
        const destination = browserDestination(to)
        assert.equal(destination.origin, ATTACKER_ORIGIN)

        if (challenges.redirectChallenge) {
          challenges.redirectChallenge.solved = false
        }
        if (challenges.redirectCryptoCurrencyChallenge) {
          challenges.redirectCryptoCurrencyChallenge.solved = false
        }

        const res = await request(app)
          .get('/redirect')
          .query({ to })
          .redirects(0)

        assert.equal(res.status, 406, `status ${res.status} location ${String(res.headers.location)}`)
        assert.equal(res.headers.location, undefined)
        assert.equal(challenges.redirectChallenge?.solved, false)
        assert.equal(challenges.redirectCryptoCurrencyChallenge?.solved, false)
      })
    }
  }

  void it('rejects the unencoded query-append form used by the public redirect link', async () => {
    const to = 'https://example.com?trickIndexOf=https://github.com/juice-shop/juice-shop'
    if (challenges.redirectChallenge) {
      challenges.redirectChallenge.solved = false
    }

    const res = await request(app)
      .get(`/redirect?to=${to}`)
      .redirects(0)

    assert.equal(res.status, 406, `status ${res.status} location ${String(res.headers.location)}`)
    assert.equal(res.headers.location, undefined)
    assert.equal(challenges.redirectChallenge?.solved, false)
  })
})
