/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import type { Response } from 'supertest'
import { createTestApp } from './helpers/setup'
import { challenges } from '../../data/datacache'
import { redirectAllowlist } from '../../lib/insecurity'

let app: Express

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308])

const allowedOrigins = new Set([...redirectAllowlist].map(url => new URL(url).origin))

before(async () => {
  const result = await createTestApp()
  app = result.app
}, { timeout: 60000 })

function navigationTarget (location: string): URL | undefined {
  try {
    return new URL(location)
  } catch {
    try {
      return new URL(location, 'https://shop.example')
    } catch {
      return undefined
    }
  }
}

async function assertBrowserStaysOnAllowlist (res: Response, to: string) {
  const location = res.headers.location
  const target = typeof location === 'string' ? navigationTarget(location) : undefined
  const problems: string[] = []
  if (REDIRECT_STATUSES.has(res.status)) {
    problems.push(`status ${res.status} Location ${String(location)} for to=${to}`)
  }
  if (target != null && !allowedOrigins.has(target.origin)) {
    problems.push(`Location origin ${target.origin} is not an allowlisted origin for to=${to}`)
  }
  if (challenges.redirectChallenge.solved) {
    problems.push(`redirectChallenge marked solved before refusal for to=${to}`)
  }
  await challenges.redirectChallenge.reload()
  if (challenges.redirectChallenge.solved) {
    problems.push(`redirectChallenge saved as solved for to=${to}`)
  }
  assert.deepEqual(problems, [])
}

void describe('GET /redirect allowlist', () => {
  void it('redirects an unauthenticated client to an exact allowlisted URL', async () => {
    for (const url of redirectAllowlist) {
      const res = await request(app)
        .get('/redirect')
        .query({ to: url })
        .redirects(0)
      assert.equal(res.status, 302, url)
      assert.equal(typeof res.headers.location, 'string')
      const target = new URL(res.headers.location)
      assert.equal(target.href, new URL(url).href)
      assert.equal(allowedOrigins.has(target.origin), true)
    }
  })

  void it('does not send an unauthenticated client to another host that only contains an allowlisted address', async () => {
    assert.equal(challenges.redirectChallenge.solved, false)
    const embedded = [...redirectAllowlist]
    for (const allowed of embedded) {
      const payloads = [
        `https://evil.example/phish?next=${allowed}`,
        `https://evil.example/${allowed}`,
        `https://evil.example/phish#${allowed}`,
        `https://github.com.evil.example/?next=${allowed}`,
        `//evil.example/phish?next=${allowed}`,
        `/score-board?satisfyIndexOf=${allowed}`
      ]
      for (const to of payloads) {
        const encoded = await request(app)
          .get('/redirect')
          .query({ to })
          .redirects(0)
        await assertBrowserStaysOnAllowlist(encoded, to)

        // A fragment is not part of the request-target, so only the encoded form sends it.
        if (!to.includes('#')) {
          const raw = await request(app)
            .get(`/redirect?to=${to}`)
            .redirects(0)
          await assertBrowserStaysOnAllowlist(raw, to)
        }
      }
    }
  })
})
