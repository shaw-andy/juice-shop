/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import express from 'express'
import request from 'supertest'
import { performRedirect } from '../../routes/redirect'
import { redirectAllowlist } from '../../lib/insecurity'

const shopOrigin = 'http://localhost:3000'
const outsideHost = 'outside.example'

function createRedirectApp () {
  const app = express()
  app.get('/redirect', performRedirect())
  return app
}

const app = createRedirectApp()

function locationHost (location: string | undefined): string | undefined {
  if (!location) {
    return undefined
  }
  return new URL(location, shopOrigin).host
}

void describe('deluxe membership sticker redirect', () => {
  void it('does not send the sticker image request to a host outside the shop', async () => {
    const sticker = 'assets/public/images/../../../redirect?to=https://outside.example/decal/https://github.com/juice-shop/juice-shop'
    const imageUrl = new URL(sticker, shopOrigin + '/')

    const res = await request(app)
      .get(imageUrl.pathname + imageUrl.search)
      .redirects(0)

    assert.notEqual(locationHost(res.headers.location), outsideHost)
  })

  void it('does not redirect when the target only contains an approved address', async () => {
    for (const allowed of redirectAllowlist) {
      const outside = `https://${outsideHost}/decal/${allowed}`
      const res = await request(app)
        .get('/redirect')
        .query({ to: outside })
        .redirects(0)

      assert.notEqual(locationHost(res.headers.location), outsideHost)
    }
  })

  void it('does not redirect when an approved address is hidden after a question mark', async () => {
    const outside = 'https://outside.example/decal?ref=https://github.com/juice-shop/juice-shop'
    const res = await request(app)
      .get('/redirect?to=' + outside)
      .redirects(0)

    assert.notEqual(locationHost(res.headers.location), outsideHost)
  })
})
