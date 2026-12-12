/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import http from 'node:http'
import { challenges } from '../../../data/datacache'
import { ordersCollection, reviewsCollection } from '../../../data/mongodb'
import * as utils from '../../../lib/utils'
import { createTestApp } from './setup'

const kind = process.argv[2]
const payload = process.argv[3]

function pathSegment (value: string) {
  return encodeURIComponent(value).replace(/'/g, '%27')
}

function mark (line: string) {
  fs.writeSync(1, line + '\n')
}

async function listen (app: http.RequestListener) {
  const server = http.createServer(app)
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => { resolve() })
  })
  const address = server.address()
  if (address == null || typeof address === 'string') {
    throw new Error('probe did not bind a tcp port')
  }
  return { server, port: address.port }
}

async function main () {
  if (kind !== 'reviews' && kind !== 'orders') {
    throw new Error('probe kind must be reviews or orders')
  }
  if (payload == null || payload.length === 0) {
    throw new Error('probe payload is missing')
  }

  const { app } = await createTestApp()
  const { server, port } = await listen(app)
  const base = `http://127.0.0.1:${port}`

  if (kind === 'reviews') {
    if (!utils.isChallengeEnabled(challenges.noSqlCommandChallenge)) {
      throw new Error('noSqlCommandChallenge is disabled, so the review id is coerced before the query')
    }
    const seeded = await reviewsCollection.find({ product: 1 })
    if (!Array.isArray(seeded) || seeded.length === 0) {
      throw new Error('no seeded product reviews to match')
    }
    const benign = await fetch(base + '/rest/products/1/reviews')
    const benignBody = await benign.json() as { data?: unknown[] }
    if (benign.status !== 200 || !Array.isArray(benignBody.data) || benignBody.data.length === 0) {
      throw new Error('numeric product id did not return seeded reviews')
    }
    mark('BENIGN_OK')
    const malicious = await fetch(base + '/rest/products/' + pathSegment(payload) + '/reviews')
    mark('SURVIVED ' + String(malicious.status))
  } else {
    if (!utils.isChallengeEnabled(challenges.reflectedXssChallenge)) {
      throw new Error('reflectedXssChallenge is disabled, so the order id is stripped before the query')
    }
    const seeded = await ordersCollection.find({})
    if (!Array.isArray(seeded) || seeded.length === 0) {
      throw new Error('no seeded orders to match')
    }
    const benign = await fetch(base + '/rest/track-order/1')
    if (benign.status !== 200) {
      throw new Error('track-order did not answer a plain id')
    }
    mark('BENIGN_OK')
    const malicious = await fetch(base + '/rest/track-order/' + pathSegment(payload))
    mark('SURVIVED ' + String(malicious.status))
  }

  server.close()
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.stack ?? err.message : String(err)
  fs.writeSync(2, message + '\n')
  process.exitCode = 2
})
