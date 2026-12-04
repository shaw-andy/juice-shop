/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import request from 'supertest'
import type { Express } from 'express'
import { createApp } from '../../../server'

const marker = '// vuln-code-snippet start poisonedChallenge\n'
const markerText = 'vuln-code-snippet start poisonedChallenge'

const lateChallengeKeys = [
  'weakPasswordChallenge',
  'adminSectionChallenge',
  'localXssChallenge',
  'tokenSaleChallenge',
  'vulnerableDockerImageChallenge',
  'iacLeakedKeyChallenge'
]

const earlyChallengeKey = 'loginAdminChallenge'

function report (payload: unknown) {
  console.log('SNIPPET_POISON_RESULT ' + JSON.stringify(payload))
}

function stored (body: unknown) {
  return JSON.stringify(body ?? '').includes(markerText)
}

async function poison (app: Express, variant: string) {
  switch (variant) {
    case 'product-name':
      return await request(app).put('/api/Products/1').set('content-type', 'application/json').send({ name: marker })
    case 'product-description':
      return await request(app).put('/api/Products/1').set('content-type', 'application/json').send({ description: marker })
    case 'product-image':
      return await request(app).put('/api/Products/1').set('content-type', 'application/json').send({ image: marker })
    case 'hint-text':
      return await request(app).put('/api/Hints/1').set('content-type', 'application/json').send({ text: marker })
    default:
      throw new Error('Unknown variant ' + variant)
  }
}

async function main () {
  const mode = process.argv[2]
  const variant = process.argv[3]
  const { app, sequelize } = await createApp()
  try {
    if (mode === 'poison') {
      const res = await poison(app, variant)
      report({ status: res.status, stored: stored(res.body) })
    } else if (mode === 'restart') {
      const keys = [earlyChallengeKey, ...lateChallengeKeys]
      const snippets: Record<string, { status: number, hasSnippet: boolean }> = {}
      for (const key of keys) {
        const res = await request(app).get('/snippets/' + key)
        snippets[key] = {
          status: res.status,
          hasSnippet: typeof res.body?.snippet === 'string' && res.body.snippet.length > 0
        }
      }
      report({ snippets })
    } else {
      throw new Error('Unknown mode ' + mode)
    }
  } finally {
    await sequelize.close()
  }
}

main().then(() => {
  process.exit(0)
}).catch((err: unknown) => {
  const error = err as { name?: string, message?: string }
  console.error(error.name ?? 'Error', error.message ?? err)
  process.exit(1)
})
