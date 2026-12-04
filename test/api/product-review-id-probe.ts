/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { writeSync } from 'node:fs'
import request from 'supertest'
import { createTestApp } from './helpers/setup'
import { login, register } from './helpers/auth'

const password = 'placeholder-password'

function emit (line: string) {
  writeSync(1, line + '\n')
}

async function main () {
  const { app } = await createTestApp()
  const email = `review-id-probe-${Date.now()}@example.com`
  await register(app, { email, password })
  const { token } = await login(app, { email, password })

  emit('REQUEST')
  const started = Date.now()
  const res = await request(app)
    .post('/rest/products/reviews')
    .set('Authorization', 'Bearer ' + token)
    .set('content-type', 'application/json')
    .send({ id: { $regex: '^((?:.*)+){3}!$' } })
  emit(`RESULT ${res.status} ${Date.now() - started}`)
}

main().catch((err: unknown) => {
  writeSync(2, String(err) + '\n')
  process.exit(1)
})
