/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { createApp } from '../../../server'

async function main () {
  const port = Number(process.env.PORT)
  if (!Number.isInteger(port) || port <= 0) {
    throw new Error('PORT is required')
  }

  const { app } = await createApp({ inMemoryDb: true })
  http.createServer(app).listen(port, '127.0.0.1', () => {
    process.stdout.write(`LISTENING ${port}\n`)
  })
}

void main()
