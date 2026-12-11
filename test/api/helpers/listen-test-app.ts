/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { createApp } from '../../../server'

async function main () {
  const { app } = await createApp({ inMemoryDb: true })
  const server = http.createServer(app)
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => { resolve() })
  })
  const address = server.address()
  if (address === null || typeof address === 'string') {
    throw new Error('expected a TCP port')
  }
  process.stdout.write(`LISTENING ${address.port}\n`)
}

void main()
