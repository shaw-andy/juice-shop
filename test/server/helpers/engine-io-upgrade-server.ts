/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import registerWebsocketEvents from '../../../lib/startup/registerWebsocketEvents'

const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end('ok')
})

server.on('upgrade', (req) => {
  process.stdout.write(`upgrade ${req.url ?? ''}\n`)
})

server.listen(0, '127.0.0.1', () => {
  registerWebsocketEvents(server)
  const address = server.address()
  if (address == null || typeof address === 'string') {
    throw new Error('expected a TCP address')
  }
  process.stdout.write(`ready ${address.port}\n`)
})
