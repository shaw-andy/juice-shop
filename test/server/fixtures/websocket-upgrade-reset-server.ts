/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import http from 'node:http'
import registerWebsocketEvents from '../../../lib/startup/registerWebsocketEvents'

const server = http.createServer((_req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end('ok')
})

// Registered first so the parent can see that Node has handed the socket to
// upgrade listeners. This listener does not attach a socket error handler.
server.on('upgrade', () => {
  fs.writeSync(1, 'UPGRADE\n')
})

registerWebsocketEvents(server)

server.listen(0, '127.0.0.1', () => {
  const address = server.address()
  if (address !== null && typeof address === 'object') {
    fs.writeSync(1, `LISTENING ${address.port}\n`)
  }
})
