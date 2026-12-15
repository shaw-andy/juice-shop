/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import http from 'node:http'
import { challenges } from '../../../data/datacache'
import registerWebsocketEvents from '../../../lib/startup/registerWebsocketEvents'

// Same gate datacreator uses: unsolved challenge records, so the socket
// handlers evaluate their criteria instead of skipping them.
challenges.localXssChallenge = { solved: false } as any
challenges.xssBonusChallenge = { solved: false } as any
challenges.svgInjectionChallenge = { solved: false } as any

const server = http.createServer((_req, res) => {
  res.writeHead(200)
  res.end('up')
})

registerWebsocketEvents(server)

server.listen(0, '127.0.0.1', () => {
  const address = server.address()
  if (address == null || typeof address === 'string') {
    process.exit(1)
  }
  process.stdout.write(`READY ${address.port}\n`)
})
