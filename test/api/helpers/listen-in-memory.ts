/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { access, mkdir, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import path from 'node:path'
import { preconditionsReady } from '../../../lib/startup/validatePreconditions'

async function ensureStartupFiles () {
  const files = [
    'build/server.js',
    'frontend/dist/frontend/index.html',
    'frontend/dist/frontend/styles.css',
    'frontend/dist/frontend/main.js',
    'frontend/dist/frontend/polyfills.js',
    'frontend/dist/frontend/hacking-instructor-test.js'
  ]
  for (const relativePath of files) {
    try {
      await access(path.resolve(relativePath))
    } catch {
      await mkdir(path.dirname(path.resolve(relativePath)), { recursive: true })
      await writeFile(path.resolve(relativePath), '')
    }
  }
}

async function main () {
  await ensureStartupFiles()
  const port = Number(process.env.PORT ?? '3000')
  const { createApp } = await import('../../../server')
  await preconditionsReady
  const { app } = await createApp({ inMemoryDb: true })
  const server = createServer(app)

  server.listen(port, '127.0.0.1', () => {
    process.stdout.write(`READY ${port}\n`)
  })
}

void main()
