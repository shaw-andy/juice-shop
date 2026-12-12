/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import express, { type Express, type NextFunction, type Request, type Response } from 'express'
import serveIndex from 'serve-index'
import request from 'supertest'
import { serveLogFiles } from '../../routes/logfileServer'
import { serveKeyFiles } from '../../routes/keyServer'
import { serveQuarantineFiles } from '../../routes/quarantineServer'
import { servePublicFiles } from '../../routes/fileServer'

let app: Express

before(() => {
  app = express()
  app.use('/support/logs', serveIndex('logs', { icons: true, view: 'details' }))
  app.use('/support/logs/:file', serveLogFiles())
  app.use('/encryptionkeys', serveIndex('encryptionkeys', { icons: true, view: 'details' }))
  app.use('/encryptionkeys/:file', serveKeyFiles())
  app.use('/ftp', serveIndex('ftp', { icons: true }))
  app.use('/ftp/quarantine/:file', serveQuarantineFiles())
  app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
  app.use((err: Error & { status?: number, statusCode?: number }, _req: Request, res: Response, _next: NextFunction) => {
    const status = res.statusCode >= 400 ? res.statusCode : (err.status ?? err.statusCode ?? 500)
    res.status(status).send(err.message)
  })
})

void describe('backslash file download routes', () => {
  const names = [
    ['/support/logs/', '\\tmp\\marker.txt'],
    ['/support/logs/', 'C:\\marker.txt'],
    ['/encryptionkeys/', '\\tmp\\marker.txt'],
    ['/encryptionkeys/', 'C:\\marker.txt'],
    ['/ftp/quarantine/', '\\tmp\\marker.txt'],
    ['/ftp/quarantine/', 'C:\\marker.txt'],
    ['/ftp/', '\\tmp\\marker.md'],
    ['/ftp/', 'C:\\marker.md']
  ] as const

  for (const [route, file] of names) {
    void it(`GET ${route} rejects ${file}`, async () => {
      const res = await request(app).get(route + encodeURIComponent(file))

      assert.equal(res.status, 403)
    })
  }
})
