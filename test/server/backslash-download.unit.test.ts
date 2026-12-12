/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import express, { type Express, type Response } from 'express'
import request from 'supertest'
import serveIndex from 'serve-index'
import { servePublicFiles } from '../../routes/fileServer'
import { serveKeyFiles } from '../../routes/keyServer'
import { serveLogFiles } from '../../routes/logfileServer'
import { serveQuarantineFiles } from '../../routes/quarantineServer'

// express 4.22.3 res.sendFile encodeURI's the path, then send 0.19.2 decodes it,
// rejects ".." segments, and otherwise fs.stat/createReadStream's the result.
// On Windows, path.resolve is path.win32 (Node 22 lib/path.js). These tests
// evaluate that Windows path. They fail while a backslash name is still forwarded
// through path.resolve without a root that keeps the file inside the directory.
const UP_PATH_REGEXP = /(?:^|[\\/])\.\.(?:[\\/]|$)/

interface SentFile {
  filePath: string
  root?: string
}

interface SendDecision {
  action: 'deny' | 'read'
  path?: string
}

void describe('backslash file download', { concurrency: false }, () => {
  void it('still serves a real file from inside the quarantine directory', async () => {
    const file = 'juicy_malware_windows_64.exe.url'
    const { response, sent } = await get('/ftp/quarantine/' + encodeURIComponent(file))

    assert.equal(response.status, 200)
    assertWindowsSendStaysInside('ftp/quarantine/', file, sent)
  })

  void it('does not send a percent-encoded backslash traversal from quarantine', async () => {
    const file = '..\\..\\package.json'
    const { response, sent } = await get('/ftp/quarantine/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('ftp/quarantine/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send a nested backslash traversal from quarantine', async () => {
    const file = 'foo\\..\\..\\package.json'
    const { response, sent } = await get('/ftp/quarantine/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('ftp/quarantine/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send the shop database via a backslash name from quarantine', async () => {
    const file = '..\\..\\data\\juiceshop.sqlite'
    const { response, sent } = await get('/ftp/quarantine/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('ftp/quarantine/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send a backslash traversal of a Markdown file from /ftp', async () => {
    const file = '..\\..\\secret.md'
    const { response, sent } = await get('/ftp/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('ftp/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send a backslash traversal of a PDF file from /ftp', async () => {
    const file = '..\\..\\secret.pdf'
    const { response, sent } = await get('/ftp/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('ftp/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send a backslash traversal from /encryptionkeys', async () => {
    const file = '..\\..\\package.json'
    const { response, sent } = await get('/encryptionkeys/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('encryptionkeys/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('does not send a backslash traversal from /support/logs', async () => {
    const file = '..\\..\\access.log'
    const { response, sent } = await get('/support/logs/' + encodeURIComponent(file))

    assertWindowsSendStaysInside('logs/', file, sent)
    assert.notEqual(response.status, 200)
  })

  void it('streams an absolute path that no longer contains a dot-dot segment', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'backslash-download-'))
    const marker = path.join(directory, 'marker.txt')
    const contents = 'outside-quarantine-marker'
    fs.writeFileSync(marker, contents)
    try {
      const app = express()
      app.get('/marker', (_req, res, next) => {
        res.sendFile(marker, (err) => {
          if (err !== undefined) next(err)
        })
      })
      const response = await request(app).get('/marker')
      assert.equal(response.status, 200)
      assert.equal(response.text, contents)
      assert.equal(UP_PATH_REGEXP.test(marker), false)
    } finally {
      fs.rmSync(directory, { recursive: true, force: true })
    }
  })
})

function createApp (): Express {
  const app = express()
  app.use((req, _res, next) => {
    req.url = req.url.replace(/[/]+/g, '/')
    next()
  })
  app.use((req, res, next) => {
    recordSendFile(res, req.app.locals.sentFiles as SentFile[])
    next()
  })
  app.locals.sentFiles = []
  app.use('/ftp', serveIndex('ftp', { icons: true }))
  app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
  app.use('/ftp/quarantine/:file', serveQuarantineFiles())
  app.use('/encryptionkeys', serveIndex('encryptionkeys', { icons: true, view: 'details' }))
  app.use('/encryptionkeys/:file', serveKeyFiles())
  app.use('/support/logs', serveIndex('logs', { icons: true, view: 'details' }))
  app.use('/support/logs/:file', serveLogFiles())
  return app
}

async function get (urlPath: string): Promise<{ response: request.Response, sent: SentFile[] }> {
  const app = createApp()
  const response = await request(app).get(urlPath)
  return { response, sent: app.locals.sentFiles as SentFile[] }
}

function recordSendFile (res: Response, sent: SentFile[]) {
  const original = res.sendFile.bind(res)
  res.sendFile = ((filePath: string, options?: object | ((err?: Error) => void), callback?: (err?: Error) => void) => {
    let root: string | undefined
    if (typeof options === 'function') {
      sent.push({ filePath })
      return original(filePath, options)
    }
    if (options !== undefined && 'root' in options && options.root != null) {
      root = String(options.root)
    }
    sent.push({ filePath, root })
    if (callback !== undefined) return original(filePath, options, callback)
    if (options !== undefined) return original(filePath, options)
    return original(filePath)
  }) as typeof res.sendFile
}

function assertWindowsSendStaysInside (directory: string, requestedFile: string, sent: SentFile[]) {
  for (const call of sent) {
    const pathname = windowsPathname(directory, requestedFile, call)
    const decision = windowsSendDecision(pathname, call.root)
    if (decision.action === 'deny') continue
    const root = path.win32.resolve(directory)
    assert.ok(
      decision.path !== undefined && isInsideDirectory(root, decision.path),
      `Windows sendFile would read ${decision.path ?? pathname} outside ${root}`
    )
  }
}

function windowsPathname (directory: string, requestedFile: string, call: SentFile): string {
  const forwarded = path.posix.resolve(directory, requestedFile)
  if (call.root === undefined && call.filePath === forwarded) {
    return path.win32.resolve(directory, requestedFile)
  }
  return call.filePath
}

function windowsSendDecision (pathname: string, rootOption?: string): SendDecision {
  let decoded: string
  try {
    decoded = decodeURIComponent(encodeURI(pathname))
  } catch {
    return { action: 'deny' }
  }
  if (decoded.includes('\0')) return { action: 'deny' }

  const win = path.win32
  let resolved: string
  let parts: string[]
  if (rootOption !== undefined) {
    const root = win.resolve(rootOption)
    let relative = decoded
    if (relative.length > 0) relative = win.normalize('.' + win.sep + relative)
    if (UP_PATH_REGEXP.test(relative)) return { action: 'deny' }
    parts = relative.split(win.sep)
    resolved = win.normalize(win.join(root, relative))
  } else {
    if (UP_PATH_REGEXP.test(decoded)) return { action: 'deny' }
    parts = win.normalize(decoded).split(win.sep)
    resolved = win.resolve(decoded)
  }

  if (containsDotFile(parts)) {
    const last = parts[parts.length - 1] ?? ''
    if (last.startsWith('.')) return { action: 'deny' }
  }
  return { action: 'read', path: resolved }
}

function containsDotFile (parts: string[]): boolean {
  return parts.some((part) => part.length > 1 && part.startsWith('.'))
}

function isInsideDirectory (root: string, candidate: string): boolean {
  const normalizedRoot = root.replace(/[\\/]+$/u, '').toLowerCase()
  const normalizedCandidate = candidate.toLowerCase()
  return normalizedCandidate === normalizedRoot || normalizedCandidate.startsWith(normalizedRoot + '\\')
}
