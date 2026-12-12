/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, mock } from 'node:test'
import assert from 'node:assert/strict'
import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'
import { serveLogFiles } from '../../routes/logfileServer'
import { serveKeyFiles } from '../../routes/keyServer'
import { serveQuarantineFiles } from '../../routes/quarantineServer'
import { servePublicFiles } from '../../routes/fileServer'

type Handler = () => (req: Request, res: Response, next: NextFunction) => void

// Same resolve the handlers call. On Windows, node:path is this implementation.
function windowsResolvedPath (directory: string, file: string): string {
  return path.win32.resolve(directory, file)
}

function windowsPathLeavesDirectory (directory: string, file: string): boolean {
  const root = path.win32.resolve(directory)
  const resolved = windowsResolvedPath(directory, file)
  return resolved !== root && !resolved.startsWith(root + '\\')
}

function assertBackslashNameIsRejected (handler: Handler, directory: string, file: string) {
  assert.equal(windowsPathLeavesDirectory(directory, file), true)
  const req = { params: { file }, query: {} } as unknown as Request
  const res = { sendFile: mock.fn(), status: mock.fn() } as unknown as Response
  const next = mock.fn() as unknown as NextFunction

  handler()(req, res, next)

  const sendFile = res.sendFile as unknown as ReturnType<typeof mock.fn>
  const status = res.status as unknown as ReturnType<typeof mock.fn>
  assert.equal(sendFile.mock.calls.length, 0)
  assert.equal(status.mock.calls[0].arguments[0], 403)
}

void describe('backslash file download', () => {
  const absoluteBackslash = '\\tmp\\marker.txt'
  const climbOut = '\\tmp\\..\\marker.txt'
  const driveLetter = 'C:\\marker.txt'

  void it('rejects a backslash log name that Windows resolves outside logs', () => {
    assertBackslashNameIsRejected(serveLogFiles, 'logs/', absoluteBackslash)
    assertBackslashNameIsRejected(serveLogFiles, 'logs/', climbOut)
    assertBackslashNameIsRejected(serveLogFiles, 'logs/', driveLetter)
  })

  void it('rejects a backslash key name that Windows resolves outside encryptionkeys', () => {
    assertBackslashNameIsRejected(serveKeyFiles, 'encryptionkeys/', absoluteBackslash)
    assertBackslashNameIsRejected(serveKeyFiles, 'encryptionkeys/', climbOut)
    assertBackslashNameIsRejected(serveKeyFiles, 'encryptionkeys/', driveLetter)
  })

  void it('rejects a backslash quarantine name that Windows resolves outside quarantine', () => {
    assertBackslashNameIsRejected(serveQuarantineFiles, 'ftp/quarantine/', absoluteBackslash)
    assertBackslashNameIsRejected(serveQuarantineFiles, 'ftp/quarantine/', climbOut)
    assertBackslashNameIsRejected(serveQuarantineFiles, 'ftp/quarantine/', driveLetter)
  })

  void it('rejects a backslash ftp name that Windows resolves outside ftp', () => {
    assertBackslashNameIsRejected(servePublicFiles, 'ftp/', '\\tmp\\marker.md')
    assertBackslashNameIsRejected(servePublicFiles, 'ftp/', '\\tmp\\..\\marker.md')
    assertBackslashNameIsRejected(servePublicFiles, 'ftp/', 'C:\\marker.md')
  })
})
